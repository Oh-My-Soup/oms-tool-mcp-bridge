//! Automatic MCP OAuth step-up reauthorization coordinator for RFC 6750 §3.1
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` challenges (`R19`, `CS-34`,
//! `CS-37`).

use std::{
    collections::BTreeSet,
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use oms_contracts::{AuthorizationDomain, SecretHandleId, SessionId};
use oms_sdk::HttpCredentialBroker;
use tokio::sync::Mutex;
use url::Url;

use super::{
    credentials::{
        DEFAULT_OAUTH_REFRESH_SKEW_MS, OAuthSecretBrokerStore, OAuthTokenHandle,
        oauth_access_token_handle, oauth_client_secret_handle, oauth_refresh_token_handle,
    },
    discovery::{
        AuthorizationServerMetadata, MAX_OAUTH_SCOPES, OAuthDiscoveryOptions, OAuthDiscoveryResult,
        discover_oauth_metadata, extract_challenge_scopes, extract_insufficient_scope,
        extract_resource_metadata_url,
    },
    pkce::{
        DEFAULT_OAUTH_LOGIN_TTL_MS, DEFAULT_OAUTH_TOKEN_TIMEOUT, McpOAuthLoginFlow,
        OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthLoginConfig, refresh_oauth_token_handle,
    },
    url_guard::{
        OAuthUrlPolicy, normalize_issuer_url, validate_oauth_redirect_uri, validate_oauth_url,
    },
};
use crate::{client::HttpBrokerEpochs, error::McpError, scope::validate_mcp_segment};

/// Default maximum automatic step-up / reauth retries per operation (`CS-37`).
pub const DEFAULT_MAX_STEP_UP_ATTEMPTS: u32 = 1;

/// Hard upper ceiling on automatic step-up / reauth retries per operation (`CS-37`).
pub const HARD_MAX_STEP_UP_ATTEMPTS: u32 = 3;

/// Upper bound (24 hours) applied to the Tokio timeout wrapping interactive consent (`CS-37`).
const MAX_CONSENT_TIMER_MS: u64 = 24 * 60 * 60 * 1000;

/// Clock abstraction supplying Unix timestamps (in milliseconds) for OAuth login TTL enforcement
/// and access-token expiry computation.
pub trait OAuthClock: Send + Sync {
    /// Current Unix timestamp in milliseconds.
    fn now_unix_ms(&self) -> u64;
}

/// Production [`OAuthClock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemOAuthClock;

impl OAuthClock for SystemOAuthClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Plan produced when an HTTP `401` / `403` `WWW-Authenticate` header requests
/// `error="insufficient_scope"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpReauthPlan {
    /// Additional scopes explicitly requested by the server's challenge.
    pub requested_scopes: Vec<String>,
    /// Union of existing granted scopes + baseline scopes + newly challenged scopes (ordered,
    /// deduplicated, bounded to [`MAX_OAUTH_SCOPES`]).
    pub merged_scopes: Vec<String>,
    /// Optional RFC 9728 `resource_metadata` URL advertised in the challenge.
    pub resource_metadata_url: Option<String>,
    /// Optional challenge realm.
    pub realm: Option<String>,
    /// Optional human-readable error description.
    pub error_description: Option<String>,
}

/// Inspect `www_authenticate` header values and build a [`StepUpReauthPlan`] if an RFC 6750 §3.1
/// `insufficient_scope` challenge is present.
pub fn detect_step_up_reauth(
    www_authenticate: &[String],
    current_handle: Option<&OAuthTokenHandle>,
    baseline_scopes: &[String],
) -> Option<StepUpReauthPlan> {
    let challenge = extract_insufficient_scope(www_authenticate)?;
    let existing = current_handle.map_or(&[][..], |handle| handle.granted_scopes.as_slice());
    let merged_scopes =
        merge_oauth_scopes(&[existing, baseline_scopes, &challenge.required_scopes]);
    Some(StepUpReauthPlan {
        requested_scopes: challenge.required_scopes,
        merged_scopes,
        resource_metadata_url: challenge.resource_metadata_url,
        realm: challenge.realm,
        error_description: challenge.error_description,
    })
}

/// Union multiple OAuth scope slices preserving first-seen order and enforcing [`MAX_OAUTH_SCOPES`].
pub fn merge_oauth_scopes(groups: &[&[String]]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut merged = Vec::new();
    for group in groups {
        for scope in *group {
            let trimmed = scope.trim();
            if trimmed.is_empty()
                || trimmed.len() > 256
                || trimmed.bytes().any(|byte| byte <= 0x20 || byte == 0x7F)
            {
                continue;
            }
            if merged.len() >= MAX_OAUTH_SCOPES {
                return merged;
            }
            if seen.insert(trimmed.to_owned()) {
                merged.push(trimmed.to_owned());
            }
        }
    }
    merged
}

/// Pluggable host callback completing the interactive OAuth user-consent step for a PKCE prompt.
#[async_trait]
pub trait OAuthConsentHandler: Send + Sync {
    /// Present `prompt.authorization_url` to the user (or test mock) and return the redirected
    /// authorization code and `state`.
    async fn authorize(
        &self,
        prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError>;
}

/// Outcome returned by [`McpOAuthReauthCoordinator::handle_auth_challenge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpReauthOutcome {
    /// Server issued `insufficient_scope`; full PKCE step-up completed with expanded scopes.
    SteppedUp {
        handle: OAuthTokenHandle,
        added_scopes: Vec<String>,
    },
    /// Existing handle was refreshed via `refresh_token` grant without interactive re-login.
    Refreshed { handle: OAuthTokenHandle },
    /// Interactive PKCE re-login completed after a `401` challenge or failed refresh.
    Reauthenticated { handle: OAuthTokenHandle },
    /// A concurrent caller already refreshed or stepped up the token while waiting on the auth lock.
    Reused { handle: OAuthTokenHandle },
}

impl StepUpReauthOutcome {
    /// Borrow the resulting broker-backed [`OAuthTokenHandle`].
    pub const fn token_handle(&self) -> &OAuthTokenHandle {
        match self {
            Self::SteppedUp { handle, .. }
            | Self::Refreshed { handle }
            | Self::Reauthenticated { handle }
            | Self::Reused { handle } => handle,
        }
    }
}

/// Configuration for [`McpOAuthReauthCoordinator`].
#[derive(Debug, Clone)]
pub struct McpOAuthCoordinatorConfig {
    pub server_id: String,
    pub session_id: SessionId,
    pub auth_domain: AuthorizationDomain,
    pub server_url: String,
    pub redirect_uri: String,
    pub client_id: Option<String>,
    pub client_secret_handle: Option<SecretHandleId>,
    pub configured_scopes: Vec<String>,
    pub prompt: Option<String>,
    pub client_name: String,
    pub url_policy: OAuthUrlPolicy,
    pub timeout: Duration,
    pub login_ttl_ms: u64,
    pub refresh_skew_ms: u64,
    pub max_step_up_attempts: u32,
}

impl McpOAuthCoordinatorConfig {
    /// Create a fail-closed, session- and domain-scoped coordinator configuration with strict
    /// SSRF defaults.
    pub fn new(
        server_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        server_url: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            server_id: server_id.into(),
            session_id,
            auth_domain,
            server_url: server_url.into(),
            redirect_uri: redirect_uri.into(),
            client_id: None,
            client_secret_handle: None,
            configured_scopes: Vec::new(),
            prompt: None,
            client_name: "oms-tool-mcp-bridge".to_owned(),
            url_policy: OAuthUrlPolicy::strict(),
            timeout: DEFAULT_OAUTH_TOKEN_TIMEOUT,
            login_ttl_ms: DEFAULT_OAUTH_LOGIN_TTL_MS,
            refresh_skew_ms: DEFAULT_OAUTH_REFRESH_SKEW_MS,
            max_step_up_attempts: DEFAULT_MAX_STEP_UP_ATTEMPTS,
        }
    }
}

struct CoordinatorAuthState {
    handle: Option<OAuthTokenHandle>,
    generation: u64,
}

/// Coordinates RFC 9728/8414 discovery, PKCE (`S256`) login, RFC 7591 DCR, proactive token
/// refresh, and automatic `insufficient_scope` step-up reauthorization while keeping ALL raw
/// secrets strictly isolated by `(SessionId, AuthorizationDomain, server_id)` inside
/// [`OAuthSecretBrokerStore`] (`R19`, `CS-34`, `CS-37`).
pub struct McpOAuthReauthCoordinator {
    config: McpOAuthCoordinatorConfig,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_store: Arc<dyn OAuthSecretBrokerStore>,
    epochs: HttpBrokerEpochs,
    clock: Arc<dyn OAuthClock>,
    auth_state: Mutex<CoordinatorAuthState>,
    auth_lock: Mutex<()>,
}

impl McpOAuthReauthCoordinator {
    /// Construct a validated [`McpOAuthReauthCoordinator`] using [`SystemOAuthClock`].
    pub fn new(
        config: McpOAuthCoordinatorConfig,
        broker: Arc<dyn HttpCredentialBroker>,
        secret_store: Arc<dyn OAuthSecretBrokerStore>,
        epochs: HttpBrokerEpochs,
    ) -> Result<Self, McpError> {
        validate_mcp_segment("server_id", &config.server_id)?;
        let _ = validate_oauth_url(&config.server_url, &config.url_policy)?;
        let _ = validate_oauth_redirect_uri(&config.redirect_uri)?;
        Ok(Self {
            config,
            broker,
            secret_store,
            epochs,
            clock: Arc::new(SystemOAuthClock),
            auth_state: Mutex::new(CoordinatorAuthState {
                handle: None,
                generation: 0,
            }),
            auth_lock: Mutex::new(()),
        })
    }

    /// Override the [`OAuthClock`] used for login TTL enforcement and token expiry timestamps
    /// (useful for deterministic testing).
    pub fn with_clock(mut self, clock: Arc<dyn OAuthClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Return the currently tracked non-secret [`OAuthTokenHandle`], if authenticated.
    pub async fn current_handle(&self) -> Option<OAuthTokenHandle> {
        self.auth_state.lock().await.handle.clone()
    }

    /// Seed an existing broker-backed [`OAuthTokenHandle`] (e.g. restored from durable metadata).
    pub async fn set_handle(&self, handle: OAuthTokenHandle) {
        let mut state = self.auth_state.lock().await;
        state.handle = Some(handle);
        state.generation = state.generation.saturating_add(1);
    }

    /// Run RFC 9728 + RFC 8414 / OIDC discovery for the configured MCP server, honoring any
    /// `resource_metadata` or `scope` hints present in `www_authenticate`.
    pub async fn discover(
        &self,
        www_authenticate: &[String],
    ) -> Result<OAuthDiscoveryResult, McpError> {
        let is_step_up = extract_insufficient_scope(www_authenticate).is_some();
        let options = OAuthDiscoveryOptions {
            resource_metadata_url: extract_resource_metadata_url(www_authenticate),
            auth_server_hint: None,
            // An `insufficient_scope` challenge lists missing scopes, not full baseline scopes;
            // keep discovery baseline from PRM and merge step-up scopes explicitly.
            challenge_scopes: if is_step_up {
                Vec::new()
            } else {
                extract_challenge_scopes(www_authenticate)
            },
            url_policy: self.config.url_policy.clone(),
            timeout: self.config.timeout,
        };
        discover_oauth_metadata(
            self.broker.as_ref(),
            &self.config.server_url,
            self.epochs,
            &options,
        )
        .await
    }

    /// Perform initial discovery + PKCE (`S256`) login (with optional RFC 7591 DCR) and store
    /// the resulting tokens strictly behind session-scoped [`SecretHandleId`] handles.
    pub async fn authenticate(
        &self,
        consent: &dyn OAuthConsentHandler,
        extra_scopes: &[String],
    ) -> Result<OAuthTokenHandle, McpError> {
        let _guard = self.auth_lock.lock().await;
        let discovered = self.discover(&[]).await?;
        let base_scopes = if self.config.configured_scopes.is_empty() {
            discovered.scopes.as_slice()
        } else {
            self.config.configured_scopes.as_slice()
        };
        let requested_scopes = merge_oauth_scopes(&[base_scopes, extra_scopes]);
        let handle = self
            .run_pkce_login(&discovered, requested_scopes, consent)
            .await?;
        self.store_handle(handle.clone()).await;
        Ok(handle)
    }

    /// Ensure the current brokered token handle is fresh according to this coordinator's clock,
    /// proactively refreshing via `refresh_token` when within `refresh_skew_ms`.
    pub async fn ensure_fresh_token(&self) -> Result<OAuthTokenHandle, McpError> {
        let _guard = self.auth_lock.lock().await;
        let now_unix_ms = self.clock.now_unix_ms();
        let current = self.auth_state.lock().await.handle.clone().ok_or_else(|| {
            McpError::OAuth("no active OAuth token handle; authenticate first".to_owned())
        })?;
        if !current.needs_refresh_at(now_unix_ms, self.config.refresh_skew_ms) {
            return Ok(current);
        }
        let refreshed = refresh_oauth_token_handle(
            &current,
            self.broker.as_ref(),
            self.secret_store.as_ref(),
            self.epochs,
            &self.config.url_policy,
            self.config.timeout,
            now_unix_ms,
        )
        .await?;
        self.store_handle(refreshed.clone()).await;
        Ok(refreshed)
    }

    /// Handle an HTTP `401` / `403` `WWW-Authenticate` challenge per RFC 6750 §3.1:
    /// - Rejects plain HTTP `403 Forbidden` lacking `error="insufficient_scope"` fail-closed.
    /// - Coalesces concurrent reauth stampedes inside `auth_lock`, returning
    ///   [`StepUpReauthOutcome::Reused`] if a concurrent caller already rotated/stepped up the
    ///   token.
    /// - For `error="insufficient_scope"`, discovers metadata, unions existing + baseline +
    ///   challenged scopes, runs PKCE step-up reauth via `consent`, and rotates brokered secrets.
    /// - For HTTP `401`, attempts `refresh_token` first (when available), falling back to PKCE
    ///   re-login.
    pub async fn handle_auth_challenge(
        &self,
        status: u16,
        www_authenticate: &[String],
        consent: &dyn OAuthConsentHandler,
    ) -> Result<StepUpReauthOutcome, McpError> {
        let (observed_generation, observed_scopes) = {
            let state = self.auth_state.lock().await;
            (
                state.generation,
                state
                    .handle
                    .as_ref()
                    .map_or_else(Vec::new, |handle| handle.granted_scopes.clone()),
            )
        };
        self.handle_auth_challenge_with_generation(
            status,
            www_authenticate,
            consent,
            observed_generation,
            &observed_scopes,
        )
        .await
    }

    async fn handle_auth_challenge_with_generation(
        &self,
        status: u16,
        www_authenticate: &[String],
        consent: &dyn OAuthConsentHandler,
        observed_generation: u64,
        observed_scopes: &[String],
    ) -> Result<StepUpReauthOutcome, McpError> {
        let step_up_challenge = extract_insufficient_scope(www_authenticate);
        if status == 403 && step_up_challenge.is_none() {
            return Err(McpError::OAuth(
                "HTTP 403 Forbidden without RFC 6750 insufficient_scope cannot trigger reauthorization"
                    .to_owned(),
            ));
        }
        if !matches!(status, 401 | 403) {
            return Err(McpError::OAuth(format!(
                "HTTP {status} is not a reauthorizable OAuth challenge"
            )));
        }

        let _guard = self.auth_lock.lock().await;
        let (existing, current_generation) = {
            let state = self.auth_state.lock().await;
            (state.handle.clone(), state.generation)
        };

        if let Some(step_up) = detect_step_up_reauth(
            www_authenticate,
            existing.as_ref(),
            &self.config.configured_scopes,
        ) {
            let mut discovered_opt: Option<OAuthDiscoveryResult> = None;

            if current_generation > observed_generation {
                if let Some(ref current) = existing {
                    let effective_required_scopes: &[String] =
                        if !step_up.requested_scopes.is_empty() {
                            step_up.requested_scopes.as_slice()
                        } else if !self.config.configured_scopes.is_empty() {
                            self.config.configured_scopes.as_slice()
                        } else {
                            let discovered = self.discover(www_authenticate).await?;
                            discovered_opt = Some(discovered);
                            discovered_opt
                                .as_ref()
                                .map_or(&[][..], |item| item.scopes.as_slice())
                        };

                    let can_reuse = if !step_up.requested_scopes.is_empty() {
                        scopes_cover_all(&current.granted_scopes, effective_required_scopes)
                    } else if !effective_required_scopes.is_empty() {
                        scopes_cover_all(&current.granted_scopes, effective_required_scopes)
                            && scopes_gained_new(observed_scopes, &current.granted_scopes)
                    } else {
                        // When RFC 6750 `insufficient_scope` omits `scope=` and neither
                        // configured nor discovered metadata defines required scopes, never treat
                        // a mere generation bump (e.g., 401 token refresh) without an expanded
                        // scope set as satisfying `insufficient_scope`.
                        scopes_strictly_expanded(observed_scopes, &current.granted_scopes)
                    };

                    if can_reuse {
                        return Ok(StepUpReauthOutcome::Reused {
                            handle: current.clone(),
                        });
                    }
                }
            }

            let discovered = match discovered_opt {
                Some(meta) => meta,
                None => self.discover(www_authenticate).await?,
            };
            let existing_scopes = existing
                .as_ref()
                .map_or(&[][..], |handle| handle.granted_scopes.as_slice());
            let base_scopes = if self.config.configured_scopes.is_empty() {
                discovered.scopes.as_slice()
            } else {
                self.config.configured_scopes.as_slice()
            };
            let merged_scopes =
                merge_oauth_scopes(&[existing_scopes, base_scopes, &step_up.requested_scopes]);
            let handle = self
                .run_pkce_login(&discovered, merged_scopes, consent)
                .await?;
            self.store_handle(handle.clone()).await;
            return Ok(StepUpReauthOutcome::SteppedUp {
                handle,
                added_scopes: step_up.requested_scopes,
            });
        }

        // Non-step-up HTTP 401: if a concurrent caller already rotated or reauthenticated the
        // token while we were awaiting the request or `auth_lock`, reuse that fresh handle.
        if current_generation > observed_generation {
            if let Some(current) = existing {
                return Ok(StepUpReauthOutcome::Reused { handle: current });
            }
        }

        if let Some(ref current) = existing {
            if current.can_refresh() {
                let now_unix_ms = self.clock.now_unix_ms();
                if let Ok(refreshed) = refresh_oauth_token_handle(
                    current,
                    self.broker.as_ref(),
                    self.secret_store.as_ref(),
                    self.epochs,
                    &self.config.url_policy,
                    self.config.timeout,
                    now_unix_ms,
                )
                .await
                {
                    self.store_handle(refreshed.clone()).await;
                    return Ok(StepUpReauthOutcome::Refreshed { handle: refreshed });
                }
            }
        }

        let discovered = self.discover(www_authenticate).await?;
        let scopes = if self.config.configured_scopes.is_empty() {
            discovered.scopes.clone()
        } else {
            self.config.configured_scopes.clone()
        };
        let handle = self.run_pkce_login(&discovered, scopes, consent).await?;
        self.store_handle(handle.clone()).await;
        Ok(StepUpReauthOutcome::Reauthenticated { handle })
    }

    /// Execute an MCP operation with automatic, bounded step-up reauthorization on reauthorizable
    /// [`McpError::AuthChallenge`] responses (`401`, or `403` carrying RFC 6750 §3.1
    /// `insufficient_scope`, `CS-37`).
    ///
    /// Plain HTTP `403 Forbidden` responses lacking `error="insufficient_scope"` fail immediately
    /// without attempting token refresh or interactive re-login.
    pub async fn execute_with_step_up<T, F, Fut>(
        &self,
        consent: &dyn OAuthConsentHandler,
        mut operation: F,
    ) -> Result<T, McpError>
    where
        F: FnMut(Option<SecretHandleId>) -> Fut,
        Fut: Future<Output = Result<T, McpError>>,
    {
        let max_attempts = self
            .config
            .max_step_up_attempts
            .min(HARD_MAX_STEP_UP_ATTEMPTS);

        for attempt in 0..=max_attempts {
            let (active_handle, observed_generation, observed_scopes) = {
                let state = self.auth_state.lock().await;
                (
                    state
                        .handle
                        .as_ref()
                        .map(|handle| handle.access_token_handle.clone()),
                    state.generation,
                    state
                        .handle
                        .as_ref()
                        .map_or_else(Vec::new, |handle| handle.granted_scopes.clone()),
                )
            };

            match operation(active_handle).await {
                Ok(value) => return Ok(value),
                Err(McpError::AuthChallenge {
                    status,
                    www_authenticate,
                    detail,
                }) => {
                    let is_reauthorizable = status == 401
                        || (status == 403
                            && extract_insufficient_scope(&www_authenticate).is_some());
                    if !is_reauthorizable || attempt >= max_attempts {
                        return Err(McpError::AuthChallenge {
                            status,
                            www_authenticate,
                            detail,
                        });
                    }
                    let _ = self
                        .handle_auth_challenge_with_generation(
                            status,
                            &www_authenticate,
                            consent,
                            observed_generation,
                            &observed_scopes,
                        )
                        .await?;
                }
                Err(other) => return Err(other),
            }
        }

        Err(McpError::OAuth(
            "step-up reauthorization retry budget exhausted".to_owned(),
        ))
    }

    /// Remove all session- and domain-scoped brokered secret handles associated with this
    /// coordinator and clear its active grant state.
    pub async fn logout(&self) -> Result<(), McpError> {
        let _guard = self.auth_lock.lock().await;
        let removed = {
            let mut state = self.auth_state.lock().await;
            state.generation = state.generation.saturating_add(1);
            state.handle.take()
        };
        if let Some(handle) = removed {
            self.secret_store
                .remove_secret(&handle.access_token_handle)
                .await?;
            if let Some(ref refresh) = handle.refresh_token_handle {
                self.secret_store.remove_secret(refresh).await?;
            }
            if let Some(ref secret) = handle.client_secret_handle {
                if self.config.client_secret_handle.as_ref() != Some(secret) {
                    self.secret_store.remove_secret(secret).await?;
                }
            }
        }
        // Defensively scrub session-scoped derived handles even if a prior re-login omitted a
        // refresh token or no handle was cached in memory.
        let derived_access = oauth_access_token_handle(
            self.config.session_id,
            &self.config.auth_domain,
            &self.config.server_id,
        )?;
        self.secret_store.remove_secret(&derived_access).await?;
        let derived_refresh = oauth_refresh_token_handle(
            self.config.session_id,
            &self.config.auth_domain,
            &self.config.server_id,
        )?;
        self.secret_store.remove_secret(&derived_refresh).await?;
        let derived_client_secret = oauth_client_secret_handle(
            self.config.session_id,
            &self.config.auth_domain,
            &self.config.server_id,
        )?;
        if self.config.client_secret_handle.as_ref() != Some(&derived_client_secret) {
            self.secret_store
                .remove_secret(&derived_client_secret)
                .await?;
        }
        Ok(())
    }

    async fn store_handle(&self, handle: OAuthTokenHandle) {
        let mut state = self.auth_state.lock().await;
        state.handle = Some(handle);
        state.generation = state.generation.saturating_add(1);
    }

    async fn run_pkce_login(
        &self,
        discovered: &OAuthDiscoveryResult,
        scopes: Vec<String>,
        consent: &dyn OAuthConsentHandler,
    ) -> Result<OAuthTokenHandle, McpError> {
        let existing = self.auth_state.lock().await.handle.clone();
        let reuse_existing_client = existing
            .as_ref()
            .is_some_and(|prev| same_authorization_server(prev, &discovered.authorization_server));

        if existing.is_some()
            && !reuse_existing_client
            && self.config.client_secret_handle.is_some()
        {
            return Err(McpError::OAuth(
                "authorization server changed; refusing to send configured client_secret to a different authorization server"
                    .to_owned(),
            ));
        }

        let client_id = self.config.client_id.clone().or_else(|| {
            reuse_existing_client
                .then(|| existing.as_ref().and_then(|item| item.client_id.clone()))
                .flatten()
        });
        let client_secret_handle = self.config.client_secret_handle.clone().or_else(|| {
            reuse_existing_client
                .then(|| {
                    existing
                        .as_ref()
                        .and_then(|item| item.client_secret_handle.clone())
                })
                .flatten()
        });

        let mut login_cfg = OAuthLoginConfig::new(
            &discovered.authorization_server.authorization_endpoint,
            &discovered.authorization_server.token_endpoint,
            &self.config.redirect_uri,
        );
        login_cfg.issuer = Some(discovered.authorization_server.issuer.clone());
        login_cfg.registration_endpoint = discovered
            .authorization_server
            .registration_endpoint
            .clone();
        login_cfg.client_id = client_id;
        login_cfg.client_secret_handle = client_secret_handle;
        login_cfg.scopes = scopes;
        login_cfg.resource = Some(discovered.resource.clone());
        login_cfg.resource_is_fallback = discovered.resource_is_fallback;
        login_cfg.prompt = self.config.prompt.clone();
        login_cfg.client_name = self.config.client_name.clone();
        login_cfg.url_policy = self.config.url_policy.clone();
        login_cfg.timeout = self.config.timeout;
        login_cfg.login_ttl_ms = self.config.login_ttl_ms;

        let mut flow = McpOAuthLoginFlow::new(
            &self.config.server_id,
            self.config.session_id,
            self.config.auth_domain.clone(),
            login_cfg,
        )?;

        let begin_instant = tokio::time::Instant::now();
        let begin_unix_ms = self.clock.now_unix_ms();
        let prompt = flow
            .begin(
                self.broker.as_ref(),
                self.secret_store.as_ref(),
                self.epochs,
                begin_unix_ms,
            )
            .await?;

        let consent_timeout = Duration::from_millis(
            self.config
                .login_ttl_ms
                .min(MAX_CONSENT_TIMER_MS)
                .saturating_add(1),
        );
        let callback = match tokio::time::timeout(consent_timeout, consent.authorize(&prompt)).await
        {
            Ok(Ok(code)) => code,
            Ok(Err(err)) => {
                flow.cancel(err.to_string());
                return Err(err);
            }
            Err(_elapsed) => {
                let reason = "OAuth PKCE login flow expired before callback arrived".to_owned();
                flow.cancel(reason.clone());
                return Err(McpError::OAuth(reason));
            }
        };

        let elapsed_ms = u64::try_from(begin_instant.elapsed().as_millis()).unwrap_or(u64::MAX);
        let complete_unix_ms = self
            .clock
            .now_unix_ms()
            .max(begin_unix_ms.saturating_add(elapsed_ms));
        let token_handle = flow
            .complete_callback(
                &callback,
                self.broker.as_ref(),
                self.secret_store.as_ref(),
                self.epochs,
                complete_unix_ms,
            )
            .await?;

        // If switching away from an earlier AS left a prior DCR client_secret unused, scrub it.
        if let Some(prev_secret) = existing
            .as_ref()
            .and_then(|prev| prev.client_secret_handle.as_ref())
        {
            if token_handle.client_secret_handle.as_ref() != Some(prev_secret)
                && self.config.client_secret_handle.as_ref() != Some(prev_secret)
            {
                self.secret_store.remove_secret(prev_secret).await?;
            }
        }

        Ok(token_handle)
    }
}

fn scopes_cover_all(granted: &[String], required: &[String]) -> bool {
    required
        .iter()
        .all(|req| granted.iter().any(|item| item == req))
}

fn scopes_gained_new(before: &[String], after: &[String]) -> bool {
    after
        .iter()
        .any(|granted| !before.iter().any(|prior| prior == granted))
}

fn scopes_strictly_expanded(before: &[String], after: &[String]) -> bool {
    scopes_cover_all(after, before) && scopes_gained_new(before, after)
}

fn same_authorization_server(
    existing: &OAuthTokenHandle,
    discovered: &AuthorizationServerMetadata,
) -> bool {
    if existing.token_endpoint != discovered.token_endpoint
        || existing.authorization_endpoint != discovered.authorization_endpoint
    {
        return false;
    }
    if let Some(existing_issuer) = existing.issuer.as_deref() {
        let norm_existing = normalize_issuer_url(existing_issuer);
        let norm_discovered = normalize_issuer_url(&discovered.issuer);
        norm_existing.is_some() && norm_existing == norm_discovered
    } else {
        let Ok(token_url) = Url::parse(&existing.token_endpoint) else {
            return false;
        };
        let Ok(issuer_url) = Url::parse(&discovered.issuer) else {
            return false;
        };
        token_url.origin() == issuer_url.origin()
    }
}
