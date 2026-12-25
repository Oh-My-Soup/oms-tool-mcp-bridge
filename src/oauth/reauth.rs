//! Automatic MCP OAuth step-up reauthorization coordinator for RFC 6750 §3.1
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` challenges (`R19`, `CS-34`,
//! `CS-37`).

use std::{collections::BTreeSet, future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::SecretHandleId;
use oms_sdk::HttpCredentialBroker;
use tokio::sync::Mutex;

use super::{
    credentials::{DEFAULT_OAUTH_REFRESH_SKEW_MS, OAuthSecretBrokerStore, OAuthTokenHandle},
    discovery::{
        MAX_OAUTH_SCOPES, OAuthDiscoveryOptions, OAuthDiscoveryResult, discover_oauth_metadata,
        extract_challenge_scopes, extract_insufficient_scope, extract_resource_metadata_url,
    },
    pkce::{
        DEFAULT_OAUTH_LOGIN_TTL_MS, DEFAULT_OAUTH_TOKEN_TIMEOUT, McpOAuthLoginFlow,
        OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthLoginConfig, refresh_oauth_token_handle,
    },
    url_guard::{OAuthUrlPolicy, validate_oauth_redirect_uri, validate_oauth_url},
};
use crate::{client::HttpBrokerEpochs, error::McpError, scope::validate_mcp_segment};

/// Default maximum automatic step-up / reauth retries per operation (`CS-37`).
pub const DEFAULT_MAX_STEP_UP_ATTEMPTS: u32 = 1;

/// Hard upper ceiling on automatic step-up / reauth retries per operation (`CS-37`).
pub const HARD_MAX_STEP_UP_ATTEMPTS: u32 = 3;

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
}

impl StepUpReauthOutcome {
    /// Borrow the resulting broker-backed [`OAuthTokenHandle`].
    pub const fn token_handle(&self) -> &OAuthTokenHandle {
        match self {
            Self::SteppedUp { handle, .. }
            | Self::Refreshed { handle }
            | Self::Reauthenticated { handle } => handle,
        }
    }
}

/// Configuration for [`McpOAuthReauthCoordinator`].
#[derive(Debug, Clone)]
pub struct McpOAuthCoordinatorConfig {
    pub server_id: String,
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
    /// Create a fail-closed coordinator configuration with strict SSRF policy.
    pub fn new(
        server_id: impl Into<String>,
        server_url: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            server_id: server_id.into(),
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

/// Coordinates RFC 9728/8414 discovery, PKCE (`S256`) login, RFC 7591 DCR, proactive token
/// refresh, and automatic `insufficient_scope` step-up reauthorization while keeping ALL raw
/// secrets exclusively inside [`OAuthSecretBrokerStore`] (`R19`, `CS-34`, `CS-37`).
pub struct McpOAuthReauthCoordinator {
    config: McpOAuthCoordinatorConfig,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_store: Arc<dyn OAuthSecretBrokerStore>,
    epochs: HttpBrokerEpochs,
    current_handle: Mutex<Option<OAuthTokenHandle>>,
    auth_lock: Mutex<()>,
}

impl McpOAuthReauthCoordinator {
    /// Construct a validated [`McpOAuthReauthCoordinator`].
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
            current_handle: Mutex::new(None),
            auth_lock: Mutex::new(()),
        })
    }

    /// Return the currently tracked non-secret [`OAuthTokenHandle`], if authenticated.
    pub async fn current_handle(&self) -> Option<OAuthTokenHandle> {
        self.current_handle.lock().await.clone()
    }

    /// Seed an existing broker-backed [`OAuthTokenHandle`] (e.g. restored from durable metadata).
    pub async fn set_handle(&self, handle: OAuthTokenHandle) {
        *self.current_handle.lock().await = Some(handle);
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
    /// the resulting tokens strictly behind opaque [`SecretHandleId`] handles.
    pub async fn authenticate(
        &self,
        consent: &dyn OAuthConsentHandler,
        extra_scopes: &[String],
        now_unix_ms: u64,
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
            .run_pkce_login(&discovered, requested_scopes, consent, now_unix_ms)
            .await?;
        *self.current_handle.lock().await = Some(handle.clone());
        Ok(handle)
    }

    /// Ensure the current brokered token handle is fresh at `now_unix_ms`, proactively refreshing
    /// via `refresh_token` when within `refresh_skew_ms`.
    pub async fn ensure_fresh_token(&self, now_unix_ms: u64) -> Result<OAuthTokenHandle, McpError> {
        let _guard = self.auth_lock.lock().await;
        let current = self.current_handle.lock().await.clone().ok_or_else(|| {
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
        *self.current_handle.lock().await = Some(refreshed.clone());
        Ok(refreshed)
    }

    /// Handle an HTTP `401` / `403` `WWW-Authenticate` challenge:
    /// - For `error="insufficient_scope"`, discovers metadata, unions existing + baseline +
    ///   challenged scopes, runs PKCE step-up reauth via `consent`, and rotates brokered secrets.
    /// - Otherwise, attempts `refresh_token` first (when available), falling back to PKCE re-login.
    pub async fn handle_auth_challenge(
        &self,
        www_authenticate: &[String],
        consent: &dyn OAuthConsentHandler,
        now_unix_ms: u64,
    ) -> Result<StepUpReauthOutcome, McpError> {
        let _guard = self.auth_lock.lock().await;
        let existing = self.current_handle.lock().await.clone();

        if let Some(step_up) = detect_step_up_reauth(
            www_authenticate,
            existing.as_ref(),
            &self.config.configured_scopes,
        ) {
            let discovered = self.discover(www_authenticate).await?;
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
                .run_pkce_login(&discovered, merged_scopes, consent, now_unix_ms)
                .await?;
            *self.current_handle.lock().await = Some(handle.clone());
            return Ok(StepUpReauthOutcome::SteppedUp {
                handle,
                added_scopes: step_up.requested_scopes,
            });
        }

        // Non-step-up 401/403: attempt brokered refresh first if we hold a refresh_token_handle.
        if let Some(ref current) = existing {
            if current.can_refresh() {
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
                    *self.current_handle.lock().await = Some(refreshed.clone());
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
        let handle = self
            .run_pkce_login(&discovered, scopes, consent, now_unix_ms)
            .await?;
        *self.current_handle.lock().await = Some(handle.clone());
        Ok(StepUpReauthOutcome::Reauthenticated { handle })
    }

    /// Execute an MCP operation with automatic, bounded step-up reauthorization on
    /// [`McpError::AuthChallenge`] (`401` / `403`, including `insufficient_scope`, `CS-37`).
    pub async fn execute_with_step_up<T, F, Fut>(
        &self,
        consent: &dyn OAuthConsentHandler,
        now_unix_ms: u64,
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
            let active_handle = self
                .current_handle
                .lock()
                .await
                .as_ref()
                .map(|handle| handle.access_token_handle.clone());

            match operation(active_handle).await {
                Ok(value) => return Ok(value),
                Err(McpError::AuthChallenge {
                    status,
                    www_authenticate,
                    detail,
                }) => {
                    if attempt >= max_attempts {
                        return Err(McpError::AuthChallenge {
                            status,
                            www_authenticate,
                            detail,
                        });
                    }
                    let _ = self
                        .handle_auth_challenge(&www_authenticate, consent, now_unix_ms)
                        .await?;
                }
                Err(other) => return Err(other),
            }
        }

        Err(McpError::OAuth(
            "step-up reauthorization retry budget exhausted".to_owned(),
        ))
    }

    /// Remove all brokered secret handles associated with the current grant and clear state.
    pub async fn logout(&self) -> Result<(), McpError> {
        let _guard = self.auth_lock.lock().await;
        let removed = self.current_handle.lock().await.take();
        if let Some(handle) = removed {
            self.secret_store
                .remove_secret(&handle.access_token_handle)
                .await?;
            if let Some(ref refresh) = handle.refresh_token_handle {
                self.secret_store.remove_secret(refresh).await?;
            }
            if let Some(ref secret) = handle.client_secret_handle {
                self.secret_store.remove_secret(secret).await?;
            }
        }
        Ok(())
    }

    async fn run_pkce_login(
        &self,
        discovered: &OAuthDiscoveryResult,
        scopes: Vec<String>,
        consent: &dyn OAuthConsentHandler,
        now_unix_ms: u64,
    ) -> Result<OAuthTokenHandle, McpError> {
        let existing = self.current_handle.lock().await.clone();
        let client_id = self
            .config
            .client_id
            .clone()
            .or_else(|| existing.as_ref().and_then(|item| item.client_id.clone()));
        let client_secret_handle = self.config.client_secret_handle.clone().or_else(|| {
            existing
                .as_ref()
                .and_then(|item| item.client_secret_handle.clone())
        });

        let mut login_cfg = OAuthLoginConfig::new(
            &discovered.authorization_server.authorization_endpoint,
            &discovered.authorization_server.token_endpoint,
            &self.config.redirect_uri,
        );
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

        let mut flow = McpOAuthLoginFlow::new(&self.config.server_id, login_cfg)?;
        let prompt = flow
            .begin(
                self.broker.as_ref(),
                self.secret_store.as_ref(),
                self.epochs,
                now_unix_ms,
            )
            .await?;
        let callback = consent.authorize(&prompt).await?;
        flow.complete_callback(
            &callback,
            self.broker.as_ref(),
            self.secret_store.as_ref(),
            self.epochs,
            now_unix_ms,
        )
        .await
    }
}
