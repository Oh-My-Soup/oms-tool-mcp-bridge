//! OAuth 2.0 / OIDC PKCE (`S256`) login flow state machine, RFC 7591 dynamic client
//! registration, callback parsing, and brokered `refresh_token` rotation (`CS-34`, `CS-36`,
//! `CS-37`, `R19`).

use std::{fmt, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oms_contracts::{AuthorizationDomain, SecretHandleId, SessionId};
use oms_sdk::HttpCredentialBroker;
use sha2::{Digest, Sha256};
use url::{Url, form_urlencoded};
use zeroize::Zeroize;

pub use super::token_exchange::refresh_oauth_token_handle;
use super::{
    credentials::{
        OAuthSecretBrokerStore, OAuthTokenHandle, RedactedSecret, constant_time_eq,
        oauth_access_token_handle, oauth_client_secret_handle, oauth_refresh_token_handle,
    },
    dcr::{DynamicClientRegistrationRequest, register_dynamic_client},
    token_exchange::{
        ZeroizeBytes, estimate_encoded_form_capacity, filter_resource_indicator,
        post_token_request, sanitize_short_diagnostic,
    },
    url_guard::{OAuthUrlPolicy, validate_oauth_redirect_uri, validate_oauth_url},
};
use crate::{client::HttpBrokerEpochs, error::McpError, scope::validate_mcp_segment};

/// Default TTL for an in-flight PKCE authorization callback (5 minutes, `CS-37`).
pub const DEFAULT_OAUTH_LOGIN_TTL_MS: u64 = 5 * 60 * 1000;

/// Hard maximum response size accepted from an OAuth token endpoint (64 KiB, `CS-37`).
pub const MAX_OAUTH_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// Default inferred access-token lifetime in seconds when the token server omits `expires_in`.
pub(super) const DEFAULT_INFERRED_EXPIRES_IN_SECS: u64 = 3600;

/// Default HTTP timeout for token exchange, token refresh, and DCR requests.
pub const DEFAULT_OAUTH_TOKEN_TIMEOUT: Duration = Duration::from_secs(15);

/// Validated PKCE (`S256`, RFC 7636) verifier + challenge pair.
///
/// Always redacts the secret `code_verifier` in [`fmt::Debug`] and [`fmt::Display`] (`R19`).
#[derive(Clone)]
pub struct PkcePair {
    verifier: RedactedSecret,
    challenge: String,
}

impl fmt::Debug for PkcePair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PkcePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .field("method", &"S256")
            .finish()
    }
}

impl fmt::Display for PkcePair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PkcePair(method=S256, verifier=[REDACTED])")
    }
}

impl PkcePair {
    /// Generate a fresh cryptographic PKCE (`S256`) verifier and challenge using OS entropy.
    pub fn generate() -> Result<Self, McpError> {
        let mut entropy = [0_u8; 32];
        getrandom::fill(&mut entropy)
            .map_err(|err| McpError::OAuth(format!("OS CSPRNG failure generating PKCE: {err}")))?;
        let verifier = URL_SAFE_NO_PAD.encode(entropy);
        entropy.zeroize();
        Self::from_verifier(verifier)
    }

    /// Construct a PKCE (`S256`) pair from an explicit RFC 7636 verifier string (`43..=128`
    /// unreserved ASCII characters `[A-Za-z0-9\-._~]`).
    pub fn from_verifier(raw_verifier: impl Into<String>) -> Result<Self, McpError> {
        let mut verifier_str = raw_verifier.into();
        if !(43..=128).contains(&verifier_str.len()) {
            verifier_str.zeroize();
            return Err(McpError::OAuth(
                "PKCE code_verifier must be between 43 and 128 characters".to_owned(),
            ));
        }
        if !verifier_str
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
        {
            verifier_str.zeroize();
            return Err(McpError::OAuth(
                "PKCE code_verifier contains invalid characters (RFC 7636 §4.1)".to_owned(),
            ));
        }
        let digest = Sha256::digest(verifier_str.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        let verifier = RedactedSecret::new(verifier_str)?;
        Ok(Self {
            verifier,
            challenge,
        })
    }

    /// Base64url-encoded SHA-256 `code_challenge`.
    pub fn code_challenge(&self) -> &str {
        &self.challenge
    }

    /// PKCE code challenge method (`"S256"`).
    pub const fn code_challenge_method(&self) -> &'static str {
        "S256"
    }

    /// Expose the secret `code_verifier` strictly for token exchange.
    pub fn verifier(&self) -> &RedactedSecret {
        &self.verifier
    }
}

/// Generate a cryptographically random URL-safe OAuth CSRF `state` token (256 bits).
pub fn generate_oauth_state() -> Result<String, McpError> {
    let mut entropy = [0_u8; 32];
    getrandom::fill(&mut entropy)
        .map_err(|err| McpError::OAuth(format!("OS CSPRNG failure generating state: {err}")))?;
    let state = URL_SAFE_NO_PAD.encode(entropy);
    entropy.zeroize();
    Ok(state)
}

/// Configuration for a single [`McpOAuthLoginFlow`] PKCE (`S256`) session.
#[derive(Debug, Clone)]
pub struct OAuthLoginConfig {
    pub issuer: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_handle: Option<SecretHandleId>,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    pub resource_is_fallback: bool,
    pub prompt: Option<String>,
    pub client_name: String,
    pub url_policy: OAuthUrlPolicy,
    pub timeout: Duration,
    pub login_ttl_ms: u64,
}

impl OAuthLoginConfig {
    /// Construct a validated PKCE login config with strict SSRF defaults.
    pub fn new(
        authorization_endpoint: impl Into<String>,
        token_endpoint: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer: None,
            authorization_endpoint: authorization_endpoint.into(),
            token_endpoint: token_endpoint.into(),
            registration_endpoint: None,
            client_id: None,
            client_secret_handle: None,
            redirect_uri: redirect_uri.into(),
            scopes: Vec::new(),
            resource: None,
            resource_is_fallback: false,
            prompt: None,
            client_name: "oms-tool-mcp-bridge".to_owned(),
            url_policy: OAuthUrlPolicy::strict(),
            timeout: DEFAULT_OAUTH_TOKEN_TIMEOUT,
            login_ttl_ms: DEFAULT_OAUTH_LOGIN_TTL_MS,
        }
    }
}

/// Non-secret authorization prompt returned by [`McpOAuthLoginFlow::begin`] so the caller or UI
/// can direct the user to the authorization server. Never exposes the PKCE `code_verifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthAuthorizationPrompt {
    pub authorization_url: String,
    pub state: String,
    pub redirect_uri: String,
    pub client_id: Option<String>,
    pub requested_scopes: Vec<String>,
}

/// Authorization code and CSRF `state` parsed from an OAuth redirect callback.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuthCallbackCode {
    pub code: RedactedSecret,
    pub state: String,
}

impl fmt::Debug for OAuthCallbackCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OAuthCallbackCode")
            .field("code", &"[REDACTED]")
            .field("state", &self.state)
            .finish()
    }
}

/// Parse an OAuth authorization redirect callback URL and extract `code` + `state` (or surface
/// provider `error` / `error_description` fail-closed).
pub fn parse_oauth_callback_url(raw_callback_url: &str) -> Result<OAuthCallbackCode, McpError> {
    let parsed = Url::parse(raw_callback_url)
        .map_err(|err| McpError::OAuth(format!("invalid OAuth callback URL: {err}")))?;
    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut error: Option<String> = None;
    let mut error_description: Option<String> = None;

    for (key, val) in parsed.query_pairs() {
        match key.as_ref() {
            "code" => code = Some(val.into_owned()),
            "state" => state = Some(val.into_owned()),
            "error" => error = Some(val.into_owned()),
            "error_description" => error_description = Some(val.into_owned()),
            _ => {}
        }
    }

    if let Some(err_code) = error {
        if let Some(ref mut raw_code) = code {
            raw_code.zeroize();
        }
        let desc = error_description
            .as_deref()
            .map(sanitize_short_diagnostic)
            .filter(|val| !val.is_empty());
        let safe_code = sanitize_short_diagnostic(&err_code);
        return Err(McpError::OAuth(match desc {
            Some(detail) => format!("authorization server denied request: {safe_code} ({detail})"),
            None => format!("authorization server denied request: {safe_code}"),
        }));
    }

    let Some(raw_state) = state.filter(|val| !val.is_empty()) else {
        if let Some(ref mut raw_code) = code {
            raw_code.zeroize();
        }
        return Err(McpError::OAuth(
            "OAuth callback missing CSRF `state`".to_owned(),
        ));
    };
    let raw_code = code
        .filter(|val| !val.is_empty())
        .ok_or_else(|| McpError::OAuth("OAuth callback missing authorization `code`".to_owned()))?;

    Ok(OAuthCallbackCode {
        code: RedactedSecret::new(raw_code)?,
        state: raw_state,
    })
}

/// Public observable state of [`McpOAuthLoginFlow`] (contains zero raw secrets!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuthLoginState {
    Initialized,
    AwaitingCallback {
        authorization_url: String,
        redirect_uri: String,
        client_id: Option<String>,
        created_at_unix_ms: u64,
    },
    Completed {
        token_handle: OAuthTokenHandle,
    },
    Failed {
        reason: String,
    },
}

enum PendingClientSecret {
    None,
    ExistingHandle(SecretHandleId),
    PendingDcr(RedactedSecret),
}

struct PendingPkceSession {
    pkce: PkcePair,
    expected_state: String,
    client_id: Option<String>,
    client_secret: PendingClientSecret,
    effective_resource: Option<String>,
    requested_scopes: Vec<String>,
    created_at_unix_ms: u64,
}

/// Explicit PKCE (`S256`) OAuth 2.0 / OIDC login flow state machine with RFC 7591 dynamic client
/// registration, constant-time CSRF `state` verification, replay-proof one-shot verifier
/// consumption, and session-scoped brokered [`SecretHandleId`] storage (`R19`, `CS-34`).
pub struct McpOAuthLoginFlow {
    server_id: String,
    session_id: SessionId,
    auth_domain: AuthorizationDomain,
    config: OAuthLoginConfig,
    state: OAuthLoginState,
    pending: Option<PendingPkceSession>,
}

impl fmt::Debug for McpOAuthLoginFlow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpOAuthLoginFlow")
            .field("server_id", &self.server_id)
            .field("session_id", &self.session_id)
            .field("auth_domain", &self.auth_domain)
            .field("state", &self.state)
            .field("has_pending_pkce", &self.pending.is_some())
            .finish_non_exhaustive()
    }
}

impl McpOAuthLoginFlow {
    /// Construct a fresh session- and domain-scoped PKCE login flow state machine in
    /// [`OAuthLoginState::Initialized`].
    pub fn new(
        server_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        config: OAuthLoginConfig,
    ) -> Result<Self, McpError> {
        let server_id = server_id.into();
        validate_mcp_segment("server_id", &server_id)?;
        if let Some(ref issuer) = config.issuer {
            let _ = validate_oauth_url(issuer, &config.url_policy)?;
        }
        let _ = validate_oauth_url(&config.authorization_endpoint, &config.url_policy)?;
        let _ = validate_oauth_url(&config.token_endpoint, &config.url_policy)?;
        if let Some(ref reg_ep) = config.registration_endpoint {
            let _ = validate_oauth_url(reg_ep, &config.url_policy)?;
        }
        let _ = validate_oauth_redirect_uri(&config.redirect_uri)?;
        if let Some(ref resource) = config.resource {
            let _ = validate_oauth_url(resource, &config.url_policy)?;
        }

        Ok(Self {
            server_id,
            session_id,
            auth_domain,
            config,
            state: OAuthLoginState::Initialized,
            pending: None,
        })
    }

    /// Inspect the current non-secret state machine status.
    pub const fn state(&self) -> &OAuthLoginState {
        &self.state
    }

    /// Transition `Initialized -> AwaitingCallback`:
    /// 1. Optionally performs RFC 7591 Dynamic Client Registration when `client_id` is absent and
    ///    `registration_endpoint` is advertised (holding any issued `client_secret` transiently
    ///    until [`Self::complete_callback`] succeeds so aborted logins never corrupt or orphan
    ///    stored credentials).
    /// 2. Generates a fresh PKCE (`S256`) verifier/challenge and CSRF `state`.
    /// 3. Builds the authorization URL without exposing the secret `code_verifier`.
    pub async fn begin(
        &mut self,
        broker: &dyn HttpCredentialBroker,
        secret_store: &dyn OAuthSecretBrokerStore,
        epochs: HttpBrokerEpochs,
        now_unix_ms: u64,
    ) -> Result<OAuthAuthorizationPrompt, McpError> {
        let _ = secret_store;
        if !matches!(self.state, OAuthLoginState::Initialized) {
            return Err(McpError::OAuth(
                "PKCE login flow can only begin from Initialized state".to_owned(),
            ));
        }

        let mut client_id = self.config.client_id.clone().filter(|val| !val.is_empty());
        let mut client_secret = match self.config.client_secret_handle.clone() {
            Some(handle) => PendingClientSecret::ExistingHandle(handle),
            None => PendingClientSecret::None,
        };

        if client_id.is_none() {
            if let Some(ref reg_url) = self.config.registration_endpoint {
                let dcr_req = DynamicClientRegistrationRequest::native_pkce(
                    &self.config.client_name,
                    &self.config.redirect_uri,
                    &self.config.scopes,
                )?;
                let registered = match register_dynamic_client(
                    broker,
                    reg_url,
                    &dcr_req,
                    epochs,
                    &self.config.url_policy,
                    self.config.timeout,
                )
                .await
                {
                    Ok(resp) => resp,
                    Err(err) => {
                        self.state = OAuthLoginState::Failed {
                            reason: err.to_string(),
                        };
                        return Err(err);
                    }
                };
                client_id = Some(registered.client_id);
                client_secret = registered
                    .client_secret
                    .map_or(PendingClientSecret::None, PendingClientSecret::PendingDcr);
            }
        }

        let pkce = PkcePair::generate()?;
        let state_token = generate_oauth_state()?;
        let effective_resource = filter_resource_indicator(
            self.config.resource.as_deref(),
            &self.config.authorization_endpoint,
            self.config.resource_is_fallback,
        );

        let mut auth_url = Url::parse(&self.config.authorization_endpoint)
            .map_err(|err| McpError::OAuth(format!("invalid authorization_endpoint: {err}")))?;
        {
            let mut pairs = auth_url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            if let Some(ref cid) = client_id {
                pairs.append_pair("client_id", cid);
            }
            pairs.append_pair("redirect_uri", &self.config.redirect_uri);
            pairs.append_pair("state", &state_token);
            pairs.append_pair("code_challenge", pkce.code_challenge());
            pairs.append_pair("code_challenge_method", pkce.code_challenge_method());
            if !self.config.scopes.is_empty() {
                pairs.append_pair("scope", &self.config.scopes.join(" "));
            }
            let effective_prompt = self.config.prompt.as_deref().or_else(|| {
                self.config
                    .scopes
                    .iter()
                    .any(|scope| scope == "offline_access")
                    .then_some("consent")
            });
            if let Some(prompt_val) = effective_prompt.filter(|val| !val.is_empty()) {
                pairs.append_pair("prompt", prompt_val);
            }
            if let Some(ref res_uri) = effective_resource {
                pairs.append_pair("resource", res_uri);
            }
        }

        let authorization_url = auth_url.to_string();
        let prompt = OAuthAuthorizationPrompt {
            authorization_url: authorization_url.clone(),
            state: state_token.clone(),
            redirect_uri: self.config.redirect_uri.clone(),
            client_id: client_id.clone(),
            requested_scopes: self.config.scopes.clone(),
        };

        self.pending = Some(PendingPkceSession {
            pkce,
            expected_state: state_token,
            client_id: client_id.clone(),
            client_secret,
            effective_resource,
            requested_scopes: self.config.scopes.clone(),
            created_at_unix_ms: now_unix_ms,
        });
        self.state = OAuthLoginState::AwaitingCallback {
            authorization_url,
            redirect_uri: self.config.redirect_uri.clone(),
            client_id,
            created_at_unix_ms: now_unix_ms,
        };

        Ok(prompt)
    }

    /// Transition `AwaitingCallback -> Completed` (or `Failed`):
    /// 1. Consumes the one-shot PKCE verifier immediately (replay-proof).
    /// 2. Enforces login TTL and verifies CSRF `state` in constant time.
    /// 3. Exchanges `code` + `code_verifier` at `token_endpoint` strictly through `broker`.
    /// 4. Stores returned `access_token` / `refresh_token` strictly behind opaque
    ///    [`SecretHandleId`] handles in `secret_store` and returns [`OAuthTokenHandle`].
    pub async fn complete_callback(
        &mut self,
        callback: &OAuthCallbackCode,
        broker: &dyn HttpCredentialBroker,
        secret_store: &dyn OAuthSecretBrokerStore,
        epochs: HttpBrokerEpochs,
        now_unix_ms: u64,
    ) -> Result<OAuthTokenHandle, McpError> {
        let Some(pending) = self.pending.take() else {
            return Err(McpError::OAuth(
                "PKCE login flow is not in AwaitingCallback state".to_owned(),
            ));
        };

        if now_unix_ms.saturating_sub(pending.created_at_unix_ms) > self.config.login_ttl_ms {
            let reason = "OAuth PKCE login flow expired before callback arrived".to_owned();
            self.state = OAuthLoginState::Failed {
                reason: reason.clone(),
            };
            return Err(McpError::OAuth(reason));
        }

        if !constant_time_eq(callback.state.as_bytes(), pending.expected_state.as_bytes()) {
            let reason = "OAuth CSRF state mismatch rejected".to_owned();
            self.state = OAuthLoginState::Failed {
                reason: reason.clone(),
            };
            return Err(McpError::OAuth(reason));
        }

        let token_url =
            match validate_oauth_url(&self.config.token_endpoint, &self.config.url_policy) {
                Ok(url) => url,
                Err(err) => {
                    self.state = OAuthLoginState::Failed {
                        reason: err.to_string(),
                    };
                    return Err(err);
                }
            };

        let (client_secret, existing_secret_handle, commit_dcr_secret) = match pending.client_secret
        {
            PendingClientSecret::None => (None, None, false),
            PendingClientSecret::ExistingHandle(handle) => {
                let secret = match secret_store.get_secret(&handle).await {
                    Ok(Some(secret)) => secret,
                    Ok(None) => {
                        let reason =
                            "OAuth client secret missing from credential broker".to_owned();
                        self.state = OAuthLoginState::Failed {
                            reason: reason.clone(),
                        };
                        return Err(McpError::OAuth(reason));
                    }
                    Err(err) => {
                        self.state = OAuthLoginState::Failed {
                            reason: err.to_string(),
                        };
                        return Err(err);
                    }
                };
                (Some(secret), Some(handle), false)
            }
            PendingClientSecret::PendingDcr(secret) => (Some(secret), None, true),
        };

        // Pre-size the form buffer to avoid reallocations that could leave secret copies on the heap.
        let form_cap = estimate_encoded_form_capacity(&[
            ("grant_type", "authorization_code"),
            ("code", callback.code.expose()),
            ("redirect_uri", &self.config.redirect_uri),
            ("code_verifier", pending.pkce.verifier().expose()),
            (
                "client_id",
                pending.client_id.as_deref().unwrap_or_default(),
            ),
            (
                "client_secret",
                client_secret.as_ref().map_or("", RedactedSecret::expose),
            ),
            (
                "resource",
                pending.effective_resource.as_deref().unwrap_or_default(),
            ),
        ]);
        let mut form = form_urlencoded::Serializer::new(String::with_capacity(form_cap));
        form.append_pair("grant_type", "authorization_code");
        form.append_pair("code", callback.code.expose());
        form.append_pair("redirect_uri", &self.config.redirect_uri);
        form.append_pair("code_verifier", pending.pkce.verifier().expose());
        if let Some(ref cid) = pending.client_id {
            form.append_pair("client_id", cid);
        }
        if let Some(ref secret) = client_secret {
            form.append_pair("client_secret", secret.expose());
        }
        if let Some(ref resource) = pending.effective_resource {
            form.append_pair("resource", resource);
        }
        let body = ZeroizeBytes(form.finish().into_bytes());

        let token_resp = match post_token_request(
            broker,
            &token_url,
            body,
            epochs,
            &self.config.url_policy,
            self.config.timeout,
            now_unix_ms,
        )
        .await
        {
            Ok(parsed) => parsed,
            Err(err) => {
                self.state = OAuthLoginState::Failed {
                    reason: err.to_string(),
                };
                return Err(err);
            }
        };

        let commit_result: Result<
            (
                SecretHandleId,
                Option<SecretHandleId>,
                Option<SecretHandleId>,
            ),
            McpError,
        > = async {
            let access_handle =
                oauth_access_token_handle(self.session_id, &self.auth_domain, &self.server_id)?;
            let refresh_handle_id =
                oauth_refresh_token_handle(self.session_id, &self.auth_domain, &self.server_id)?;
            let dcr_secret_handle = if commit_dcr_secret {
                Some(oauth_client_secret_handle(
                    self.session_id,
                    &self.auth_domain,
                    &self.server_id,
                )?)
            } else {
                None
            };

            secret_store
                .put_secret(&access_handle, token_resp.access_token)
                .await?;

            let refresh_handle = if let Some(refresh_secret) = token_resp.refresh_token {
                secret_store
                    .put_secret(&refresh_handle_id, refresh_secret)
                    .await?;
                Some(refresh_handle_id)
            } else {
                // Re-login omitting `refresh_token` must scrub any prior stored refresh token so it
                // cannot remain orphaned in `secret_store` even after logout.
                secret_store.remove_secret(&refresh_handle_id).await?;
                None
            };

            let client_secret_handle = match (dcr_secret_handle, client_secret) {
                (Some(handle), Some(secret)) => {
                    secret_store.put_secret(&handle, secret).await?;
                    Some(handle)
                }
                _ => existing_secret_handle,
            };

            Ok((access_handle, refresh_handle, client_secret_handle))
        }
        .await;

        let (access_handle, refresh_handle, client_secret_handle) = match commit_result {
            Ok(handles) => handles,
            Err(err) => {
                self.state = OAuthLoginState::Failed {
                    reason: err.to_string(),
                };
                return Err(err);
            }
        };

        let granted_scopes = if token_resp.granted_scopes.is_empty() {
            pending.requested_scopes
        } else {
            token_resp.granted_scopes
        };

        let token_handle = OAuthTokenHandle {
            access_token_handle: access_handle,
            refresh_token_handle: refresh_handle,
            client_secret_handle,
            client_id: pending.client_id,
            issuer: self.config.issuer.clone(),
            token_endpoint: self.config.token_endpoint.clone(),
            authorization_endpoint: self.config.authorization_endpoint.clone(),
            resource: pending.effective_resource,
            resource_is_fallback: self.config.resource_is_fallback,
            granted_scopes,
            expires_at_unix_ms: token_resp.expires_at_unix_ms,
            expires_inferred: token_resp.expires_inferred,
        };

        self.state = OAuthLoginState::Completed {
            token_handle: token_handle.clone(),
        };
        Ok(token_handle)
    }

    /// Explicitly cancel an in-flight login flow, immediately scrubbing the pending PKCE verifier.
    pub fn cancel(&mut self, reason: impl Into<String>) {
        self.pending = None;
        self.state = OAuthLoginState::Failed {
            reason: reason.into(),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector_and_redacts_verifier() {
        // RFC 7636 Appendix B test vector:
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let pair = PkcePair::from_verifier(verifier).unwrap();
        assert_eq!(pair.code_challenge(), expected_challenge);
        assert_eq!(pair.code_challenge_method(), "S256");

        let debug_text = format!("{pair:?}");
        let display_text = format!("{pair}");
        assert!(!debug_text.contains(verifier));
        assert!(!display_text.contains(verifier));
        assert!(debug_text.contains("[REDACTED]"));

        // Fresh generated pair meets RFC 7636 length & charset rules.
        let generated = PkcePair::generate().unwrap();
        assert_eq!(generated.verifier().len(), 43);
        assert_eq!(generated.code_challenge().len(), 43);
        assert_ne!(generated.verifier().expose(), verifier);
    }

    #[test]
    fn oauth_callback_parser_extracts_code_and_state_and_redacts_code() {
        let cb = parse_oauth_callback_url(
            "http://127.0.0.1:4321/callback?code=secret-auth-code-123&state=csrf-token-xyz",
        )
        .unwrap();
        assert_eq!(cb.code.expose(), "secret-auth-code-123");
        assert_eq!(cb.state, "csrf-token-xyz");
        assert!(!format!("{cb:?}").contains("secret-auth-code-123"));

        let err = parse_oauth_callback_url(
            "http://127.0.0.1:4321/callback?error=access_denied&error_description=user+declined",
        )
        .unwrap_err();
        assert!(matches!(err, McpError::OAuth(msg) if msg.contains("access_denied")));
    }
}
