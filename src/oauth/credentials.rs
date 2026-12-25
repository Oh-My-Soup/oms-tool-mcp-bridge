//! Brokered OAuth secret handles and zero-leak secret redaction (`R19`, `CS-27`, `CS-54`,
//! `CS-56`).
//!
//! Raw OAuth tokens (access tokens, refresh tokens, client secrets, PKCE verifiers) are NEVER
//! stored inside MCP client structs or rendered in [`fmt::Debug`] / [`fmt::Display`]. Instead,
//! all token material is stored behind opaque [`SecretHandleId`] handles managed by an
//! [`OAuthSecretBrokerStore`].

use std::{collections::BTreeMap, fmt};

use async_trait::async_trait;
use oms_contracts::{AuthorizationDomain, SecretHandleId, SessionId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{error::McpError, scope::validate_mcp_segment};

/// Hard maximum number of secret handles stored inside [`InMemoryOAuthSecretStore`] (`CS-37`).
pub const MAX_STORED_SECRET_HANDLES: usize = 512;

/// Hard maximum byte length of a single secret stored in an [`OAuthSecretBrokerStore`] (`CS-37`).
pub const MAX_OAUTH_SECRET_BYTES: usize = 16 * 1024;

/// Default proactive refresh skew window before access-token expiry (5 minutes).
pub const DEFAULT_OAUTH_REFRESH_SKEW_MS: u64 = 5 * 60 * 1000;

/// Transient wrapper around sensitive OAuth secret bytes (access tokens, refresh tokens,
/// client secrets, PKCE verifiers) that redacts itself unconditionally in [`fmt::Debug`] and
/// [`fmt::Display`] (`R19`, `CS-54`, `CS-56`), compares in constant time via [`PartialEq`],
/// and scrubs its heap buffer with volatile [`zeroize::Zeroize`] writes on [`Drop`].
#[derive(Clone)]
pub struct RedactedSecret {
    bytes: Vec<u8>,
}

impl RedactedSecret {
    /// Wrap a non-empty bounded UTF-8 secret value.
    pub fn new(raw: impl Into<String>) -> Result<Self, McpError> {
        let mut text = raw.into();
        if text.is_empty() || text.len() > MAX_OAUTH_SECRET_BYTES {
            text.zeroize();
            return Err(McpError::OAuth(format!(
                "OAuth secret must be 1..={MAX_OAUTH_SECRET_BYTES} bytes"
            )));
        }
        if text
            .bytes()
            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            text.zeroize();
            return Err(McpError::OAuth(
                "OAuth secret contains forbidden NUL or newline bytes".to_owned(),
            ));
        }
        Ok(Self {
            bytes: text.into_bytes(),
        })
    }

    /// Expose the secret string strictly at the credential-broker boundary.
    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or_default()
    }

    /// Byte length of the underlying secret.
    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the secret is empty.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl PartialEq for RedactedSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for RedactedSecret {}

impl Drop for RedactedSecret {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for RedactedSecret {}

/// Constant-time byte-slice equality avoiding early exit on content mismatch.
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let len_diff = left.len() ^ right.len();
    let max_len = left.len().max(right.len());
    let mut diff = u8::from(len_diff != 0);
    for idx in 0..max_len {
        let lhs = left.get(idx).copied().unwrap_or(0);
        let rhs = right.get(idx).copied().unwrap_or(0);
        diff |= std::hint::black_box(lhs ^ rhs);
    }
    std::hint::black_box(diff) == 0
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Non-secret OAuth grant metadata referencing all secret material strictly by opaque
/// [`SecretHandleId`] handles (`R19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthTokenHandle {
    /// Opaque broker handle for the bearer access token passed in `HttpBrokerRequest`.
    pub access_token_handle: SecretHandleId,
    /// Optional opaque broker handle for the refresh token (never leaves the broker boundary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token_handle: Option<SecretHandleId>,
    /// Optional opaque broker handle for a configured or dynamically registered client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_handle: Option<SecretHandleId>,
    /// Non-secret OAuth `client_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Optional RFC 8414 / OIDC authorization server issuer URL anchoring client credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Token endpoint URL used for `refresh_token` grants.
    pub token_endpoint: String,
    /// Authorization endpoint URL (issuer anchor for RFC 8707 resource filtering).
    pub authorization_endpoint: String,
    /// Optional RFC 8707 resource indicator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Whether `resource` was synthesized as a fallback from the server URL rather than
    /// explicitly advertised by metadata.
    #[serde(default)]
    pub resource_is_fallback: bool,
    /// Space-separated scopes granted to this token handle.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_scopes: Vec<String>,
    /// Access token expiry timestamp in Unix milliseconds.
    pub expires_at_unix_ms: u64,
    /// `true` when the token server omitted `expires_in` and expiry was inferred.
    #[serde(default)]
    pub expires_inferred: bool,
}

impl OAuthTokenHandle {
    /// Returns `true` when `now_unix_ms + skew_ms >= expires_at_unix_ms` (checked via saturating
    /// arithmetic, `CS-36`).
    pub const fn needs_refresh_at(&self, now_unix_ms: u64, skew_ms: u64) -> bool {
        now_unix_ms.saturating_add(skew_ms) >= self.expires_at_unix_ms
    }

    /// Returns `true` when this handle references a refresh token in the secret broker.
    pub const fn can_refresh(&self) -> bool {
        self.refresh_token_handle.is_some()
    }
}

/// Derive a deterministic, session- and domain-isolated opaque access-token [`SecretHandleId`]
/// (`R19`, `CS-27`).
pub fn oauth_access_token_handle(
    session_id: SessionId,
    auth_domain: &AuthorizationDomain,
    server_id: &str,
) -> Result<SecretHandleId, McpError> {
    derive_scoped_oauth_handle("mcp-oauth-access", session_id, auth_domain, server_id)
}

/// Derive a deterministic, session- and domain-isolated opaque refresh-token [`SecretHandleId`]
/// (`R19`, `CS-27`).
pub fn oauth_refresh_token_handle(
    session_id: SessionId,
    auth_domain: &AuthorizationDomain,
    server_id: &str,
) -> Result<SecretHandleId, McpError> {
    derive_scoped_oauth_handle("mcp-oauth-refresh", session_id, auth_domain, server_id)
}

/// Derive a deterministic, session- and domain-isolated opaque client-secret [`SecretHandleId`]
/// (`R19`, `CS-27`).
pub fn oauth_client_secret_handle(
    session_id: SessionId,
    auth_domain: &AuthorizationDomain,
    server_id: &str,
) -> Result<SecretHandleId, McpError> {
    derive_scoped_oauth_handle(
        "mcp-oauth-client-secret",
        session_id,
        auth_domain,
        server_id,
    )
}

fn derive_scoped_oauth_handle(
    prefix: &str,
    session_id: SessionId,
    auth_domain: &AuthorizationDomain,
    server_id: &str,
) -> Result<SecretHandleId, McpError> {
    validate_mcp_segment("server_id", server_id)?;
    let mut hasher = Sha256::new();
    hasher.update(b"oms-mcp-oauth-handle-v1\0");
    hasher.update(session_id.as_u64().to_be_bytes());
    let domain_bytes = auth_domain.as_str().as_bytes();
    hasher.update(
        u64::try_from(domain_bytes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(domain_bytes);
    let server_bytes = server_id.as_bytes();
    hasher.update(
        u64::try_from(server_bytes.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    hasher.update(server_bytes);
    let digest = hasher.finalize();

    // Full 256-bit SHA-256 hex digest (64 chars): max handle length is
    // 23 ("mcp-oauth-client-secret") + 2 ("-s") + 20 (u64::MAX) + 1 ("-") + 64 + 1 ("-") + 128 = 239 <= 256.
    let mut scope_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "writing formatted hex into a String cannot fail"
        )]
        let _ = write!(&mut scope_hex, "{byte:02x}");
    }

    SecretHandleId::new(format!(
        "{prefix}-s{}-{scope_hex}-{server_id}",
        session_id.as_u64()
    ))
    .map_err(|err| McpError::OAuth(format!("invalid {prefix} handle id: {err}")))
}

/// Broker boundary storing and rotating OAuth secret material strictly behind opaque
/// [`SecretHandleId`] handles (`R19`).
#[async_trait]
pub trait OAuthSecretBrokerStore: Send + Sync {
    /// Store or rotate a secret value behind `handle`.
    async fn put_secret(
        &self,
        handle: &SecretHandleId,
        secret: RedactedSecret,
    ) -> Result<(), McpError>;

    /// Retrieve a stored secret strictly for broker-side header injection or token refresh.
    async fn get_secret(&self, handle: &SecretHandleId)
    -> Result<Option<RedactedSecret>, McpError>;

    /// Remove and scrub the secret associated with `handle`.
    async fn remove_secret(&self, handle: &SecretHandleId) -> Result<(), McpError>;
}

/// Bounded in-memory [`OAuthSecretBrokerStore`] suitable for brokered runtimes and tests.
///
/// Redacts all stored values in [`fmt::Debug`], showing only opaque handle names (`CS-54`, `R19`).
#[derive(Default)]
pub struct InMemoryOAuthSecretStore {
    secrets: Mutex<BTreeMap<SecretHandleId, RedactedSecret>>,
}

impl InMemoryOAuthSecretStore {
    /// Create a fresh, empty broker secret store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the currently registered opaque [`SecretHandleId`] keys (never secret values).
    pub async fn handles(&self) -> Vec<SecretHandleId> {
        self.secrets.lock().await.keys().cloned().collect()
    }
}

impl fmt::Debug for InMemoryOAuthSecretStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.secrets.try_lock() {
            Ok(guard) => {
                let handles: Vec<&str> = guard.keys().map(SecretHandleId::as_str).collect();
                formatter
                    .debug_struct("InMemoryOAuthSecretStore")
                    .field("handles", &handles)
                    .finish()
            }
            Err(_) => formatter
                .debug_struct("InMemoryOAuthSecretStore")
                .field("handles", &"<locked>")
                .finish(),
        }
    }
}

#[async_trait]
impl OAuthSecretBrokerStore for InMemoryOAuthSecretStore {
    async fn put_secret(
        &self,
        handle: &SecretHandleId,
        secret: RedactedSecret,
    ) -> Result<(), McpError> {
        let mut guard = self.secrets.lock().await;
        if !guard.contains_key(handle) && guard.len() >= MAX_STORED_SECRET_HANDLES {
            return Err(McpError::OAuth(format!(
                "OAuth secret broker capacity exceeded (max {MAX_STORED_SECRET_HANDLES} handles)"
            )));
        }
        guard.insert(handle.clone(), secret);
        Ok(())
    }

    async fn get_secret(
        &self,
        handle: &SecretHandleId,
    ) -> Result<Option<RedactedSecret>, McpError> {
        Ok(self.secrets.lock().await.get(handle).cloned())
    }

    async fn remove_secret(&self, handle: &SecretHandleId) -> Result<(), McpError> {
        let _ = self.secrets.lock().await.remove(handle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn redacted_secret_and_store_never_expose_raw_tokens_in_debug_or_display() {
        const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<RedactedSecret>();

        let secret = RedactedSecret::new("super-sensitive-bearer-token-999").unwrap();
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose(), "super-sensitive-bearer-token-999");

        let store = InMemoryOAuthSecretStore::new();
        let session_a = SessionId::new(11);
        let session_b = SessionId::new(12);
        let domain_a = AuthorizationDomain::new("domain-alpha").unwrap();
        let domain_b = AuthorizationDomain::new("domain-beta").unwrap();
        let handle = oauth_access_token_handle(session_a, &domain_a, "docs").unwrap();
        let other_session_handle = oauth_access_token_handle(session_b, &domain_a, "docs").unwrap();
        let other_domain_handle = oauth_access_token_handle(session_a, &domain_b, "docs").unwrap();
        assert_ne!(handle, other_session_handle);
        assert_ne!(handle, other_domain_handle);
        assert_ne!(other_session_handle, other_domain_handle);
        store.put_secret(&handle, secret).await.unwrap();

        let store_debug = format!("{store:?}");
        assert!(!store_debug.contains("super-sensitive-bearer-token-999"));
        assert!(store_debug.contains("mcp-oauth-access-s11-"));

        let loaded = store.get_secret(&handle).await.unwrap().unwrap();
        assert_eq!(loaded.expose(), "super-sensitive-bearer-token-999");

        // Constant-time PartialEq semantics.
        assert_eq!(
            RedactedSecret::new("alpha-secret").unwrap(),
            RedactedSecret::new("alpha-secret").unwrap()
        );
        assert_ne!(
            RedactedSecret::new("alpha-secret").unwrap(),
            RedactedSecret::new("alpha-secreX").unwrap()
        );
        assert_ne!(
            RedactedSecret::new("alpha").unwrap(),
            RedactedSecret::new("alpha-longer").unwrap()
        );

        store.remove_secret(&handle).await.unwrap();
        assert!(store.get_secret(&handle).await.unwrap().is_none());
    }
}
