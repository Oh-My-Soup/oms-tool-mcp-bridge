//! Brokered OAuth 2.0 token endpoint exchange, `refresh_token` rotation, and transient secret
//! buffer zeroization (`R19`, `CS-34`, `CS-36`, `CS-37`).

use std::{collections::BTreeMap, fmt, time::Duration};

use oms_contracts::HttpBrokerRequest;
use oms_sdk::HttpCredentialBroker;
use serde::Deserialize;
use serde_json::Value;
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    credentials::{OAuthSecretBrokerStore, OAuthTokenHandle, RedactedSecret},
    discovery::parse_scope_list,
    pkce::{DEFAULT_INFERRED_EXPIRES_IN_SECS, MAX_OAUTH_TOKEN_RESPONSE_BYTES},
    url_guard::{OAuthUrlPolicy, validate_oauth_url, verify_response_redirect_safety},
};
use crate::{client::HttpBrokerEpochs, error::McpError};

/// Redacted, zeroizing wrapper for transient `application/x-www-form-urlencoded` HTTP request
/// bodies containing sensitive OAuth parameters (`code`, `code_verifier`, `client_secret`,
/// `refresh_token`).
///
/// The buffer is pre-sized to prevent reallocations during URL encoding, unconditionally redacted
/// in [`fmt::Debug`] and [`fmt::Display`], and wiped with volatile writes via [`Zeroizing`] on
/// every drop or error path prior to handoff at the [`HttpBrokerRequest`] boundary.
pub(super) struct SecretFormBody {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretFormBody {
    /// Encode `pairs` as `application/x-www-form-urlencoded` inside a single pre-sized buffer so
    /// no intermediate heap allocations retain unzeroized secret fragments.
    pub(super) fn encode_form(pairs: &[(&str, &str)]) -> Self {
        let cap = estimate_encoded_form_capacity(pairs);
        let mut form = form_urlencoded::Serializer::new(String::with_capacity(cap));
        for &(key, val) in pairs {
            form.append_pair(key, val);
        }
        Self {
            bytes: Zeroizing::new(form.finish().into_bytes()),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[cfg(test)]
    pub(super) fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Transfer ownership of the single encoded buffer into [`HttpBrokerRequest::body`] right at
    /// the [`HttpCredentialBroker::execute_http`] handoff boundary, after every fallible URL,
    /// policy, and header validation step has succeeded.
    ///
    /// Because `oms_contracts::HttpBrokerRequest::body` is an owned `Vec<u8>` without
    /// `ZeroizeOnDrop` and `HttpBrokerRequest` supports header-only (not form-body) secret
    /// injection, moving the single allocation avoids creating a second heap copy; scrubbing of
    /// `req.body` after transport transmission is the broker implementation's responsibility.
    fn into_broker_body(mut self) -> Vec<u8> {
        std::mem::take(&mut *self.bytes)
    }
}

impl Zeroize for SecretFormBody {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for SecretFormBody {}

impl fmt::Debug for SecretFormBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretFormBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

/// Parsed, zeroized OAuth token endpoint response.
pub(super) struct ParsedTokenResponse {
    pub(super) access_token: RedactedSecret,
    pub(super) refresh_token: Option<RedactedSecret>,
    pub(super) expires_at_unix_ms: u64,
    pub(super) expires_inferred: bool,
    pub(super) granted_scopes: Vec<String>,
}

#[derive(Deserialize)]
struct RawTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

impl Drop for RawTokenResponse {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.access_token {
            tok.zeroize();
        }
        if let Some(ref mut tok) = self.refresh_token {
            tok.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RawTokenResponse {}

/// Estimate upper-bound byte capacity for a URL-encoded form body so `form_urlencoded::Serializer`
/// does not reallocate and leave earlier secret fragments behind on the heap.
pub(super) fn estimate_encoded_form_capacity(pairs: &[(&str, &str)]) -> usize {
    pairs.iter().fold(0_usize, |acc, (key, val)| {
        acc.saturating_add(key.len().saturating_mul(3))
            .saturating_add(val.len().saturating_mul(3))
            .saturating_add(2)
    })
}

/// Filter an RFC 8707 `resource` indicator before sending it to an authorization/token endpoint.
pub(super) fn filter_resource_indicator(
    resource: Option<&str>,
    auth_server_url: &str,
    strip_same_origin: bool,
) -> Option<String> {
    let raw = resource?.trim();
    if raw.is_empty() {
        return None;
    }
    if strip_same_origin {
        if let (Ok(res_url), Ok(as_url)) = (Url::parse(raw), Url::parse(auth_server_url)) {
            if res_url.origin() == as_url.origin() {
                return None;
            }
        }
    }
    Some(raw.to_owned())
}

/// Extract a sanitized OAuth `error` code from a JSON error response body (never raw tokens).
pub(super) fn extract_safe_oauth_error_code(body: &[u8]) -> Option<String> {
    let parsed: Value = serde_json::from_slice(body).ok()?;
    let code = parsed.get("error").and_then(Value::as_str)?;
    let sanitized = sanitize_short_diagnostic(code);
    (!sanitized.is_empty()).then_some(sanitized)
}

/// Sanitize a short provider diagnostic string to printable ASCII (`<= 96` chars).
pub(super) fn sanitize_short_diagnostic(raw: &str) -> String {
    raw.trim()
        .chars()
        .take(96)
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .collect()
}

/// POST a URL-encoded OAuth token grant request strictly through `broker`, keeping `body`
/// wrapped in [`SecretFormBody`] (`ZeroizeOnDrop`) across all fallible URL/policy/header checks
/// before handoff and zeroizing raw response buffers on every exit path.
pub(super) async fn post_token_request(
    broker: &dyn HttpCredentialBroker,
    token_endpoint: &str,
    body: SecretFormBody,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
    now_unix_ms: u64,
) -> Result<ParsedTokenResponse, McpError> {
    let token_url = validate_oauth_url(token_endpoint, policy)?;
    if body.is_empty() {
        return Err(McpError::OAuth(
            "OAuth token request body must not be empty".to_owned(),
        ));
    }

    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    );
    headers.insert("accept".to_owned(), "application/json".to_owned());
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let url = token_url.to_string();

    let req = HttpBrokerRequest {
        method: "POST".to_owned(),
        url,
        headers,
        body: body.into_broker_body(),
        secret_handle: None,
        credential_header: None,
        credential_prefix: None,
        credential_scope: None,
        redirect_policy: policy.redirect_policy.clone(),
        timeout_ms,
        lease_epoch: epochs.lease_epoch,
        policy_epoch: epochs.policy_epoch,
        capability_epoch: epochs.capability_epoch,
    };

    let mut resp = broker
        .execute_http(req)
        .await
        .map_err(|err| McpError::OAuth(format!("OAuth token request failed: {err}")))?;
    let resp_body = Zeroizing::new(std::mem::take(&mut resp.body));

    verify_response_redirect_safety(&token_url, &resp, policy)?;

    if resp_body.len() > MAX_OAUTH_TOKEN_RESPONSE_BYTES {
        return Err(McpError::PayloadTooLarge {
            max_bytes: MAX_OAUTH_TOKEN_RESPONSE_BYTES,
            actual_bytes: resp_body.len(),
        });
    }

    if !(200..300).contains(&resp.status) {
        let error_code = extract_safe_oauth_error_code(resp_body.as_slice());
        return Err(McpError::OAuth(format!(
            "OAuth token endpoint returned HTTP {}{}",
            resp.status,
            error_code.map_or_else(String::new, |code| format!(" ({code})"))
        )));
    }

    // Omit raw `serde_json::Error` message text so type-mismatch errors cannot echo secret JSON
    // values from the token response into error strings or logs.
    let mut payload: RawTokenResponse =
        serde_json::from_slice(resp_body.as_slice()).map_err(|err| {
            McpError::OAuth(format!(
                "invalid JSON from OAuth token endpoint (line {}, column {})",
                err.line(),
                err.column()
            ))
        })?;
    drop(resp_body);

    let raw_access = payload.access_token.take().filter(|val| !val.is_empty());
    let Some(access_str) = raw_access else {
        let error_code = payload
            .error
            .as_deref()
            .map(sanitize_short_diagnostic)
            .filter(|val| !val.is_empty());
        return Err(McpError::OAuth(match error_code {
            Some(code) => format!("OAuth token response missing access_token ({code})"),
            None => "OAuth token response missing access_token".to_owned(),
        }));
    };

    let access_token = RedactedSecret::new(access_str)?;
    let refresh_token = match payload.refresh_token.take().filter(|val| !val.is_empty()) {
        Some(raw) => Some(RedactedSecret::new(raw)?),
        None => None,
    };

    let (expires_in_secs, expires_inferred) = match payload.expires_in {
        Some(secs) => (secs, false),
        None => (DEFAULT_INFERRED_EXPIRES_IN_SECS, true),
    };
    let expires_at_unix_ms = now_unix_ms.saturating_add(expires_in_secs.saturating_mul(1000));
    let granted_scopes = payload.scope.as_deref().map_or_default(parse_scope_list);

    Ok(ParsedTokenResponse {
        access_token,
        refresh_token,
        expires_at_unix_ms,
        expires_inferred,
        granted_scopes,
    })
}

/// Refresh an existing brokered [`OAuthTokenHandle`] via the OAuth 2.0 `refresh_token` grant,
/// rotating the stored access token (and optional rotated refresh token) strictly inside
/// `secret_store` (`R19`, `CS-34`, `CS-36`).
pub async fn refresh_oauth_token_handle(
    current: &OAuthTokenHandle,
    broker: &dyn HttpCredentialBroker,
    secret_store: &dyn OAuthSecretBrokerStore,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
    now_unix_ms: u64,
) -> Result<OAuthTokenHandle, McpError> {
    let _ = validate_oauth_url(&current.token_endpoint, policy)?;
    let refresh_handle = current.refresh_token_handle.as_ref().ok_or_else(|| {
        McpError::OAuth("OAuth token handle has no refresh_token_handle".to_owned())
    })?;
    let refresh_secret = secret_store
        .get_secret(refresh_handle)
        .await?
        .ok_or_else(|| {
            McpError::OAuth("refresh token secret missing from credential broker".to_owned())
        })?;
    let client_secret = match &current.client_secret_handle {
        Some(handle) => Some(secret_store.get_secret(handle).await?.ok_or_else(|| {
            McpError::OAuth("client secret missing from credential broker".to_owned())
        })?),
        None => None,
    };

    let filter_anchor = if current.authorization_endpoint.is_empty() {
        current.token_endpoint.as_str()
    } else {
        current.authorization_endpoint.as_str()
    };
    let effective_resource = filter_resource_indicator(
        current.resource.as_deref(),
        filter_anchor,
        current.resource_is_fallback,
    );

    let joined_scopes = if current.granted_scopes.is_empty() {
        None
    } else {
        Some(current.granted_scopes.join(" "))
    };

    let mut pairs = Vec::with_capacity(6);
    pairs.push(("grant_type", "refresh_token"));
    pairs.push(("refresh_token", refresh_secret.expose()));
    if let Some(ref cid) = current.client_id {
        let trimmed = cid.trim();
        if !trimmed.is_empty() {
            pairs.push(("client_id", trimmed));
        }
    }
    if let Some(ref secret) = client_secret {
        pairs.push(("client_secret", secret.expose()));
    }
    if let Some(ref resource) = effective_resource {
        pairs.push(("resource", resource.as_str()));
    }
    if let Some(ref scope_str) = joined_scopes {
        pairs.push(("scope", scope_str.as_str()));
    }
    let body = SecretFormBody::encode_form(&pairs);

    let token_resp = post_token_request(
        broker,
        &current.token_endpoint,
        body,
        epochs,
        policy,
        timeout,
        now_unix_ms,
    )
    .await?;

    secret_store
        .put_secret(&current.access_token_handle, token_resp.access_token)
        .await?;
    if let Some(rotated_refresh) = token_resp.refresh_token {
        secret_store
            .put_secret(refresh_handle, rotated_refresh)
            .await?;
    }

    let granted_scopes = if token_resp.granted_scopes.is_empty() {
        current.granted_scopes.clone()
    } else {
        token_resp.granted_scopes
    };

    Ok(OAuthTokenHandle {
        access_token_handle: current.access_token_handle.clone(),
        refresh_token_handle: Some(refresh_handle.clone()),
        client_secret_handle: current.client_secret_handle.clone(),
        client_id: current.client_id.clone(),
        issuer: current.issuer.clone(),
        token_endpoint: current.token_endpoint.clone(),
        authorization_endpoint: current.authorization_endpoint.clone(),
        resource: current.resource.clone(),
        resource_is_fallback: current.resource_is_fallback,
        granted_scopes,
        expires_at_unix_ms: token_resp.expires_at_unix_ms,
        expires_inferred: token_resp.expires_inferred,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use oms_contracts::HttpBrokerResponse;
    use oms_sdk::SdkError;

    use super::*;

    struct StubTokenBroker {
        calls: AtomicUsize,
        status: u16,
        body: Vec<u8>,
    }

    #[async_trait]
    impl HttpCredentialBroker for StubTokenBroker {
        async fn execute_http(
            &self,
            req: HttpBrokerRequest,
        ) -> Result<HttpBrokerResponse, SdkError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(HttpBrokerResponse {
                status: self.status,
                headers: BTreeMap::new(),
                body: self.body.clone(),
                final_url: req.url,
                redirect_count: 0,
            })
        }
    }

    #[test]
    fn secret_form_body_redacts_output_avoids_reallocation_and_zeroizes_on_wipe() {
        const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SecretFormBody>();
        assert_zeroize_on_drop::<RawTokenResponse>();

        let pairs = [
            ("grant_type", "authorization_code"),
            ("code", "auth+code/with=special&chars%20secret"),
            (
                "code_verifier",
                "pkce-verifier-secret-value-0123456789abcdef",
            ),
            ("client_secret", "client-secret+with/symbols=secret"),
            ("refresh_token", "refresh-token-secret-value-xyz"),
        ];
        let estimated = estimate_encoded_form_capacity(&pairs);
        let mut body = SecretFormBody::encode_form(&pairs);

        assert!(!body.is_empty());
        assert!(body.as_bytes().len() <= estimated);
        assert_eq!(
            body.capacity(),
            estimated,
            "form serializer must fit inside the initial pre-sized buffer without reallocating"
        );

        let debug_text = format!("{body:?}");
        let display_text = format!("{body}");
        assert_eq!(debug_text, "[REDACTED]");
        assert_eq!(display_text, "[REDACTED]");
        for (_, secret) in pairs {
            assert!(!debug_text.contains(secret));
            assert!(!display_text.contains(secret));
        }

        body.zeroize();
        assert!(body.is_empty());
        assert_eq!(body.as_bytes(), b"");
    }

    #[tokio::test]
    async fn post_token_request_validates_before_handoff_and_redacts_json_parse_errors() {
        let strict = OAuthUrlPolicy::strict();
        let broker = StubTokenBroker {
            calls: AtomicUsize::new(0),
            status: 200,
            body: br#"{"access_token":"secret-access-sentinel","expires_in":"secret-type-leak"}"#
                .to_vec(),
        };

        // SSRF URL failure must reject before handing the secret form buffer to the broker.
        let secret_body = SecretFormBody::encode_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-secret-sentinel"),
            ("client_secret", "client-secret-sentinel"),
        ]);
        let ssrf_err = post_token_request(
            &broker,
            "https://[64:ff9b:1:a9fe:a9:fe00:808:808]/oauth/token",
            secret_body,
            HttpBrokerEpochs::default(),
            &strict,
            Duration::from_secs(5),
            10_000,
        )
        .await
        .err()
        .expect("SSRF token endpoint must be rejected");
        assert_eq!(broker.calls.load(Ordering::SeqCst), 0);
        let ssrf_diag = format!("{ssrf_err} / {ssrf_err:?}");
        assert!(!ssrf_diag.contains("refresh-secret-sentinel"));
        assert!(!ssrf_diag.contains("client-secret-sentinel"));

        // Empty body must also be rejected before invoking the broker.
        let empty_err = post_token_request(
            &broker,
            "https://auth.example.com/oauth/token",
            SecretFormBody::encode_form(&[]),
            HttpBrokerEpochs::default(),
            &strict,
            Duration::from_secs(5),
            10_000,
        )
        .await
        .err()
        .expect("empty token body must be rejected");
        assert!(matches!(empty_err, McpError::OAuth(_)));
        assert_eq!(broker.calls.load(Ordering::SeqCst), 0);

        // Malformed / wrong-typed JSON response must never echo secret field values into McpError.
        let valid_body = SecretFormBody::encode_form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-secret-sentinel"),
        ]);
        let parse_err = post_token_request(
            &broker,
            "https://auth.example.com/oauth/token",
            valid_body,
            HttpBrokerEpochs::default(),
            &strict,
            Duration::from_secs(5),
            10_000,
        )
        .await
        .err()
        .expect("wrong-typed expires_in JSON must fail parsing");
        assert_eq!(broker.calls.load(Ordering::SeqCst), 1);
        let parse_diag = format!("{parse_err} / {parse_err:?}");
        assert!(parse_diag.contains("invalid JSON from OAuth token endpoint"));
        assert!(!parse_diag.contains("secret-type-leak"));
        assert!(!parse_diag.contains("secret-access-sentinel"));
        assert!(!parse_diag.contains("refresh-secret-sentinel"));

        // Non-2xx token error response must surface only sanitized error code, never raw tokens.
        let err_broker = StubTokenBroker {
            calls: AtomicUsize::new(0),
            status: 400,
            body: br#"{"error":"invalid_grant","access_token":"secret-error-body-token"}"#.to_vec(),
        };
        let http_err = post_token_request(
            &err_broker,
            "https://auth.example.com/oauth/token",
            SecretFormBody::encode_form(&[("grant_type", "refresh_token")]),
            HttpBrokerEpochs::default(),
            &strict,
            Duration::from_secs(5),
            10_000,
        )
        .await
        .err()
        .expect("HTTP 400 token response must fail");
        let http_diag = format!("{http_err}");
        assert!(http_diag.contains("invalid_grant"));
        assert!(!http_diag.contains("secret-error-body-token"));
    }
}
