//! Brokered OAuth 2.0 token endpoint exchange, `refresh_token` rotation, and transient secret
//! buffer zeroization (`R19`, `CS-34`, `CS-36`, `CS-37`).

use std::{collections::BTreeMap, time::Duration};

use oms_contracts::HttpBrokerRequest;
use oms_sdk::HttpCredentialBroker;
use serde::Deserialize;
use serde_json::Value;
use url::{Url, form_urlencoded};
use zeroize::Zeroize;

use super::{
    credentials::{OAuthSecretBrokerStore, OAuthTokenHandle, RedactedSecret},
    discovery::parse_scope_list,
    pkce::{DEFAULT_INFERRED_EXPIRES_IN_SECS, MAX_OAUTH_TOKEN_RESPONSE_BYTES},
    url_guard::{OAuthUrlPolicy, validate_oauth_url, verify_response_redirect_safety},
};
use crate::{client::HttpBrokerEpochs, error::McpError};

/// Zeroizing wrapper for transient HTTP request bodies containing sensitive OAuth parameters
/// (`code`, `code_verifier`, `client_secret`, `refresh_token`).
pub(super) struct ZeroizeBytes(pub(super) Vec<u8>);

impl ZeroizeBytes {
    fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for ZeroizeBytes {
    fn drop(&mut self) {
        self.0.zeroize();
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

/// Estimate upper-bound byte capacity for a URL-encoded form body so `form_urlencoded::Serializer`
/// does not reallocate and leave earlier secret fragments behind on the heap.
pub(super) fn estimate_encoded_form_capacity(pairs: &[(&str, &str)]) -> usize {
    pairs.iter().fold(0_usize, |acc, (key, val)| {
        acc.saturating_add(key.len())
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

/// POST a URL-encoded OAuth token grant request strictly through `broker`, validating redirects
/// and payload bounds while zeroizing raw response buffers on every exit path.
#[expect(
    clippy::cast_possible_truncation,
    reason = "timeout milliseconds are strictly bounded far below u64::MAX"
)]
pub(super) async fn post_token_request(
    broker: &dyn HttpCredentialBroker,
    token_url: &Url,
    body: ZeroizeBytes,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
    now_unix_ms: u64,
) -> Result<ParsedTokenResponse, McpError> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    );
    headers.insert("accept".to_owned(), "application/json".to_owned());

    let req = HttpBrokerRequest {
        method: "POST".to_owned(),
        url: token_url.to_string(),
        headers,
        body: body.into_vec(),
        secret_handle: None,
        credential_header: None,
        credential_prefix: None,
        credential_scope: None,
        redirect_policy: policy.redirect_policy.clone(),
        timeout_ms: timeout.as_millis() as u64,
        lease_epoch: epochs.lease_epoch,
        policy_epoch: epochs.policy_epoch,
        capability_epoch: epochs.capability_epoch,
    };

    let mut resp = broker
        .execute_http(req)
        .await
        .map_err(|err| McpError::OAuth(format!("OAuth token request failed: {err}")))?;
    let redirect_check = verify_response_redirect_safety(token_url, &resp, policy);
    if let Err(err) = redirect_check {
        resp.body.zeroize();
        return Err(err);
    }

    if resp.body.len() > MAX_OAUTH_TOKEN_RESPONSE_BYTES {
        let actual_bytes = resp.body.len();
        resp.body.zeroize();
        return Err(McpError::PayloadTooLarge {
            max_bytes: MAX_OAUTH_TOKEN_RESPONSE_BYTES,
            actual_bytes,
        });
    }

    if !(200..300).contains(&resp.status) {
        let error_code = extract_safe_oauth_error_code(&resp.body);
        resp.body.zeroize();
        return Err(McpError::OAuth(format!(
            "OAuth token endpoint returned HTTP {}{}",
            resp.status,
            error_code.map_or_else(String::new, |code| format!(" ({code})"))
        )));
    }

    let parse_result: Result<RawTokenResponse, _> = serde_json::from_slice(&resp.body);
    resp.body.zeroize();
    let mut payload = parse_result
        .map_err(|err| McpError::OAuth(format!("invalid JSON from OAuth token endpoint: {err}")))?;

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

    let token_url = validate_oauth_url(&current.token_endpoint, policy)?;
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
    let form_cap = estimate_encoded_form_capacity(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_secret.expose()),
        (
            "client_id",
            current.client_id.as_deref().map_or("", str::trim),
        ),
        (
            "client_secret",
            client_secret.as_ref().map_or("", RedactedSecret::expose),
        ),
        (
            "resource",
            effective_resource.as_deref().unwrap_or_default(),
        ),
        ("scope", joined_scopes.as_deref().unwrap_or_default()),
    ]);
    let mut form = form_urlencoded::Serializer::new(String::with_capacity(form_cap));
    form.append_pair("grant_type", "refresh_token");
    form.append_pair("refresh_token", refresh_secret.expose());
    if let Some(ref cid) = current.client_id {
        if !cid.trim().is_empty() {
            form.append_pair("client_id", cid.trim());
        }
    }
    if let Some(ref secret) = client_secret {
        form.append_pair("client_secret", secret.expose());
    }
    if let Some(ref resource) = effective_resource {
        form.append_pair("resource", resource);
    }
    if let Some(ref scope_str) = joined_scopes {
        form.append_pair("scope", scope_str);
    }
    let body = ZeroizeBytes(form.finish().into_bytes());

    let token_resp = post_token_request(
        broker,
        &token_url,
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
