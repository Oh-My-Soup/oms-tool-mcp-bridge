//! RFC 7591 OAuth 2.0 Dynamic Client Registration routed strictly through
//! [`oms_sdk::HttpCredentialBroker`] with SSRF and redirect enforcement (`CS-34`, `R19`, `B5`).

use std::{collections::BTreeMap, fmt, time::Duration};

use oms_contracts::HttpBrokerRequest;
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    credentials::RedactedSecret,
    discovery::MAX_OAUTH_METADATA_BYTES,
    token_exchange::extract_safe_oauth_error_code,
    url_guard::{
        OAuthUrlPolicy, validate_oauth_redirect_uri, validate_oauth_url,
        verify_response_redirect_safety,
    },
};
use crate::{client::HttpBrokerEpochs, error::McpError};

/// RFC 7591 Dynamic Client Registration request payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicClientRegistrationRequest {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl DynamicClientRegistrationRequest {
    /// Build a standard PKCE public native-client registration request for `redirect_uri`.
    pub fn native_pkce(
        client_name: impl Into<String>,
        redirect_uri: impl Into<String>,
        scopes: &[String],
    ) -> Result<Self, McpError> {
        let redirect = redirect_uri.into();
        let _ = validate_oauth_redirect_uri(&redirect)?;
        let scope = if scopes.is_empty() {
            None
        } else {
            Some(scopes.join(" "))
        };
        Ok(Self {
            client_name: client_name.into(),
            redirect_uris: vec![redirect],
            grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
            response_types: vec!["code".to_owned()],
            token_endpoint_auth_method: "none".to_owned(),
            application_type: Some("native".to_owned()),
            scope,
        })
    }
}

/// RFC 7591 Dynamic Client Registration response with all issued secrets redacted in
/// [`fmt::Debug`] (`R19`).
#[derive(Clone, PartialEq, Eq)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    pub client_secret: Option<RedactedSecret>,
    pub client_id_issued_at: Option<u64>,
    pub client_secret_expires_at: Option<u64>,
    pub registration_access_token: Option<RedactedSecret>,
}

impl fmt::Debug for DynamicClientRegistrationResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DynamicClientRegistrationResponse")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("client_id_issued_at", &self.client_id_issued_at)
            .field("client_secret_expires_at", &self.client_secret_expires_at)
            .field(
                "registration_access_token",
                &self
                    .registration_access_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Execute RFC 7591 Dynamic Client Registration strictly through `broker` with SSRF and redirect
/// enforcement (`CS-34`, `B5`).
pub async fn register_dynamic_client(
    broker: &dyn HttpCredentialBroker,
    registration_endpoint: &str,
    request: &DynamicClientRegistrationRequest,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
) -> Result<DynamicClientRegistrationResponse, McpError> {
    let parsed_url = validate_oauth_url(registration_endpoint, policy)?;
    if request.redirect_uris.is_empty() {
        return Err(McpError::OAuth(
            "RFC 7591 registration requires at least one redirect_uri".to_owned(),
        ));
    }
    for uri in &request.redirect_uris {
        let _ = validate_oauth_redirect_uri(uri)?;
    }

    let body = serde_json::to_vec(request)
        .map_err(|err| McpError::OAuth(format!("failed serializing DCR payload: {err}")))?;
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    headers.insert("accept".to_owned(), "application/json".to_owned());
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);

    let broker_req = HttpBrokerRequest {
        method: "POST".to_owned(),
        url: parsed_url.to_string(),
        headers,
        body,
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
        .execute_http(broker_req)
        .await
        .map_err(|err| McpError::OAuth(format!("RFC 7591 registration request failed: {err}")))?;
    let resp_body = Zeroizing::new(std::mem::take(&mut resp.body));

    verify_response_redirect_safety(&parsed_url, &resp, policy)?;

    if resp_body.len() > MAX_OAUTH_METADATA_BYTES {
        return Err(McpError::PayloadTooLarge {
            max_bytes: MAX_OAUTH_METADATA_BYTES,
            actual_bytes: resp_body.len(),
        });
    }
    if !(200..300).contains(&resp.status) {
        let error_code = extract_safe_oauth_error_code(resp_body.as_slice());
        return Err(McpError::OAuth(format!(
            "RFC 7591 dynamic client registration rejected with HTTP {}{}",
            resp.status,
            error_code.map_or_else(String::new, |code| format!(" ({code})"))
        )));
    }

    // Omit raw `serde_json::Error` text so type-mismatch errors cannot echo secret fields.
    let mut payload: RawDcrResponse =
        serde_json::from_slice(resp_body.as_slice()).map_err(|err| {
            McpError::OAuth(format!(
                "invalid JSON from RFC 7591 DCR (line {}, column {})",
                err.line(),
                err.column()
            ))
        })?;
    drop(resp_body);
    let client_id = payload
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty() && val.len() <= 512)
        .ok_or_else(|| {
            McpError::OAuth("RFC 7591 registration response missing valid `client_id`".to_owned())
        })?
        .to_owned();

    let client_secret = match payload.client_secret.take() {
        Some(raw) if !raw.is_empty() => Some(RedactedSecret::new(raw)?),
        _ => None,
    };
    let registration_access_token = match payload.registration_access_token.take() {
        Some(raw) if !raw.is_empty() => Some(RedactedSecret::new(raw)?),
        _ => None,
    };

    Ok(DynamicClientRegistrationResponse {
        client_id,
        client_secret,
        client_id_issued_at: payload.client_id_issued_at,
        client_secret_expires_at: payload.client_secret_expires_at,
        registration_access_token,
    })
}

#[derive(Deserialize)]
struct RawDcrResponse {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    client_id_issued_at: Option<u64>,
    #[serde(default)]
    client_secret_expires_at: Option<u64>,
    #[serde(default)]
    registration_access_token: Option<String>,
}

impl Drop for RawDcrResponse {
    fn drop(&mut self) {
        if let Some(ref mut secret) = self.client_secret {
            secret.zeroize();
        }
        if let Some(ref mut token) = self.registration_access_token {
            token.zeroize();
        }
    }
}

impl ZeroizeOnDrop for RawDcrResponse {}

/// Build an RFC 7591 client-metadata JSON preview for debugging (without secrets).
pub fn dynamic_client_registration_preview(req: &DynamicClientRegistrationRequest) -> Value {
    json!({
        "client_name": req.client_name,
        "redirect_uris": req.redirect_uris,
        "grant_types": req.grant_types,
        "response_types": req.response_types,
        "token_endpoint_auth_method": req.token_endpoint_auth_method,
        "scope": req.scope,
    })
}
