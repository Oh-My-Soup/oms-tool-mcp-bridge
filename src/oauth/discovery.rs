//! RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`),
//! RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`),
//! OIDC Discovery (`/.well-known/openid-configuration`), RFC 8414 §3.3 issuer validation,
//! and RFC 6750 `WWW-Authenticate` / `insufficient_scope` challenge parsing (`CS-34`, `CS-37`).

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use oms_contracts::HttpBrokerRequest;
use oms_sdk::HttpCredentialBroker;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use super::url_guard::{
    OAuthUrlPolicy, normalize_issuer_url, validate_oauth_url, verify_response_redirect_safety,
};
use crate::{client::HttpBrokerEpochs, error::McpError};

/// Maximum metadata JSON response body accepted during OAuth discovery (256 KiB, `CS-37`).
pub const MAX_OAUTH_METADATA_BYTES: usize = 256 * 1024;

/// Maximum `authorization_servers` entries accepted from an RFC 9728 document (`CS-37`).
pub const MAX_AUTHORIZATION_SERVERS: usize = 16;

/// Maximum OAuth scopes accepted in a challenge or metadata document (`CS-37`).
pub const MAX_OAUTH_SCOPES: usize = 64;

/// Default per-request HTTP timeout for OAuth discovery metadata fetches.
pub const DEFAULT_OAUTH_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed single `WWW-Authenticate` challenge (e.g. `Bearer error="insufficient_scope", scope="..."`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WwwAuthenticateChallenge {
    pub scheme: String,
    pub params: BTreeMap<String, String>,
}

/// Parsed RFC 6750 §3.1 `insufficient_scope` step-up challenge extracted from `WWW-Authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpChallenge {
    pub required_scopes: Vec<String>,
    pub resource_metadata_url: Option<String>,
    pub realm: Option<String>,
    pub error_description: Option<String>,
}

/// RFC 9728 Protected Resource Metadata document (`/.well-known/oauth-protected-resource`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
}

/// RFC 8414 Authorization Server / OIDC Provider Metadata document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub response_types_supported: Vec<String>,
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

/// Result of full RFC 9728 + RFC 8414 / OIDC discovery for an MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthDiscoveryResult {
    pub protected_resource: Option<ProtectedResourceMetadata>,
    pub authorization_server: AuthorizationServerMetadata,
    /// Authoritative RFC 8707 resource identifier (advertised PRM `resource`, or server URL fallback).
    pub resource: String,
    /// `true` when `resource` fell back to the MCP server URL rather than being advertised.
    pub resource_is_fallback: bool,
    /// Baseline scopes selected from challenge or protected-resource metadata (never blindly from AS).
    pub scopes: Vec<String>,
}

/// Options customizing [`discover_oauth_metadata`].
#[derive(Debug, Clone)]
pub struct OAuthDiscoveryOptions {
    /// Explicit `resource_metadata` URL from a `WWW-Authenticate` challenge (RFC 9728 §5.1).
    pub resource_metadata_url: Option<String>,
    /// Explicit `Mcp-Auth-Server` issuer hint if provided by an error response.
    pub auth_server_hint: Option<String>,
    /// Scopes advertised by an initial 401 challenge (take precedence over `scopes_supported`).
    pub challenge_scopes: Vec<String>,
    /// SSRF-safe HTTPS and redirect policy (defaults to [`OAuthUrlPolicy::strict`]).
    pub url_policy: OAuthUrlPolicy,
    /// Per-request timeout for metadata fetches.
    pub timeout: Duration,
}

impl Default for OAuthDiscoveryOptions {
    fn default() -> Self {
        Self {
            resource_metadata_url: None,
            auth_server_hint: None,
            challenge_scopes: Vec::new(),
            url_policy: OAuthUrlPolicy::strict(),
            timeout: DEFAULT_OAUTH_DISCOVERY_TIMEOUT,
        }
    }
}

/// Parse an HTTP `WWW-Authenticate` header value into one or more [`WwwAuthenticateChallenge`]s.
///
/// Handles quoted strings with escaped characters, unquoted tokens, and comma-separated params
/// (e.g. `Bearer realm="mcp", error="insufficient_scope", scope="files:read files:write"`).
pub fn parse_www_authenticate(header_value: &str) -> Vec<WwwAuthenticateChallenge> {
    let mut challenges = Vec::new();
    let trimmed = header_value.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return challenges;
    }

    let chars: Vec<char> = trimmed.chars().collect();
    let mut pos = 0;

    while pos < chars.len() {
        skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace() || ch == ',');
        if pos >= chars.len() {
            break;
        }
        let scheme = read_token(&chars, &mut pos);
        if scheme.is_empty() {
            break;
        }
        let mut params = BTreeMap::new();

        loop {
            skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace());
            if pos >= chars.len() {
                break;
            }
            // Peek ahead: if next token is NOT followed by `=`, it starts a new auth scheme!
            let checkpoint = pos;
            if chars.get(pos) == Some(&',') {
                pos = pos.saturating_add(1);
                skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace() || ch == ',');
            }
            if pos >= chars.len() {
                break;
            }
            let key_start = pos;
            let key = read_token(&chars, &mut pos);
            skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace());
            if key.is_empty() {
                pos = key_start.saturating_add(1);
                break;
            }
            if chars.get(pos) != Some(&'=') {
                // `key` is the scheme name of a subsequent challenge (e.g. `Basic ..., Bearer ...`).
                // Rewind so the outer loop parses it as the next scheme without consuming it.
                pos = key_start;
                break;
            }
            let _ = checkpoint;
            // Consume '='
            pos = pos.saturating_add(1);
            skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace());

            let value = if chars.get(pos) == Some(&'"') {
                read_quoted_string(&chars, &mut pos)
            } else {
                read_token(&chars, &mut pos)
            };
            if params.len() < 32 {
                params.insert(key.to_ascii_lowercase(), value);
            }

            skip_delims(&chars, &mut pos, |ch| ch.is_ascii_whitespace());
            if chars.get(pos) == Some(&',') {
                pos = pos.saturating_add(1);
            }
        }

        challenges.push(WwwAuthenticateChallenge { scheme, params });
        if challenges.len() >= 16 {
            break;
        }
    }

    challenges
}

/// Inspect `WWW-Authenticate` header values for an RFC 6750 §3.1 `insufficient_scope` step-up
/// challenge.
pub fn extract_insufficient_scope(challenges: &[String]) -> Option<StepUpChallenge> {
    for raw in challenges {
        for parsed in parse_www_authenticate(raw) {
            if !parsed.scheme.eq_ignore_ascii_case("bearer") {
                continue;
            }
            let is_insufficient = parsed
                .params
                .get("error")
                .is_some_and(|val| val.eq_ignore_ascii_case("insufficient_scope"));
            if !is_insufficient {
                continue;
            }
            let required_scopes = parsed
                .params
                .get("scope")
                .or_else(|| parsed.params.get("scopes"))
                .map_or_default(|raw_scopes| parse_scope_list(raw_scopes));
            return Some(StepUpChallenge {
                required_scopes,
                resource_metadata_url: parsed.params.get("resource_metadata").cloned(),
                realm: parsed.params.get("realm").cloned(),
                error_description: parsed.params.get("error_description").cloned(),
            });
        }
    }
    None
}

/// Extract the first `resource_metadata` URL advertised in `WWW-Authenticate` challenge headers.
pub fn extract_resource_metadata_url(challenges: &[String]) -> Option<String> {
    for raw in challenges {
        for parsed in parse_www_authenticate(raw) {
            if let Some(url) = parsed.params.get("resource_metadata") {
                let trimmed = url.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

/// Extract space-separated `scope` tokens from `WWW-Authenticate` challenge headers.
pub fn extract_challenge_scopes(challenges: &[String]) -> Vec<String> {
    for raw in challenges {
        for parsed in parse_www_authenticate(raw) {
            if let Some(raw_scopes) = parsed
                .params
                .get("scope")
                .or_else(|| parsed.params.get("scopes"))
            {
                let scopes = parse_scope_list(raw_scopes);
                if !scopes.is_empty() {
                    return scopes;
                }
            }
        }
    }
    Vec::new()
}

/// Extract `WWW-Authenticate` challenge strings from an MCP tool result's
/// `_meta["mcp/www_authenticate"]` field (string or array of strings, bounded to 16 entries).
pub fn extract_tool_result_www_authenticate(result: &crate::client::McpCallResult) -> Vec<String> {
    let Some(raw) = result
        .raw_json
        .get("_meta")
        .and_then(|meta| meta.get("mcp/www_authenticate"))
    else {
        return Vec::new();
    };
    match raw {
        Value::String(single) => {
            let trimmed = single.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_owned()]
            }
        }
        Value::Array(items) => items
            .iter()
            .take(16)
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Split and sanitize a space-separated OAuth scope list, deduplicating while preserving order
/// and enforcing [`MAX_OAUTH_SCOPES`] (`CS-37`).
pub fn parse_scope_list(raw: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for token in raw.split_whitespace() {
        if out.len() >= MAX_OAUTH_SCOPES {
            break;
        }
        if token.len() > 256 || token.bytes().any(|byte| byte <= 0x20 || byte == 0x7F) {
            continue;
        }
        if seen.insert(token.to_owned()) {
            out.push(token.to_owned());
        }
    }
    out
}

/// Build ordered RFC 9728 Protected Resource Metadata well-known URLs for `server_url`.
///
/// Path-inserted URL (`/.well-known/oauth-protected-resource<path>`) is tried before the
/// origin-root URL (`/.well-known/oauth-protected-resource`) per RFC 9728 §3.1.
pub fn rfc9728_metadata_urls(server_url: &Url) -> Vec<Url> {
    let origin = server_url.origin().ascii_serialization();
    let path = server_url.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() {
        if let Ok(path_inserted) = Url::parse(&format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        )) {
            urls.push(path_inserted);
        }
    }
    if let Ok(root) = Url::parse(&format!("{origin}/.well-known/oauth-protected-resource")) {
        if !urls.contains(&root) {
            urls.push(root);
        }
    }
    urls
}

/// Build ordered RFC 8414 Authorization Server / OIDC Discovery metadata URLs for `issuer_url`.
pub fn rfc8414_metadata_urls(issuer_url: &Url) -> Vec<Url> {
    let origin = issuer_url.origin().ascii_serialization();
    let path = issuer_url.path().trim_end_matches('/');
    let mut urls = Vec::new();

    let mut push_unique = |candidate: String| {
        if let Ok(parsed) = Url::parse(&candidate) {
            if !urls.contains(&parsed) {
                urls.push(parsed);
            }
        }
    };

    if path.is_empty() {
        push_unique(format!("{origin}/.well-known/oauth-authorization-server"));
        push_unique(format!("{origin}/.well-known/openid-configuration"));
    } else {
        // RFC 8414 §3.1 standard path-inserted form first, then OIDC Discovery §4, then compat.
        push_unique(format!(
            "{origin}/.well-known/oauth-authorization-server{path}"
        ));
        push_unique(format!("{origin}{path}/.well-known/openid-configuration"));
        push_unique(format!("{origin}/.well-known/openid-configuration{path}"));
        push_unique(format!(
            "{origin}{path}/.well-known/oauth-authorization-server"
        ));
    }
    urls
}

/// Perform full SSRF-safe RFC 9728 + RFC 8414 / OIDC OAuth metadata discovery strictly through
/// `broker` (`RedirectPolicy::DenyAll` by default, `CS-34`, `CS-37`, `B5`).
pub async fn discover_oauth_metadata(
    broker: &dyn HttpCredentialBroker,
    server_url: &str,
    epochs: HttpBrokerEpochs,
    options: &OAuthDiscoveryOptions,
) -> Result<OAuthDiscoveryResult, McpError> {
    let parsed_server = validate_oauth_url(server_url, &options.url_policy)?;

    // Step 1: Discover RFC 9728 Protected Resource Metadata.
    let mut prm_urls = Vec::new();
    if let Some(explicit_prm) = &options.resource_metadata_url {
        let validated = validate_oauth_url(explicit_prm, &options.url_policy)?;
        if validated.origin() != parsed_server.origin() {
            return Err(McpError::OAuth(format!(
                "RFC 9728 resource_metadata URL `{validated}` must share origin with server URL `{parsed_server}`"
            )));
        }
        prm_urls.push(validated);
    } else {
        prm_urls.extend(rfc9728_metadata_urls(&parsed_server));
    }

    let mut protected_resource: Option<ProtectedResourceMetadata> = None;
    for candidate in &prm_urls {
        if let Some(raw_json) = fetch_metadata_json(
            broker,
            candidate,
            epochs,
            &options.url_policy,
            options.timeout,
        )
        .await?
        {
            if let Some(parsed) =
                parse_protected_resource_metadata(&raw_json, &parsed_server, &options.url_policy)?
            {
                protected_resource = Some(parsed);
                break;
            }
        }
    }

    // Step 2: Select authorization server candidates per RFC 9728 §7.6:
    // - If PRM advertised `authorization_servers`, probe ONLY those servers.
    // - Else if `auth_server_hint` was explicitly supplied, probe ONLY that hint (fail closed).
    // - Else fall back to `parsed_server` (and its origin root when `parsed_server` has a path).
    // Every candidate enforces strict RFC 8414 §3.3 issuer validation.
    let mut auth_server_candidates: Vec<Url> = Vec::new();
    if let Some(ref prm) = protected_resource {
        if !prm.authorization_servers.is_empty() {
            for raw_as in &prm.authorization_servers {
                let validated = validate_oauth_url(raw_as, &options.url_policy)?;
                auth_server_candidates.push(validated);
            }
        }
    }

    if auth_server_candidates.is_empty() {
        if let Some(hint) = &options.auth_server_hint {
            let validated = validate_oauth_url(hint, &options.url_policy)?;
            auth_server_candidates.push(validated);
        } else {
            let mut server_base = parsed_server.clone();
            server_base.set_query(None);
            server_base.set_fragment(None);
            auth_server_candidates.push(server_base.clone());
            if !server_base.path().trim_end_matches('/').is_empty() {
                let origin_str = server_base.origin().ascii_serialization();
                if let Ok(origin_url) = Url::parse(&origin_str) {
                    if !auth_server_candidates.contains(&origin_url) {
                        auth_server_candidates.push(origin_url);
                    }
                }
            }
        }
    }

    // Step 3: Probe RFC 8414 / OIDC authorization server metadata with strict §3.3 issuer checks.
    let mut discovered_as: Option<AuthorizationServerMetadata> = None;

    'servers: for issuer_base in &auth_server_candidates {
        for meta_url in rfc8414_metadata_urls(issuer_base) {
            let Some(raw_json) = fetch_metadata_json(
                broker,
                &meta_url,
                epochs,
                &options.url_policy,
                options.timeout,
            )
            .await?
            else {
                continue;
            };
            if let Some(meta) =
                parse_authorization_server_metadata(&raw_json, issuer_base, &options.url_policy)?
            {
                discovered_as = Some(meta);
                break 'servers;
            }
        }
    }

    let Some(authorization_server) = discovered_as else {
        return Err(McpError::OAuth(
            "could not discover valid RFC 9728 / RFC 8414 OAuth metadata".to_owned(),
        ));
    };

    let (resource, resource_is_fallback) = match &protected_resource {
        Some(prm) => (prm.resource.clone(), false),
        None => (parsed_server.to_string(), true),
    };

    // MCP Scope Selection Strategy: challenge scopes take precedence over PRM scopes_supported;
    // authorization server `scopes_supported` is a catalogue, not the resource's required grant.
    let scopes = if !options.challenge_scopes.is_empty() {
        options.challenge_scopes.clone()
    } else if let Some(ref prm) = protected_resource {
        prm.scopes_supported.clone()
    } else {
        Vec::new()
    };

    Ok(OAuthDiscoveryResult {
        protected_resource,
        authorization_server,
        resource,
        resource_is_fallback,
        scopes,
    })
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "timeout milliseconds are strictly bounded far below u64::MAX"
)]
async fn fetch_metadata_json(
    broker: &dyn HttpCredentialBroker,
    url: &Url,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
) -> Result<Option<Value>, McpError> {
    let mut headers = BTreeMap::new();
    headers.insert("accept".to_owned(), "application/json".to_owned());

    let req = HttpBrokerRequest {
        method: "GET".to_owned(),
        url: url.to_string(),
        headers,
        body: Vec::new(),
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

    let resp = broker
        .execute_http(req)
        .await
        .map_err(|err| McpError::OAuth(format!("OAuth metadata fetch failed: {err}")))?;

    verify_response_redirect_safety(url, &resp, policy)?;

    if resp.status == 404 {
        return Ok(None);
    }
    if !(200..300).contains(&resp.status) {
        return Ok(None);
    }
    if resp.body.len() > MAX_OAUTH_METADATA_BYTES {
        return Err(McpError::PayloadTooLarge {
            max_bytes: MAX_OAUTH_METADATA_BYTES,
            actual_bytes: resp.body.len(),
        });
    }
    let parsed: Value = serde_json::from_slice(&resp.body)
        .map_err(|err| McpError::OAuth(format!("invalid JSON in OAuth metadata: {err}")))?;
    if !parsed.is_object() {
        return Ok(None);
    }
    Ok(Some(parsed))
}

fn parse_protected_resource_metadata(
    raw: &Value,
    queried_server: &Url,
    policy: &OAuthUrlPolicy,
) -> Result<Option<ProtectedResourceMetadata>, McpError> {
    let Some(obj) = raw.as_object() else {
        return Ok(None);
    };
    let Some(resource_str) = obj
        .get("resource")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
    else {
        return Err(McpError::OAuth(
            "RFC 9728 §3.3 protected resource metadata missing required `resource`".to_owned(),
        ));
    };

    let resource_url = validate_oauth_url(resource_str, policy)?;
    if resource_url.query().is_some() {
        return Err(McpError::OAuth(
            "RFC 9728 §2 protected resource `resource` URL must not contain query parameters"
                .to_owned(),
        ));
    }
    if resource_url.origin() != queried_server.origin() {
        return Err(McpError::OAuth(format!(
            "RFC 9728 §3.3 resource origin mismatch: expected origin of `{queried_server}`, got `{resource_url}`"
        )));
    }
    let server_path = queried_server.path().trim_end_matches('/');
    let resource_path = resource_url.path().trim_end_matches('/');
    let path_matches = resource_path.is_empty()
        || server_path == resource_path
        || server_path
            .strip_prefix(resource_path)
            .is_some_and(|rest| rest.starts_with('/'));
    if !path_matches {
        return Err(McpError::OAuth(format!(
            "RFC 9728 §3.3 resource mismatch: `{resource_url}` does not match server `{queried_server}`"
        )));
    }

    let auth_servers_raw = obj.get("authorization_servers").and_then(Value::as_array);
    let mut authorization_servers = Vec::new();
    if let Some(entries) = auth_servers_raw {
        if entries.len() > MAX_AUTHORIZATION_SERVERS {
            return Err(McpError::OAuth(format!(
                "RFC 9728 authorization_servers exceeds max {MAX_AUTHORIZATION_SERVERS}"
            )));
        }
        for entry in entries {
            let Some(url_str) = entry.as_str() else {
                return Err(McpError::OAuth(
                    "RFC 9728 authorization_servers entry must be a string".to_owned(),
                ));
            };
            let validated = validate_oauth_url(url_str, policy)?;
            authorization_servers.push(validated.to_string());
        }
    }

    let scopes_supported = read_string_array_bounded(obj.get("scopes_supported"), MAX_OAUTH_SCOPES);
    let bearer_methods_supported =
        read_string_array_bounded(obj.get("bearer_methods_supported"), 16);
    let resource_documentation = obj
        .get("resource_documentation")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Ok(Some(ProtectedResourceMetadata {
        resource: resource_url.to_string(),
        authorization_servers,
        scopes_supported,
        bearer_methods_supported,
        resource_documentation,
    }))
}

fn parse_authorization_server_metadata(
    raw: &Value,
    queried_base: &Url,
    policy: &OAuthUrlPolicy,
) -> Result<Option<AuthorizationServerMetadata>, McpError> {
    let Some(obj) = raw.as_object() else {
        return Ok(None);
    };
    let Some(auth_ep) = obj.get("authorization_endpoint").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(token_ep) = obj.get("token_endpoint").and_then(Value::as_str) else {
        return Ok(None);
    };

    let Some(issuer_str) = obj
        .get("issuer")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
    else {
        return Err(McpError::OAuth(
            "RFC 8414 §3.3 authorization server metadata missing required `issuer`".to_owned(),
        ));
    };

    let _ = validate_oauth_url(issuer_str, policy)?;
    let norm_issuer = normalize_issuer_url(issuer_str);
    let norm_base = normalize_issuer_url(queried_base.as_str());
    if norm_issuer.is_none() || norm_issuer != norm_base {
        return Err(McpError::OAuth(format!(
            "RFC 8414 §3.3 issuer mismatch: expected `{queried_base}`, got `{issuer_str}`"
        )));
    }

    let validated_auth = validate_oauth_url(auth_ep, policy)?.to_string();
    let validated_token = validate_oauth_url(token_ep, policy)?.to_string();
    let registration_endpoint = match obj
        .get("registration_endpoint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        Some(reg) => Some(validate_oauth_url(reg, policy)?.to_string()),
        None => None,
    };
    let revocation_endpoint = match obj
        .get("revocation_endpoint")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        Some(rev) => Some(validate_oauth_url(rev, policy)?.to_string()),
        None => None,
    };

    let code_challenge_methods_supported =
        read_string_array_bounded(obj.get("code_challenge_methods_supported"), 16);
    if !code_challenge_methods_supported
        .iter()
        .any(|method| method == "S256")
    {
        return Err(McpError::OAuth(
            "authorization server metadata must explicitly advertise PKCE S256 in code_challenge_methods_supported"
                .to_owned(),
        ));
    }

    Ok(Some(AuthorizationServerMetadata {
        issuer: issuer_str.to_owned(),
        authorization_endpoint: validated_auth,
        token_endpoint: validated_token,
        registration_endpoint,
        revocation_endpoint,
        scopes_supported: read_string_array_bounded(obj.get("scopes_supported"), MAX_OAUTH_SCOPES),
        response_types_supported: read_string_array_bounded(
            obj.get("response_types_supported"),
            16,
        ),
        grant_types_supported: read_string_array_bounded(obj.get("grant_types_supported"), 16),
        code_challenge_methods_supported,
    }))
}

fn read_string_array_bounded(val: Option<&Value>, max_items: usize) -> Vec<String> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .take(max_items)
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty() && item.len() <= 256)
        .map(ToOwned::to_owned)
        .collect()
}

fn skip_delims(chars: &[char], pos: &mut usize, pred: impl Fn(char) -> bool) {
    while let Some(&ch) = chars.get(*pos) {
        if pred(ch) {
            *pos = pos.saturating_add(1);
        } else {
            break;
        }
    }
}

fn read_token(chars: &[char], pos: &mut usize) -> String {
    let mut out = String::new();
    while let Some(&ch) = chars.get(*pos) {
        if ch.is_ascii_whitespace() || matches!(ch, '=' | ',' | '"') {
            break;
        }
        out.push(ch);
        *pos = pos.saturating_add(1);
    }
    out
}

fn read_quoted_string(chars: &[char], pos: &mut usize) -> String {
    // Consume opening quote.
    if chars.get(*pos) == Some(&'"') {
        *pos = pos.saturating_add(1);
    }
    let mut out = String::new();
    while let Some(&ch) = chars.get(*pos) {
        *pos = pos.saturating_add(1);
        if ch == '\\' {
            if let Some(&escaped) = chars.get(*pos) {
                out.push(escaped);
                *pos = pos.saturating_add(1);
            }
        } else if ch == '"' {
            break;
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn www_authenticate_parser_extracts_insufficient_scope_and_resource_metadata() {
        let header = r#"Bearer realm="mcp-api", error="insufficient_scope", scope="files:read files:write", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/v1""#;
        let step_up = extract_insufficient_scope(&[header.to_owned()]).unwrap();
        assert_eq!(step_up.required_scopes, vec!["files:read", "files:write"]);
        assert_eq!(
            step_up.resource_metadata_url.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/v1")
        );
        assert_eq!(step_up.realm.as_deref(), Some("mcp-api"));

        // Multi-scheme header: Basic followed by Bearer insufficient_scope.
        let multi = r#"Basic realm="legacy", Bearer realm="mcp", error="insufficient_scope", scope="admin:write""#;
        let multi_parsed = parse_www_authenticate(multi);
        assert_eq!(multi_parsed.len(), 2);
        assert_eq!(multi_parsed[0].scheme, "Basic");
        assert_eq!(multi_parsed[1].scheme, "Bearer");
        let multi_step = extract_insufficient_scope(&[multi.to_owned()]).unwrap();
        assert_eq!(multi_step.required_scopes, vec!["admin:write"]);

        let invalid_token = r#"Bearer error="invalid_token", error_description="expired""#;
        assert!(extract_insufficient_scope(&[invalid_token.to_owned()]).is_none());
    }

    #[test]
    fn well_known_url_builders_follow_rfc9728_and_rfc8414_precedence() {
        let server = Url::parse("https://gateway.example.com/tenant/mcp").unwrap();
        let prm = rfc9728_metadata_urls(&server);
        assert_eq!(
            prm.iter().map(Url::as_str).collect::<Vec<_>>(),
            vec![
                "https://gateway.example.com/.well-known/oauth-protected-resource/tenant/mcp",
                "https://gateway.example.com/.well-known/oauth-protected-resource",
            ]
        );

        let issuer = Url::parse("https://auth.example.com/realms/dev").unwrap();
        let as_urls = rfc8414_metadata_urls(&issuer);
        assert_eq!(
            as_urls.iter().map(Url::as_str).collect::<Vec<_>>(),
            vec![
                "https://auth.example.com/.well-known/oauth-authorization-server/realms/dev",
                "https://auth.example.com/realms/dev/.well-known/openid-configuration",
                "https://auth.example.com/.well-known/openid-configuration/realms/dev",
                "https://auth.example.com/realms/dev/.well-known/oauth-authorization-server",
            ]
        );
    }
}
