//! Fail-closed, DNS-pinned HTTP execution choke point shared by every OAuth endpoint call
//! (RFC 9728 protected-resource metadata, RFC 8414 / OIDC discovery, RFC 7591 dynamic client
//! registration, OAuth 2.0 token exchange/refresh, RFC 7009 token revocation, and any allowed
//! redirect hops) (`CS-34`, `CS-37`, `B5`).
//!
//! # Security Invariants
//! - Every hop is resolved and SSRF-checked through [`validate_and_resolve_oauth_url`] right
//!   before dispatch.
//! - Every hop is dispatched strictly through [`HttpCredentialBroker::execute_http_pinned`] with
//!   a non-empty validated `SocketAddr` slice.
//! - Fails closed if DNS resolution yields zero addresses or if the broker does not support
//!   pinning — NEVER falls back to unpinned [`HttpCredentialBroker::execute_http`].

use std::{collections::BTreeMap, future::Future, time::Duration};

use oms_contracts::{HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy};
use oms_sdk::HttpCredentialBroker;
use zeroize::{Zeroize, Zeroizing};

use super::url_guard::{
    OAuthUrlPolicy, validate_and_resolve_oauth_url, verify_response_redirect_safety,
};
use crate::{client::HttpBrokerEpochs, error::McpError};

/// Hard maximum HTTP redirect hops followed when `policy.redirect_policy` permits redirects
/// (`CS-37`).
pub(super) const MAX_OAUTH_REDIRECT_HOPS: u8 = 5;

pub(super) struct PinnedOAuthHttpRequest {
    pub(super) method: &'static str,
    pub(super) url: String,
    pub(super) headers: BTreeMap<String, String>,
    pub(super) body: Zeroizing<Vec<u8>>,
    pub(super) contains_secrets: bool,
    pub(super) context_label: &'static str,
}

pub(super) struct PinnedOAuthHttpResponse {
    pub(super) response: HttpBrokerResponse,
    pub(super) body: Zeroizing<Vec<u8>>,
}

/// Resolve every hop under `policy` and execute strictly via
/// [`HttpCredentialBroker::execute_http_pinned`], failing closed if DNS pinning fails or the
/// broker refuses pinned execution.
pub(super) async fn execute_pinned_oauth_http(
    broker: &dyn HttpCredentialBroker,
    request: PinnedOAuthHttpRequest,
    epochs: HttpBrokerEpochs,
    policy: &OAuthUrlPolicy,
    timeout: Duration,
) -> Result<PinnedOAuthHttpResponse, McpError> {
    let deadline = tokio::time::Instant::now().checked_add(timeout);
    let PinnedOAuthHttpRequest {
        mut method,
        url: mut current_url,
        mut headers,
        mut body,
        contains_secrets,
        context_label,
    } = request;

    let mut hop_count: u8 = 0;

    loop {
        let remaining = remaining_timeout(deadline, timeout, context_label)?;
        let validated = run_with_deadline(
            deadline,
            validate_and_resolve_oauth_url(&current_url, policy),
            context_label,
        )
        .await?;

        // Belt-and-suspenders guard: NEVER invoke `execute_http_pinned(..., &[])`, because
        // `oms_sdk::HttpCredentialBroker`'s default impl delegates empty slices to unpinned
        // `execute_http`.
        if validated.pinned_addrs.is_empty() {
            return Err(McpError::OAuth(format!(
                "{context_label} refused: DNS resolution produced no pinned socket addresses"
            )));
        }

        // Cross-origin broker redirects cannot be covered by initial-host `pinned_addrs`, so
        // send `DenyAll` to the broker under `AllowListedOrigins` and handle any returned 3xx
        // hop explicitly below with fresh DNS resolution + pinning for each destination host.
        let broker_redirect_policy = match policy.redirect_policy {
            RedirectPolicy::DenyAll | RedirectPolicy::AllowListedOrigins { .. } => {
                RedirectPolicy::DenyAll
            }
            RedirectPolicy::SameOriginOnly => RedirectPolicy::SameOriginOnly,
        };

        let hop_body = if policy.redirect_policy == RedirectPolicy::DenyAll {
            std::mem::take(&mut *body)
        } else {
            body.as_slice().to_vec()
        };

        let timeout_ms = u64::try_from(remaining.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let broker_req = HttpBrokerRequest {
            method: method.to_owned(),
            url: validated.url.to_string(),
            headers: headers.clone(),
            body: hop_body,
            secret_handle: None,
            credential_header: None,
            credential_prefix: None,
            credential_scope: None,
            redirect_policy: broker_redirect_policy,
            timeout_ms,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        };

        let mut resp = match deadline {
            Some(at) => tokio::time::timeout_at(
                at,
                broker.execute_http_pinned(broker_req, &validated.pinned_addrs),
            )
            .await
            .map_err(|_elapsed| McpError::OAuth(format!("{context_label} timed out")))?
            .map_err(|err| McpError::OAuth(format!("{context_label} failed: {err}")))?,
            None => broker
                .execute_http_pinned(broker_req, &validated.pinned_addrs)
                .await
                .map_err(|err| McpError::OAuth(format!("{context_label} failed: {err}")))?,
        };
        let resp_body = Zeroizing::new(std::mem::take(&mut resp.body));

        if matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && !matches!(policy.redirect_policy, RedirectPolicy::DenyAll)
        {
            if hop_count >= MAX_OAUTH_REDIRECT_HOPS {
                return Err(McpError::OAuth(format!(
                    "{context_label} refused: HTTP redirect limit ({MAX_OAUTH_REDIRECT_HOPS}) exceeded"
                )));
            }
            let location = find_header_case_insensitive(&resp.headers, "location")
                .map(str::trim)
                .filter(|val| !val.is_empty())
                .ok_or_else(|| {
                    McpError::OAuth(format!(
                        "{context_label} refused: HTTP redirect missing valid Location header"
                    ))
                })?;
            let next_url = validated.url.join(location).map_err(|err| {
                McpError::OAuth(format!(
                    "{context_label} refused: invalid redirect Location URL: {err}"
                ))
            })?;

            if validated.url.scheme() == "https" && next_url.scheme() != "https" {
                return Err(McpError::OAuth(format!(
                    "{context_label} refused: HTTPS-to-HTTP redirect downgrade forbidden"
                )));
            }

            let same_origin = next_url.origin() == validated.url.origin();
            match &policy.redirect_policy {
                RedirectPolicy::SameOriginOnly => {
                    if !same_origin {
                        return Err(McpError::OAuth(
                            "OAuth HTTP cross-origin redirect refused".to_owned(),
                        ));
                    }
                }
                RedirectPolicy::AllowListedOrigins { origins } => {
                    let next_origin = next_url.origin().ascii_serialization();
                    let allowed =
                        same_origin || origins.iter().any(|allowed| allowed == &next_origin);
                    if !allowed {
                        return Err(McpError::OAuth(
                            "OAuth HTTP redirect target not in allowlisted origins".to_owned(),
                        ));
                    }
                }
                RedirectPolicy::DenyAll => {
                    return Err(McpError::OAuth(
                        "OAuth HTTP redirect refused under RedirectPolicy::DenyAll".to_owned(),
                    ));
                }
            }

            if resp.status == 303 || (matches!(resp.status, 301 | 302) && method == "POST") {
                method = "GET";
                body.zeroize();
                headers.retain(|name, _| !name.eq_ignore_ascii_case("content-type"));
            }

            if !same_origin {
                if contains_secrets && !body.is_empty() {
                    return Err(McpError::OAuth(format!(
                        "{context_label} refused: cross-origin redirect cannot forward secret OAuth request body"
                    )));
                }
                headers.retain(|name, _| {
                    !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "authorization"
                            | "proxy-authorization"
                            | "cookie"
                            | "x-api-key"
                            | "api-key"
                    )
                });
            }

            current_url = next_url.to_string();
            hop_count = hop_count.saturating_add(1);
            continue;
        }

        verify_response_redirect_safety(&validated.url, &resp, policy)?;

        return Ok(PinnedOAuthHttpResponse {
            response: resp,
            body: resp_body,
        });
    }
}

fn remaining_timeout(
    deadline: Option<tokio::time::Instant>,
    fallback: Duration,
    context_label: &str,
) -> Result<Duration, McpError> {
    match deadline {
        Some(at) => {
            let now = tokio::time::Instant::now();
            if now >= at {
                return Err(McpError::OAuth(format!("{context_label} timed out")));
            }
            Ok(at.saturating_duration_since(now))
        }
        None => Ok(fallback),
    }
}

async fn run_with_deadline<T, F>(
    deadline: Option<tokio::time::Instant>,
    fut: F,
    context_label: &str,
) -> Result<T, McpError>
where
    F: Future<Output = Result<T, McpError>>,
{
    match deadline {
        Some(at) => tokio::time::timeout_at(at, fut)
            .await
            .map_err(|_elapsed| McpError::OAuth(format!("{context_label} timed out")))?,
        None => fut.await,
    }
}

fn find_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, val)| val.as_str())
}
