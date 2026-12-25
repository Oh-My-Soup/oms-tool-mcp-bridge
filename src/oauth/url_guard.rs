//! SSRF-safe HTTPS URL enforcement, DNS resolution with IP-range verification, and redirect
//! policy validation for MCP OAuth discovery, RFC 7591 dynamic client registration, token
//! exchange/refresh, and RFC 7009 token revocation (`CS-34`, `CS-37`, `B5`).

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerResponse, RedirectPolicy};
use oms_sdk::is_bidi_control;
use url::{Host, Url};

use crate::error::McpError;

/// Maximum accepted URL length for OAuth discovery, authorization, registration, and token URLs
/// (`CS-37`).
pub const MAX_OAUTH_URL_BYTES: usize = 4096;

/// Hard upper bound on DNS socket addresses accepted per OAuth endpoint resolution (`CS-37`).
pub const MAX_OAUTH_RESOLVED_ADDRS: usize = 32;

/// Default DNS resolution timeout enforced by [`TokioOAuthDnsResolver`] (`CS-37`).
pub const DEFAULT_OAUTH_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Hard upper bound on DNS resolution timeout (`CS-37`).
pub const HARD_MAX_OAUTH_DNS_TIMEOUT: Duration = Duration::from_secs(30);

/// Async DNS resolver abstraction enabling deterministic offline SSRF / DNS-rebinding testing
/// alongside real OS DNS resolution ([`TokioOAuthDnsResolver`]) (`CS-34`).
#[async_trait]
pub trait OAuthDnsResolver: Send + Sync + fmt::Debug {
    /// Resolve `host:port` to a bounded, non-empty list of socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, McpError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a strict bounded timeout
/// (`CS-34`, `CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokioOAuthDnsResolver {
    timeout: Duration,
}

impl Default for TokioOAuthDnsResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_OAUTH_DNS_TIMEOUT,
        }
    }
}

impl TokioOAuthDnsResolver {
    /// Create a [`TokioOAuthDnsResolver`] with a custom lookup timeout clamped to
    /// [`HARD_MAX_OAUTH_DNS_TIMEOUT`].
    pub fn with_timeout(timeout: Duration) -> Self {
        let clamped = if timeout.is_zero() {
            DEFAULT_OAUTH_DNS_TIMEOUT
        } else {
            timeout.min(HARD_MAX_OAUTH_DNS_TIMEOUT)
        };
        Self { timeout: clamped }
    }

    /// Configured DNS lookup timeout.
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

#[async_trait]
impl OAuthDnsResolver for TokioOAuthDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, McpError> {
        let iter = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_elapsed| {
                McpError::OAuth(format!(
                    "OAuth DNS resolution timed out for `{host}` after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|err| {
                McpError::OAuth(format!("OAuth DNS resolution failed for `{host}`: {err}"))
            })?;
        let addrs: Vec<SocketAddr> = iter.take(MAX_OAUTH_RESOLVED_ADDRS).collect();
        if addrs.is_empty() {
            return Err(McpError::OAuth(format!(
                "OAuth DNS resolution returned no addresses for `{host}`"
            )));
        }
        Ok(addrs)
    }
}

/// Deterministic in-memory [`OAuthDnsResolver`] mapping hostnames to fixed IP addresses for
/// offline tests and explicit static pinning.
#[derive(Debug, Default, Clone)]
pub struct StaticOAuthDnsResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl StaticOAuthDnsResolver {
    /// Create an empty static DNS table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Map `host` (case-insensitive, trailing dot stripped) to one or more IP addresses.
    pub fn with_record(mut self, host: impl AsRef<str>, addrs: Vec<IpAddr>) -> Self {
        let key = normalize_hostname(host.as_ref());
        self.records.insert(key, addrs);
        self
    }
}

#[async_trait]
impl OAuthDnsResolver for StaticOAuthDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, McpError> {
        let key = normalize_hostname(host);
        let Some(ips) = self.records.get(&key) else {
            return Err(McpError::OAuth(format!(
                "OAuth static DNS resolver has no record for `{host}`"
            )));
        };
        let addrs: Vec<SocketAddr> = ips
            .iter()
            .take(MAX_OAUTH_RESOLVED_ADDRS)
            .map(|ip| SocketAddr::new(*ip, port))
            .collect();
        if addrs.is_empty() {
            return Err(McpError::OAuth(format!(
                "OAuth static DNS record for `{host}` is empty"
            )));
        }
        Ok(addrs)
    }
}

/// An OAuth endpoint URL whose syntax, scheme, host, and resolved IP addresses all passed
/// [`OAuthUrlPolicy`] and are pinned for [`oms_sdk::HttpCredentialBroker::execute_http_pinned`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedOAuthEndpoint {
    /// Validated endpoint URL.
    pub url: Url,
    /// Normalized host string (without IPv6 brackets).
    pub host: String,
    /// Effective TCP port (`1..=65535`).
    pub port: u16,
    /// Non-empty bounded list of validated socket addresses pinned for the broker request.
    pub pinned_addrs: Vec<SocketAddr>,
}

/// Policy enforcing HTTPS, blocking private/link-local/metadata SSRF targets (both syntactically
/// and on every resolved DNS IP), and restricting HTTP redirects on every OAuth metadata, DCR,
/// token exchange/refresh, and revocation request (`CS-34`, `B5`).
#[derive(Debug, Clone)]
pub struct OAuthUrlPolicy {
    /// Require `https://` scheme (defaults to `true`).
    pub require_https: bool,
    /// Block private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local
    /// (`169.254/16`, `fe80::/10`), loopback (`127/8`, `::1`, `localhost`), CGNAT
    /// (`100.64/10`), unspecified (`0.0.0.0/8`, `::`), multicast, broadcast, and cloud
    /// metadata hostnames/IPs (defaults to `true`).
    pub block_private_and_link_local: bool,
    /// Explicit test-only opt-in permitting `http://` and direct loopback hosts (`127.0.0.1`,
    /// `[::1]`, `localhost`) against local mock HTTP servers. Never allows non-loopback domains
    /// to resolve to loopback, and never weakens private/link-local/metadata blocking! Defaults
    /// to `false` (fail closed).
    pub allow_insecure_loopback_for_tests: bool,
    /// Redirect policy enforced on every brokered OAuth HTTP request.
    /// Defaults to [`RedirectPolicy::DenyAll`].
    pub redirect_policy: RedirectPolicy,
    /// Optional custom DNS resolver; defaults to [`TokioOAuthDnsResolver`] when `None`.
    dns_resolver: Option<Arc<dyn OAuthDnsResolver>>,
}

impl Default for OAuthUrlPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl OAuthUrlPolicy {
    /// Production fail-closed policy: HTTPS-only, blocks all loopback/private/link-local/metadata
    /// targets across URL syntax and DNS resolution, and enforces [`RedirectPolicy::DenyAll`].
    pub const fn strict() -> Self {
        Self {
            require_https: true,
            block_private_and_link_local: true,
            allow_insecure_loopback_for_tests: false,
            redirect_policy: RedirectPolicy::DenyAll,
            dns_resolver: None,
        }
    }

    /// Test policy permitting `http://` strictly on direct loopback (`127.0.0.1`, `[::1]`,
    /// `localhost`) while still blocking private RFC 1918, link-local, IMDS, non-loopback
    /// `http://` URLs, and non-loopback domains resolving to loopback.
    pub const fn for_loopback_tests() -> Self {
        Self {
            require_https: true,
            block_private_and_link_local: true,
            allow_insecure_loopback_for_tests: true,
            redirect_policy: RedirectPolicy::DenyAll,
            dns_resolver: None,
        }
    }

    /// Configure explicit [`RedirectPolicy`] (e.g. [`RedirectPolicy::DenyAll`] or
    /// [`RedirectPolicy::SameOriginOnly`]).
    pub fn with_redirect_policy(mut self, redirect_policy: RedirectPolicy) -> Self {
        self.redirect_policy = redirect_policy;
        self
    }

    /// Inject a custom [`OAuthDnsResolver`] used by [`validate_and_resolve_oauth_url`] and all
    /// brokered OAuth HTTP requests.
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn OAuthDnsResolver>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }

    /// Borrow the explicitly injected [`OAuthDnsResolver`], if any.
    pub fn dns_resolver(&self) -> Option<&Arc<dyn OAuthDnsResolver>> {
        self.dns_resolver.as_ref()
    }
}

/// Validate an OAuth endpoint, issuer, or metadata URL syntactically against `policy` (`CS-34`).
pub fn validate_oauth_url(raw_url: &str, policy: &OAuthUrlPolicy) -> Result<Url, McpError> {
    if raw_url.is_empty() || raw_url.len() > MAX_OAUTH_URL_BYTES {
        return Err(McpError::OAuth(format!(
            "OAuth URL must be 1..={MAX_OAUTH_URL_BYTES} bytes"
        )));
    }
    if raw_url.bytes().any(|byte| byte <= 0x20 || byte == 0x7F)
        || raw_url.chars().any(is_bidi_control)
    {
        return Err(McpError::OAuth(
            "OAuth URL contains forbidden control, whitespace, or bidi characters".to_owned(),
        ));
    }

    let parsed = Url::parse(raw_url)
        .map_err(|err| McpError::OAuth(format!("invalid OAuth URL syntax: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpError::OAuth(
            "OAuth URL must not contain userinfo credentials".to_owned(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(McpError::OAuth(
            "OAuth URL must not contain a fragment".to_owned(),
        ));
    }

    let host = parsed
        .host()
        .ok_or_else(|| McpError::OAuth("OAuth URL must contain a host".to_owned()))?;
    let loopback = is_loopback_host(&host);

    match parsed.scheme() {
        "https" => {}
        "http" if policy.allow_insecure_loopback_for_tests && loopback => {}
        "http" if !policy.require_https => {}
        scheme => {
            return Err(McpError::OAuth(format!(
                "OAuth URL scheme `{scheme}` refused: HTTPS is required"
            )));
        }
    }

    if policy.block_private_and_link_local {
        if loopback {
            if !policy.allow_insecure_loopback_for_tests {
                return Err(McpError::OAuth(
                    "OAuth URL targeting loopback host is refused by SSRF policy".to_owned(),
                ));
            }
        } else if is_forbidden_ssrf_host(&host) {
            return Err(McpError::OAuth(
                "OAuth URL targeting private, link-local, or internal metadata address is refused by SSRF policy"
                    .to_owned(),
            ));
        }
    }

    Ok(parsed)
}

/// Validate an OAuth endpoint URL against `policy`, resolve its hostname via `policy`'s
/// [`OAuthDnsResolver`] (defaulting to [`TokioOAuthDnsResolver`]), verify **every** returned IP
/// address fail-closed against SSRF ranges, and return the pinned [`SocketAddr`] targets (`CS-34`).
pub async fn validate_and_resolve_oauth_url(
    raw_url: &str,
    policy: &OAuthUrlPolicy,
) -> Result<ValidatedOAuthEndpoint, McpError> {
    let parsed = validate_oauth_url(raw_url, policy)?;
    if parsed.port() == Some(0) {
        return Err(McpError::OAuth(
            "OAuth URL must not specify port 0".to_owned(),
        ));
    }
    let port = parsed
        .port_or_known_default()
        .filter(|value| *value > 0)
        .ok_or_else(|| McpError::OAuth("OAuth URL missing a resolvable port".to_owned()))?;

    let host = parsed
        .host()
        .ok_or_else(|| McpError::OAuth("OAuth URL must contain a host".to_owned()))?;

    match host {
        Host::Ipv4(addr) => {
            let ip = IpAddr::V4(addr);
            let allow_loopback = policy.allow_insecure_loopback_for_tests && addr.is_loopback();
            validate_resolved_ip(ip, allow_loopback, policy.block_private_and_link_local)?;
            Ok(ValidatedOAuthEndpoint {
                url: parsed,
                host: addr.to_string(),
                port,
                pinned_addrs: vec![SocketAddr::new(ip, port)],
            })
        }
        Host::Ipv6(addr) => {
            let ip = IpAddr::V6(addr);
            let allow_loopback = policy.allow_insecure_loopback_for_tests && addr.is_loopback();
            validate_resolved_ip(ip, allow_loopback, policy.block_private_and_link_local)?;
            Ok(ValidatedOAuthEndpoint {
                url: parsed,
                host: addr.to_string(),
                port,
                pinned_addrs: vec![SocketAddr::new(ip, port)],
            })
        }
        Host::Domain(domain) => {
            let normalized = normalize_hostname(domain);
            if normalized.is_empty() {
                return Err(McpError::OAuth(
                    "OAuth URL hostname must not be empty".to_owned(),
                ));
            }
            let resolved = match &policy.dns_resolver {
                Some(custom) => custom.resolve(domain, port).await?,
                None => {
                    TokioOAuthDnsResolver::default()
                        .resolve(domain, port)
                        .await?
                }
            };
            let pinned_addrs: Vec<SocketAddr> = resolved
                .into_iter()
                .take(MAX_OAUTH_RESOLVED_ADDRS)
                .collect();
            if pinned_addrs.is_empty() {
                return Err(McpError::OAuth(format!(
                    "OAuth DNS resolution returned no addresses for `{normalized}`"
                )));
            }

            // Only explicit loopback hostnames (`localhost` / `*.localhost`) may resolve to
            // loopback under `for_loopback_tests()`; public-looking domains resolving to
            // loopback are ALWAYS refused.
            let allow_loopback =
                policy.allow_insecure_loopback_for_tests && is_loopback_host(&host);

            // Fail closed: EVERY resolved address must match the expected port and pass the
            // SSRF IP filter so dual-record DNS cannot smuggle a private or metadata IP.
            for addr in &pinned_addrs {
                if addr.port() != port {
                    return Err(McpError::OAuth(format!(
                        "OAuth DNS resolver returned mismatched port {} for `{normalized}` (expected {port})",
                        addr.port()
                    )));
                }
                validate_resolved_ip(
                    addr.ip(),
                    allow_loopback,
                    policy.block_private_and_link_local,
                )?;
            }

            if parsed.scheme() == "http"
                && policy.require_https
                && policy.allow_insecure_loopback_for_tests
                && !pinned_addrs.iter().all(|addr| addr.ip().is_loopback())
            {
                return Err(McpError::OAuth(format!(
                    "plaintext HTTP OAuth URL is permitted only when `{normalized}` resolves exclusively to loopback"
                )));
            }

            Ok(ValidatedOAuthEndpoint {
                url: parsed,
                host: normalized,
                port,
                pinned_addrs,
            })
        }
    }
}

fn validate_resolved_ip(
    ip: IpAddr,
    allow_direct_loopback: bool,
    block_private_and_link_local: bool,
) -> Result<(), McpError> {
    if !block_private_and_link_local {
        return Ok(());
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                if allow_direct_loopback {
                    return Ok(());
                }
                return Err(McpError::OAuth(
                    "OAuth endpoint resolved to loopback address refused by SSRF policy".to_owned(),
                ));
            }
            if is_forbidden_ssrf_ipv4(v4) {
                return Err(McpError::OAuth(
                    "OAuth endpoint resolved to private, link-local, or internal metadata address refused by SSRF policy"
                        .to_owned(),
                ));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            // Never allow IPv4-mapped IPv6 (`::ffff:127.0.0.1` etc.) to bypass loopback checks.
            if v6.to_ipv4_mapped().is_some() && is_forbidden_ssrf_ipv6(v6) {
                return Err(McpError::OAuth(
                    "OAuth endpoint resolved to forbidden IPv4-mapped IPv6 address refused by SSRF policy"
                        .to_owned(),
                ));
            }
            if v6.is_loopback() {
                if allow_direct_loopback {
                    return Ok(());
                }
                return Err(McpError::OAuth(
                    "OAuth endpoint resolved to IPv6 loopback address refused by SSRF policy"
                        .to_owned(),
                ));
            }
            if is_forbidden_ssrf_ipv6(v6) {
                return Err(McpError::OAuth(
                    "OAuth endpoint resolved to private, link-local, or internal metadata IPv6 address refused by SSRF policy"
                        .to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// Validate an OAuth callback `redirect_uri` (per RFC 8252 native apps: `http://127.0.0.1:...`,
/// `http://[::1]:...`, `http://localhost:...`, or `https://...`).
pub fn validate_oauth_redirect_uri(raw_uri: &str) -> Result<Url, McpError> {
    if raw_uri.is_empty() || raw_uri.len() > MAX_OAUTH_URL_BYTES {
        return Err(McpError::OAuth(format!(
            "OAuth redirect_uri must be 1..={MAX_OAUTH_URL_BYTES} bytes"
        )));
    }
    if raw_uri.bytes().any(|byte| byte <= 0x20 || byte == 0x7F)
        || raw_uri.chars().any(is_bidi_control)
    {
        return Err(McpError::OAuth(
            "OAuth redirect_uri contains forbidden control or whitespace characters".to_owned(),
        ));
    }
    let parsed = Url::parse(raw_uri)
        .map_err(|err| McpError::OAuth(format!("invalid OAuth redirect_uri: {err}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(McpError::OAuth(
            "OAuth redirect_uri must not contain userinfo or fragments".to_owned(),
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| McpError::OAuth("OAuth redirect_uri must specify a host".to_owned()))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_host(&host) => Ok(parsed),
        other => Err(McpError::OAuth(format!(
            "OAuth redirect_uri scheme `{other}` requires https or loopback http"
        ))),
    }
}

/// Verify that a brokered HTTP response respected `policy.redirect_policy` and did not downgrade
/// or redirect across origins (`B5`).
pub fn verify_response_redirect_safety(
    requested_url: &Url,
    response: &HttpBrokerResponse,
    policy: &OAuthUrlPolicy,
) -> Result<(), McpError> {
    match &policy.redirect_policy {
        RedirectPolicy::DenyAll => {
            if response.redirect_count > 0 || (300..400).contains(&response.status) {
                return Err(McpError::OAuth(
                    "OAuth HTTP redirect refused under RedirectPolicy::DenyAll".to_owned(),
                ));
            }
        }
        RedirectPolicy::SameOriginOnly => {
            if response.redirect_count > 0 && response.final_url.trim().is_empty() {
                return Err(McpError::OAuth(
                    "OAuth HTTP redirect missing final_url cannot be verified under RedirectPolicy::SameOriginOnly"
                        .to_owned(),
                ));
            }
            if !response.final_url.trim().is_empty() {
                let final_parsed = validate_oauth_url(&response.final_url, policy)?;
                if final_parsed.origin() != requested_url.origin() {
                    return Err(McpError::OAuth(
                        "OAuth HTTP cross-origin redirect refused".to_owned(),
                    ));
                }
            }
        }
        RedirectPolicy::AllowListedOrigins { origins } => {
            if response.redirect_count > 0 && response.final_url.trim().is_empty() {
                return Err(McpError::OAuth(
                    "OAuth HTTP redirect missing final_url cannot be verified under RedirectPolicy::AllowListedOrigins"
                        .to_owned(),
                ));
            }
            if !response.final_url.trim().is_empty() {
                let final_parsed = validate_oauth_url(&response.final_url, policy)?;
                let final_origin = final_parsed.origin().ascii_serialization();
                let allowed = final_parsed.origin() == requested_url.origin()
                    || origins.iter().any(|item| item == &final_origin);
                if !allowed {
                    return Err(McpError::OAuth(
                        "OAuth HTTP redirect target not in allowlisted origins".to_owned(),
                    ));
                }
            }
        }
    }

    if !response.final_url.trim().is_empty() {
        let final_parsed = validate_oauth_url(&response.final_url, policy)?;
        if matches!(
            policy.redirect_policy,
            RedirectPolicy::DenyAll | RedirectPolicy::SameOriginOnly
        ) && final_parsed.origin() != requested_url.origin()
        {
            return Err(McpError::OAuth(
                "OAuth HTTP response origin mismatch refused".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Canonical RFC 8414 §3.3 / OIDC issuer normalization: lowercase `http`/`https` scheme and host,
/// no userinfo, query, or fragment, and trailing slashes stripped from the path.
pub fn normalize_issuer_url(raw: &str) -> Option<String> {
    if let Some((_, after_scheme)) = raw.split_once("://") {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        if authority.contains('@') {
            return None;
        }
    }
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?;
    let path = parsed.path().trim_end_matches('/');
    let mut out = format!("{}://{host}", parsed.scheme());
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(path);
    Some(out)
}

fn normalize_hostname(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => {
            let normalized = normalize_hostname(domain);
            normalized == "localhost" || normalized.ends_with(".localhost")
        }
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => addr.is_loopback(),
    }
}

fn is_forbidden_ssrf_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(addr) => is_forbidden_ssrf_ipv4(*addr),
        Host::Ipv6(addr) => is_forbidden_ssrf_ipv6(*addr),
        Host::Domain(domain) => {
            let lower = normalize_hostname(domain);
            if lower.is_empty() {
                return true;
            }
            let tld = lower.rsplit('.').next().unwrap_or_default();
            matches!(
                lower.as_str(),
                "localhost"
                    | "metadata"
                    | "metadata.google.internal"
                    | "metadata.goog"
                    | "metadata.azure.internal"
                    | "instance-data"
                    | "instance-data.ec2.internal"
            ) || matches!(tld, "localhost" | "local" | "localdomain" | "internal")
        }
    }
}

const fn is_forbidden_ssrf_ipv4(addr: Ipv4Addr) -> bool {
    let octets = addr.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_reserved = octets[0] >= 240;

    octets[0] == 0
        || addr.is_private()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_unspecified()
        || addr.is_multicast()
        || addr.is_broadcast()
        || addr.is_documentation()
        || is_cgnat
        || is_benchmark
        || is_ietf_protocol
        || is_reserved
}

fn is_forbidden_ssrf_ipv6(addr: Ipv6Addr) -> bool {
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return true;
    }
    let segs = addr.segments();
    // Link-local unicast (`fe80::/10`)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Site-local deprecated (`fec0::/10`)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // Unique local (`fc00::/7`, includes AWS IPv6 IMDS `fd00:ec2::254`)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // Documentation (`2001:db8::/32`)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // Discard-only (`0100::/64`)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return true;
    }
    // IPv4-mapped (`::ffff:0:0/96`)
    if let Some(v4) = addr.to_ipv4_mapped() {
        return is_forbidden_ssrf_ipv4(v4);
    }
    // IPv4-compatible (`::0:0/96`)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return is_forbidden_ssrf_ipv4(ipv4_from_segments(segs[6], segs[7]));
    }
    // IPv4-translated (`::ffff:0:0:0/96`)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return is_forbidden_ssrf_ipv4(ipv4_from_segments(segs[6], segs[7]));
    }
    // RFC 8215 local-use NAT64 (`64:ff9b:1::/48`): IANA non-globally-reachable space;
    // unconditionally refuse regardless of embedded IPv4 bytes or RFC 6052 prefix length.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // RFC 6052 NAT64 well-known prefix (`64:ff9b::/96`) embeds IPv4 in segments 6..=7.
    let nat64_well_known = segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0;
    if nat64_well_known {
        return is_forbidden_ssrf_ipv4(ipv4_from_segments(segs[6], segs[7]));
    }
    // 6to4 (`2002::/16`) embeds IPv4 in segments 1..=2
    if segs[0] == 0x2002 {
        return is_forbidden_ssrf_ipv4(ipv4_from_segments(segs[1], segs[2]));
    }
    // Teredo (`2001:0000::/32`) embeds obfuscated IPv4 in segments 6..=7
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return true;
    }
    false
}

const fn ipv4_from_segments(high: u16, low: u16) -> Ipv4Addr {
    let hi = high.to_be_bytes();
    let lo = low.to_be_bytes();
    Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_oauth_url_policy_enforces_https_and_blocks_private_link_local_and_imds() {
        let strict = OAuthUrlPolicy::strict();
        assert!(validate_oauth_url("https://auth.example.com/oauth/token", &strict).is_ok());

        let blocked = [
            "http://auth.example.com/oauth/token",
            "https://127.0.0.1/oauth/token",
            "https://[::1]/oauth/token",
            "https://localhost/oauth/token",
            "https://10.0.0.1/oauth/token",
            "https://172.16.0.5/oauth/token",
            "https://192.168.1.1/oauth/token",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://[fe80::1]/token",
            "https://[fd00:ec2::254]/latest/meta-data",
            "https://[::ffff:169.254.169.254]/latest/meta-data",
            "https://[::ffff:127.0.0.1]/oauth/token",
            "https://[64:ff9b::10.0.0.1]/token",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://user:pass@auth.example.com/token",
            "https://auth.example.com/token#frag",
        ];

        for raw in blocked {
            assert!(
                validate_oauth_url(raw, &strict).is_err(),
                "strict policy must refuse `{raw}`"
            );
        }
    }

    #[test]
    fn loopback_test_policy_allows_only_loopback_while_still_blocking_private_and_imds() {
        let test_policy = OAuthUrlPolicy::for_loopback_tests();
        assert!(validate_oauth_url("http://127.0.0.1:8080/token", &test_policy).is_ok());
        assert!(validate_oauth_url("http://[::1]:8080/token", &test_policy).is_ok());
        assert!(validate_oauth_url("http://localhost:8080/token", &test_policy).is_ok());

        assert!(validate_oauth_url("http://auth.example.com/token", &test_policy).is_err());
        assert!(validate_oauth_url("https://169.254.169.254/meta", &test_policy).is_err());
        assert!(validate_oauth_url("https://10.0.0.5/token", &test_policy).is_err());
        assert!(validate_oauth_url("https://[fe80::1]/token", &test_policy).is_err());
        assert!(validate_oauth_url("http://[::ffff:127.0.0.1]:8080/token", &test_policy).is_err());
    }

    #[test]
    fn redirect_safety_fails_closed_when_redirect_lacks_final_url_and_issuer_refuses_userinfo() {
        let requested = Url::parse("https://auth.example.com/.well-known/oauth").unwrap();
        let response = HttpBrokerResponse {
            status: 200,
            headers: std::collections::BTreeMap::new(),
            body: Vec::new(),
            final_url: String::new(),
            redirect_count: 1,
        };

        let same_origin_policy =
            OAuthUrlPolicy::strict().with_redirect_policy(RedirectPolicy::SameOriginOnly);
        assert!(
            verify_response_redirect_safety(&requested, &response, &same_origin_policy).is_err()
        );

        let allowlisted_policy =
            OAuthUrlPolicy::strict().with_redirect_policy(RedirectPolicy::AllowListedOrigins {
                origins: vec!["https://idp.example.com".to_owned()],
            });
        assert!(
            verify_response_redirect_safety(&requested, &response, &allowlisted_policy).is_err()
        );

        assert_eq!(
            normalize_issuer_url("https://AUTH.Example.com/tenant/"),
            Some("https://auth.example.com/tenant".to_owned())
        );
        assert!(normalize_issuer_url("https://user:pass@auth.example.com/tenant").is_none());
        assert!(normalize_issuer_url("https://user@auth.example.com/tenant").is_none());
        assert!(normalize_issuer_url("https://@auth.example.com/tenant").is_none());
        assert!(normalize_issuer_url("https://auth.example.com/tenant?x=1").is_none());
        assert!(normalize_issuer_url("https://auth.example.com/tenant#frag").is_none());
    }

    #[test]
    fn local_use_nat64_prefix_is_unconditionally_refused_by_ssrf_policy() {
        let strict = OAuthUrlPolicy::strict();
        let loopback = OAuthUrlPolicy::for_loopback_tests();

        let forbidden_local_nat64 = [
            "https://[64:ff9b:1:a9fe:a9:fe00:808:808]/latest/meta-data",
            "https://[64:ff9b:1::8.8.8.8]/oauth/token",
            "https://[64:ff9b:1::1.1.1.1]/oauth/token",
            "https://[64:ff9b:1::1]/oauth/token",
            "https://[64:ff9b:1:ffff:ffff:ffff:ffff:ffff]/oauth/token",
            "http://[64:ff9b:1::127.0.0.1]/oauth/token",
        ];

        for raw in forbidden_local_nat64 {
            assert!(
                matches!(validate_oauth_url(raw, &strict), Err(McpError::OAuth(_))),
                "strict policy must reject local-use NAT64 address `{raw}`"
            );
            assert!(
                matches!(validate_oauth_url(raw, &loopback), Err(McpError::OAuth(_))),
                "loopback test policy must reject local-use NAT64 address `{raw}`"
            );
        }

        // Well-known NAT64 (`64:ff9b::/96`) still rejects private/IMDS IPv4 while allowing public IPv4.
        assert!(matches!(
            validate_oauth_url(
                "https://[64:ff9b::169.254.169.254]/latest/meta-data",
                &strict
            ),
            Err(McpError::OAuth(_))
        ));
        assert!(validate_oauth_url("https://[64:ff9b::1.1.1.1]/oauth/token", &strict).is_ok());
        assert!(validate_oauth_url("https://[2606:4700:4700::1111]/oauth/token", &strict).is_ok());
    }

    #[tokio::test]
    async fn validate_and_resolve_pins_public_ips_and_rejects_private_dual_record_and_non_localhost_loopback()
     {
        let resolver = Arc::new(
            StaticOAuthDnsResolver::new()
                .with_record(
                    "auth.example.com",
                    vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
                )
                .with_record(
                    "private.example.com",
                    vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
                )
                .with_record(
                    "imds.example.com",
                    vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
                )
                .with_record(
                    "cgnat.example.com",
                    vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
                )
                .with_record(
                    "loopback-rebind.example.com",
                    vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                )
                .with_record(
                    "ula.example.com",
                    vec![IpAddr::V6("fd00:ec2::254".parse().unwrap())],
                )
                .with_record(
                    "mapped.example.com",
                    vec![IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())],
                )
                .with_record(
                    "dual.example.com",
                    vec![
                        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    ],
                )
                .with_record("localhost", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );

        let strict = OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&resolver) as _);
        let validated =
            validate_and_resolve_oauth_url("https://auth.example.com/oauth/token", &strict)
                .await
                .unwrap();
        assert_eq!(validated.host, "auth.example.com");
        assert_eq!(validated.port, 443);
        assert_eq!(
            validated.pinned_addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );

        for host in [
            "private.example.com",
            "imds.example.com",
            "cgnat.example.com",
            "loopback-rebind.example.com",
            "ula.example.com",
            "mapped.example.com",
            "dual.example.com",
            "missing.example.com",
        ] {
            let url = format!("https://{host}/oauth/token");
            assert!(
                validate_and_resolve_oauth_url(&url, &strict).await.is_err(),
                "strict resolver must refuse `{url}`"
            );
        }

        // Even under `for_loopback_tests()`, a non-localhost domain resolving to 127.0.0.1 is refused.
        let loopback = OAuthUrlPolicy::for_loopback_tests().with_dns_resolver(resolver);
        assert!(
            validate_and_resolve_oauth_url("https://loopback-rebind.example.com/token", &loopback)
                .await
                .is_err()
        );
        let local = validate_and_resolve_oauth_url("http://localhost:8080/token", &loopback)
            .await
            .unwrap();
        assert_eq!(
            local.pinned_addrs,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)]
        );
    }
}
