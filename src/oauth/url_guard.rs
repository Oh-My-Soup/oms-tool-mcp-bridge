//! SSRF-safe HTTPS URL enforcement and redirect policy validation for MCP OAuth discovery,
//! RFC 7591 dynamic client registration, and token endpoints (`CS-34`, `CS-37`, `B5`).

use std::net::{Ipv4Addr, Ipv6Addr};

use oms_contracts::{HttpBrokerResponse, RedirectPolicy};
use oms_sdk::is_bidi_control;
use url::{Host, Url};

use crate::error::McpError;

/// Maximum accepted URL length for OAuth discovery, authorization, registration, and token URLs
/// (`CS-37`).
pub const MAX_OAUTH_URL_BYTES: usize = 4096;

/// Policy enforcing HTTPS, blocking private/link-local/metadata SSRF targets, and restricting
/// HTTP redirects on every OAuth metadata, DCR, and token exchange request (`CS-34`, `B5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthUrlPolicy {
    /// Require `https://` scheme (defaults to `true`).
    pub require_https: bool,
    /// Block private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local
    /// (`169.254/16`, `fe80::/10`), loopback (`127/8`, `::1`, `localhost`), CGNAT
    /// (`100.64/10`), unspecified (`0.0.0.0/8`, `::`), multicast, broadcast, and cloud
    /// metadata hostnames (defaults to `true`).
    pub block_private_and_link_local: bool,
    /// Explicit test-only opt-in permitting `http://` and loopback hosts (`127.0.0.1`, `[::1]`,
    /// `localhost`) against local mock HTTP servers. Never weakens private/link-local/metadata
    /// blocking! Defaults to `false` (fail closed).
    pub allow_insecure_loopback_for_tests: bool,
    /// Redirect policy sent on every brokered [`oms_contracts::HttpBrokerRequest`].
    /// Defaults to [`RedirectPolicy::DenyAll`].
    pub redirect_policy: RedirectPolicy,
}

impl Default for OAuthUrlPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl OAuthUrlPolicy {
    /// Production fail-closed policy: HTTPS-only, blocks all loopback/private/link-local/metadata
    /// targets, and enforces [`RedirectPolicy::DenyAll`].
    pub const fn strict() -> Self {
        Self {
            require_https: true,
            block_private_and_link_local: true,
            allow_insecure_loopback_for_tests: false,
            redirect_policy: RedirectPolicy::DenyAll,
        }
    }

    /// Test policy permitting `http://` strictly on loopback (`127.0.0.1`, `[::1]`, `localhost`)
    /// while still blocking private RFC 1918, link-local, IMDS, and non-loopback `http://` URLs.
    pub const fn for_loopback_tests() -> Self {
        Self {
            require_https: true,
            block_private_and_link_local: true,
            allow_insecure_loopback_for_tests: true,
            redirect_policy: RedirectPolicy::DenyAll,
        }
    }

    /// Configure explicit [`RedirectPolicy`] (e.g. [`RedirectPolicy::DenyAll`] or
    /// [`RedirectPolicy::SameOriginOnly`]).
    pub fn with_redirect_policy(mut self, redirect_policy: RedirectPolicy) -> Self {
        self.redirect_policy = redirect_policy;
        self
    }
}

/// Validate an OAuth endpoint, issuer, or metadata URL strictly against `policy` (`CS-34`).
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

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => {
            let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
            normalized == "localhost" || normalized.ends_with(".localhost")
        }
        Host::Ipv4(addr) => addr.is_loopback(),
        Host::Ipv6(addr) => {
            addr.is_loopback() || addr.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_forbidden_ssrf_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(addr) => is_forbidden_ssrf_ipv4(*addr),
        Host::Ipv6(addr) => is_forbidden_ssrf_ipv6(*addr),
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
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
}
