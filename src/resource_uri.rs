//! Safe `mcp://<server>/<uri>` parsing, URI normalization, traversal/injection refusal,
//! and bounded RFC 6570 resource URI template matching (`CS-34`, `CS-36`, `CS-37`).

use std::{collections::BTreeMap, fmt};

use oms_sdk::is_bidi_control;

use crate::{error::McpError, scope::validate_mcp_segment};

/// Hard maximum byte length for an `mcp://` or nested MCP resource URI (`CS-37`).
pub const MAX_MCP_URI_BYTES: usize = 4096;

/// Hard maximum path segments allowed in a normalized MCP resource URI (`CS-37`).
pub const MAX_URI_SEGMENTS: usize = 256;

/// Hard maximum `{expression}` placeholders allowed in an RFC 6570 URI template (`CS-37`).
pub const MAX_URI_TEMPLATE_EXPRESSIONS: usize = 32;

/// Maximum recursive percent-decoding passes performed when scanning for obfuscated traversal
/// or control-character injection (`CS-34`, `CS-37`).
const MAX_DECODE_SCAN_PASSES: usize = 3;

/// Parsed and safely normalized `mcp://<server>/<uri>` reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct McpResourceUri {
    server_id: String,
    resource_uri: String,
}

impl McpResourceUri {
    /// Parse and validate an `mcp://<server>/<uri>` reference fail-closed (`CS-34`).
    ///
    /// Refuses:
    /// - any scheme other than `mcp://`,
    /// - invalid, empty, or dot-segment server names (`..`, `.`, `__`, userinfo `@`, ports `:`),
    /// - empty or missing `<uri>`,
    /// - path traversal (`..`, `%2e%2e`, `%252e%252e`, `%2f..`),
    /// - backslashes (`\`, `%5c`), NUL bytes (`\0`, `%00`), CR/LF (`\r`, `\n`, `%0d`, `%0a`),
    ///   control characters, Unicode bidi overrides, or dangerous nested schemes (`javascript:`,
    ///   `data:`, `vbscript:`),
    /// - URIs exceeding [`MAX_MCP_URI_BYTES`].
    pub fn parse(raw: &str) -> Result<Self, McpError> {
        validate_raw_uri_surface("mcp URI", raw)?;
        let Some(scheme_prefix) = raw.get(..6) else {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI must start with `mcp://`".to_owned(),
            ));
        };
        if !scheme_prefix.eq_ignore_ascii_case("mcp://") {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI must use the `mcp://` scheme".to_owned(),
            ));
        }

        let after_scheme = raw.get(6..).unwrap_or_default();
        let Some((authority, rest)) = after_scheme.split_once('/') else {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI must have form `mcp://<server>/<uri>`".to_owned(),
            ));
        };

        validate_server_authority(authority)?;
        let normalized_resource = normalize_resource_uri(rest)?;
        Ok(Self {
            server_id: authority.to_owned(),
            resource_uri: normalized_resource,
        })
    }

    /// Construct a validated `mcp://<server>/<uri>` reference from separate components.
    pub fn new(server_id: &str, resource_uri: &str) -> Result<Self, McpError> {
        validate_server_authority(server_id)?;
        let normalized_resource = normalize_resource_uri(resource_uri)?;
        let total_len = 6_usize
            .saturating_add(server_id.len())
            .saturating_add(1)
            .saturating_add(normalized_resource.len());
        if total_len > MAX_MCP_URI_BYTES {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP resource URI exceeds maximum length of {MAX_MCP_URI_BYTES} bytes"
            )));
        }
        Ok(Self {
            server_id: server_id.to_owned(),
            resource_uri: normalized_resource,
        })
    }

    /// Validated MCP server identifier (`<server>`).
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Safely normalized resource URI (`<uri>`).
    pub fn resource_uri(&self) -> &str {
        &self.resource_uri
    }

    /// Render the canonical `mcp://<server>/<uri>` representation.
    pub fn to_canonical_string(&self) -> String {
        format!("mcp://{}/{}", self.server_id, self.resource_uri)
    }
}

impl fmt::Display for McpResourceUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "mcp://{}/{}", self.server_id, self.resource_uri)
    }
}

/// Returns `true` when `raw` is a bare `mcp://` (or `mcp:///`) catalog listing URI.
pub fn is_bare_mcp_catalog_uri(raw: &str) -> bool {
    raw.eq_ignore_ascii_case("mcp://") || raw.eq_ignore_ascii_case("mcp:///")
}

/// Validate and safely normalize a standalone MCP resource URI (either a nested URI such as
/// `file:///workspace/doc.md` / `docs://api/v1` or a relative path such as `notes/readme.md`).
///
/// Fails closed on traversal (`..`, percent-encoded or double-encoded), backslashes, NUL bytes,
/// control characters, Unicode bidi controls, userinfo injection, or dangerous nested schemes.
pub fn normalize_resource_uri(raw_uri: &str) -> Result<String, McpError> {
    validate_raw_uri_surface("MCP resource URI", raw_uri)?;

    // Split optional `#fragment` and `?query` on raw literal delimiters before percent-decoding
    // so encoded `%23`/`%3f` inside the base component can never truncate traversal scanning.
    let (without_fragment, fragment) = match raw_uri.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (raw_uri, None),
    };
    let (base, query) = match without_fragment.split_once('?') {
        Some((before, qry)) => (before, Some(qry)),
        None => (without_fragment, None),
    };

    if base.is_empty() {
        return Err(McpError::InvalidDescriptor(
            "MCP resource URI must have a non-empty path or target".to_owned(),
        ));
    }

    validate_percent_escapes_and_scan(base, true)?;
    if let Some(qry) = query {
        validate_percent_escapes_and_scan(qry, false)?;
    }
    if let Some(frag) = fragment {
        validate_percent_escapes_and_scan(frag, false)?;
    }

    let normalized_base = if let Some((scheme, rest)) = split_rfc3986_scheme(base) {
        normalize_nested_scheme_uri(scheme, rest)?
    } else {
        normalize_relative_resource_path(base)?
    };

    let mut out = normalized_base;
    if let Some(qry) = query {
        out.push('?');
        out.push_str(qry);
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }

    if out.len() > MAX_MCP_URI_BYTES {
        return Err(McpError::InvalidDescriptor(format!(
            "normalized MCP resource URI exceeds maximum of {MAX_MCP_URI_BYTES} bytes"
        )));
    }
    Ok(out)
}

/// Specificity score returned by [`match_uri_template`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UriTemplateMatch {
    /// Count of literal template characters matched (higher is more specific).
    pub literal_chars: usize,
    /// Count of `{placeholder}` expressions in the template (lower is more specific).
    pub expression_count: usize,
}

/// Match a concrete resource `uri` against an RFC 6570 `uri_template` (e.g. `docs://{topic}/{id}`)
/// in bounded polynomial time without regex backtracking (`CS-37`).
pub fn match_uri_template(uri: &str, uri_template: &str) -> Option<UriTemplateMatch> {
    if uri.is_empty() || uri.len() > MAX_MCP_URI_BYTES || uri_template.len() > MAX_MCP_URI_BYTES {
        return None;
    }
    let literals = split_template_literals(uri_template)?;
    let expr_count = literals.len().saturating_sub(1);
    if expr_count == 0 {
        return (uri == uri_template).then_some(UriTemplateMatch {
            literal_chars: uri_template.len(),
            expression_count: 0,
        });
    }

    let first = literals.first().copied()?;
    if !uri.starts_with(first) {
        return None;
    }
    let last = literals.last().copied()?;
    if !uri.ends_with(last) {
        return None;
    }
    let min_end = first.len();
    let max_end = uri.len().checked_sub(last.len())?;
    if max_end < min_end {
        return None;
    }

    // Match intermediate literal segments left-to-right (sufficient for greedy/non-greedy
    // existence because any wildcard `.*?` can absorb characters between matched literals).
    let mut cursor = min_end;
    let middle_end = literals.len().saturating_sub(1);
    for segment in literals.get(1..middle_end).unwrap_or_default() {
        let search_window = uri.get(cursor..max_end)?;
        let rel_pos = search_window.find(segment)?;
        cursor = cursor.checked_add(rel_pos)?.checked_add(segment.len())?;
    }

    let literal_chars = literals
        .iter()
        .fold(0_usize, |acc, seg| acc.saturating_add(seg.len()));
    Some(UriTemplateMatch {
        literal_chars,
        expression_count: expr_count,
    })
}

/// Expand simple RFC 6570 `{var}` placeholders in `uri_template` with percent-encoded values
/// and validate the resulting URI via [`normalize_resource_uri`] (`CS-34`, `CS-37`).
pub fn expand_uri_template(
    uri_template: &str,
    variables: &BTreeMap<String, String>,
) -> Result<String, McpError> {
    if uri_template.is_empty() || uri_template.len() > MAX_MCP_URI_BYTES {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP resource URI template must be 1..={MAX_MCP_URI_BYTES} bytes"
        )));
    }
    let mut out = String::with_capacity(uri_template.len());
    let mut rest = uri_template;
    let mut expr_count: usize = 0;

    while let Some(open_pos) = rest.find('{') {
        let prefix = rest.get(..open_pos).unwrap_or_default();
        if prefix.contains('}') {
            return Err(McpError::InvalidDescriptor(
                "unmatched `}` in MCP resource URI template".to_owned(),
            ));
        }
        out.push_str(prefix);

        let after_open = rest.get(open_pos.saturating_add(1)..).unwrap_or_default();
        let Some(close_pos) = after_open.find('}') else {
            return Err(McpError::InvalidDescriptor(
                "unclosed `{` in MCP resource URI template".to_owned(),
            ));
        };
        let expr = after_open.get(..close_pos).unwrap_or_default().trim();
        if expr.is_empty() || expr.contains('{') {
            return Err(McpError::InvalidDescriptor(
                "malformed expression in MCP resource URI template".to_owned(),
            ));
        }
        expr_count = expr_count.saturating_add(1);
        if expr_count > MAX_URI_TEMPLATE_EXPRESSIONS {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP resource URI template exceeds max {MAX_URI_TEMPLATE_EXPRESSIONS} expressions"
            )));
        }

        let Some(raw_value) = variables.get(expr) else {
            return Err(McpError::InvalidDescriptor(format!(
                "missing template variable `{expr}` for MCP resource URI template"
            )));
        };
        if raw_value.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
            || raw_value.chars().any(is_bidi_control)
        {
            return Err(McpError::InvalidDescriptor(format!(
                "template variable `{expr}` contains forbidden control characters"
            )));
        }
        percent_encode_unreserved(raw_value, &mut out);
        if out.len() > MAX_MCP_URI_BYTES {
            return Err(McpError::InvalidDescriptor(format!(
                "expanded MCP resource URI exceeds maximum of {MAX_MCP_URI_BYTES} bytes"
            )));
        }

        rest = after_open
            .get(close_pos.saturating_add(1)..)
            .unwrap_or_default();
    }

    if rest.contains('}') {
        return Err(McpError::InvalidDescriptor(
            "unmatched `}` in MCP resource URI template".to_owned(),
        ));
    }
    out.push_str(rest);
    normalize_resource_uri(&out)
}

fn validate_server_authority(authority: &str) -> Result<(), McpError> {
    if authority == "." || authority == ".." {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server_id `{authority}` must not be a dot segment"
        )));
    }
    validate_mcp_segment("server_id", authority)
}

fn validate_raw_uri_surface(field: &str, raw: &str) -> Result<(), McpError> {
    if raw.is_empty() || raw.len() > MAX_MCP_URI_BYTES {
        return Err(McpError::InvalidDescriptor(format!(
            "{field} must be between 1 and {MAX_MCP_URI_BYTES} bytes"
        )));
    }
    for byte in raw.bytes() {
        if byte <= 0x20 || byte == 0x7F {
            return Err(McpError::InvalidDescriptor(format!(
                "{field} contains forbidden control or whitespace characters"
            )));
        }
        if byte == b'\\' {
            return Err(McpError::InvalidDescriptor(format!(
                "{field} must not contain backslashes"
            )));
        }
    }
    if raw.chars().any(is_bidi_control) {
        return Err(McpError::InvalidDescriptor(format!(
            "{field} must not contain Unicode bidirectional control characters"
        )));
    }
    Ok(())
}

fn validate_percent_escapes_and_scan(raw: &str, scan_base_hazards: bool) -> Result<(), McpError> {
    // Pass 0: validate well-formed `%XX` syntax on the raw component.
    validate_percent_syntax(raw)?;

    let mut current = raw.to_owned();
    for _ in 0..MAX_DECODE_SCAN_PASSES {
        let decoded = percent_decode_strict(&current)?;
        if decoded == current {
            return Ok(());
        }
        for byte in decoded.bytes() {
            if byte < 0x20 || byte == 0x7F {
                return Err(McpError::InvalidDescriptor(
                    "MCP resource URI contains percent-encoded control or NUL characters"
                        .to_owned(),
                ));
            }
            if byte == b'\\' {
                return Err(McpError::InvalidDescriptor(
                    "MCP resource URI contains percent-encoded backslash".to_owned(),
                ));
            }
        }
        if decoded.chars().any(is_bidi_control) {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI contains percent-encoded bidi control characters".to_owned(),
            ));
        }
        if scan_base_hazards {
            reject_decoded_base_hazards(&decoded)?;
        }
        current = decoded;
    }

    // Fail closed if decoding still has not reached a fixed point after MAX_DECODE_SCAN_PASSES.
    if percent_decode_strict(&current)? != current {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP resource URI exceeds maximum nested percent-encoding depth ({MAX_DECODE_SCAN_PASSES} passes)"
        )));
    }
    Ok(())
}

fn validate_percent_syntax(raw: &str) -> Result<(), McpError> {
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'%') {
            let hi = bytes.get(idx.saturating_add(1)).copied();
            let lo = bytes.get(idx.saturating_add(2)).copied();
            if hi.and_then(hex_nibble).is_none() || lo.and_then(hex_nibble).is_none() {
                return Err(McpError::InvalidDescriptor(
                    "MCP resource URI contains malformed percent-encoding".to_owned(),
                ));
            }
            idx = idx.saturating_add(3);
        } else {
            idx = idx.saturating_add(1);
        }
    }
    Ok(())
}

fn percent_decode_strict(input: &str) -> Result<String, McpError> {
    let bytes = input.as_bytes();
    let mut decoded_bytes = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes.get(idx) == Some(&b'%') {
            if let (Some(hi), Some(lo)) = (
                bytes
                    .get(idx.saturating_add(1))
                    .copied()
                    .and_then(hex_nibble),
                bytes
                    .get(idx.saturating_add(2))
                    .copied()
                    .and_then(hex_nibble),
            ) {
                decoded_bytes.push((hi << 4) | lo);
                idx = idx.saturating_add(3);
                continue;
            }
        }
        if let Some(&byte) = bytes.get(idx) {
            decoded_bytes.push(byte);
        }
        idx = idx.saturating_add(1);
    }
    String::from_utf8(decoded_bytes).map_err(|_| {
        McpError::InvalidDescriptor("MCP resource URI percent-decoded to invalid UTF-8".to_owned())
    })
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn reject_decoded_base_hazards(decoded: &str) -> Result<(), McpError> {
    // Never truncate `decoded` on `#` or `?` here: raw literal query/fragment components were
    // already split before decoding, so any `#` or `?` present now came from percent-encoding
    // inside the base path/authority and must not hide subsequent path segments.
    let inspect = if let Some((scheme, rest)) = split_rfc3986_scheme(decoded) {
        let lower_scheme = scheme.to_ascii_lowercase();
        if matches!(lower_scheme.as_str(), "javascript" | "vbscript" | "data") {
            return Err(McpError::InvalidDescriptor(format!(
                "forbidden nested URI scheme `{lower_scheme}:` in MCP resource URI"
            )));
        }
        if let Some(after_slashes) = rest.strip_prefix("//") {
            let (authority, path_tail) = match after_slashes.split_once('/') {
                Some((auth, tail)) => (auth, Some(tail)),
                None => (after_slashes, None),
            };
            validate_nested_authority(authority, &lower_scheme)?;
            path_tail.unwrap_or_default()
        } else {
            rest
        }
    } else {
        decoded
    };

    for segment in inspect.split('/') {
        let head = segment.split(['#', '?']).next().unwrap_or(segment);
        if segment == ".." || head == ".." {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI must not contain path traversal (`..`)".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_nested_authority(authority: &str, lower_scheme: &str) -> Result<(), McpError> {
    if authority.contains('@') {
        return Err(McpError::InvalidDescriptor(
            "nested MCP resource URI must not contain userinfo (`@`)".to_owned(),
        ));
    }
    let auth_head = authority.split(['#', '?']).next().unwrap_or(authority);
    if authority == "." || authority == ".." || auth_head == "." || auth_head == ".." {
        return Err(McpError::InvalidDescriptor(
            "nested MCP resource URI authority must not be a dot segment".to_owned(),
        ));
    }
    if (authority.is_empty() || auth_head.is_empty()) && lower_scheme != "file" {
        return Err(McpError::InvalidDescriptor(format!(
            "nested MCP resource URI `{lower_scheme}://` requires a non-empty authority"
        )));
    }
    Ok(())
}

fn validate_nested_authority_with_decoding(
    raw_authority: &str,
    lower_scheme: &str,
) -> Result<(), McpError> {
    validate_nested_authority(raw_authority, lower_scheme)?;
    let mut current = raw_authority.to_owned();
    for _ in 0..MAX_DECODE_SCAN_PASSES {
        let decoded = percent_decode_strict(&current)?;
        if decoded == current {
            break;
        }
        if decoded.contains('/') {
            return Err(McpError::InvalidDescriptor(
                "nested MCP resource URI authority must not contain percent-encoded `/`".to_owned(),
            ));
        }
        validate_nested_authority(&decoded, lower_scheme)?;
        current = decoded;
    }
    Ok(())
}

fn split_rfc3986_scheme(input: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = input.split_once(':')?;
    let first = scheme.as_bytes().first().copied()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if scheme
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        Some((scheme, rest))
    } else {
        None
    }
}

fn normalize_nested_scheme_uri(scheme: &str, rest: &str) -> Result<String, McpError> {
    let lower_scheme = scheme.to_ascii_lowercase();
    if matches!(lower_scheme.as_str(), "javascript" | "vbscript" | "data") {
        return Err(McpError::InvalidDescriptor(format!(
            "forbidden nested URI scheme `{lower_scheme}:` in MCP resource URI"
        )));
    }
    if rest.is_empty() {
        return Err(McpError::InvalidDescriptor(
            "nested MCP resource URI must not be empty after scheme".to_owned(),
        ));
    }

    if let Some(after_slashes) = rest.strip_prefix("//") {
        let (authority, raw_path) = match after_slashes.split_once('/') {
            Some((auth, path_tail)) => (auth, Some(path_tail)),
            None => (after_slashes, None),
        };
        validate_nested_authority_with_decoding(authority, &lower_scheme)?;

        let Some(path_tail) = raw_path else {
            if authority.is_empty() {
                return Err(McpError::InvalidDescriptor(format!(
                    "nested MCP resource URI `{lower_scheme}://` must specify an authority or path"
                )));
            }
            return Ok(format!("{lower_scheme}://{authority}"));
        };
        let trailing_slash = path_tail.ends_with('/') && path_tail != "/";
        let segments = normalize_segments(path_tail)?;
        if segments.is_empty() {
            return Ok(format!("{lower_scheme}://{authority}/"));
        }
        let joined = segments.join("/");
        if trailing_slash {
            Ok(format!("{lower_scheme}://{authority}/{joined}/"))
        } else {
            Ok(format!("{lower_scheme}://{authority}/{joined}"))
        }
    } else {
        let segments = normalize_segments(rest)?;
        if segments.is_empty() {
            return Err(McpError::InvalidDescriptor(
                "opaque MCP resource URI must contain a non-empty target".to_owned(),
            ));
        }
        Ok(format!("{lower_scheme}:{}", segments.join("/")))
    }
}

fn normalize_relative_resource_path(path: &str) -> Result<String, McpError> {
    let segments = normalize_segments(path)?;
    if segments.is_empty() {
        return Err(McpError::InvalidDescriptor(
            "MCP resource path must not be empty after normalization".to_owned(),
        ));
    }
    Ok(segments.join("/"))
}

fn normalize_segments(raw_path: &str) -> Result<Vec<&str>, McpError> {
    let mut segments = Vec::new();
    for segment in raw_path.split('/') {
        if segment == ".." {
            return Err(McpError::InvalidDescriptor(
                "MCP resource URI must not contain path traversal (`..`)".to_owned(),
            ));
        }
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segments.len() >= MAX_URI_SEGMENTS {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP resource URI exceeds maximum of {MAX_URI_SEGMENTS} path segments"
            )));
        }
        segments.push(segment);
    }
    Ok(segments)
}

fn split_template_literals(uri_template: &str) -> Option<Vec<&str>> {
    let mut literals = Vec::new();
    let mut rest = uri_template;
    let mut expr_count: usize = 0;

    while let Some(open_pos) = rest.find('{') {
        let prefix = rest.get(..open_pos)?;
        if prefix.contains('}') {
            return None;
        }
        literals.push(prefix);

        let after_open = rest.get(open_pos.saturating_add(1)..)?;
        let close_pos = after_open.find('}')?;
        let expr = after_open.get(..close_pos)?;
        if expr.is_empty() || expr.contains('{') {
            return None;
        }
        expr_count = expr_count.saturating_add(1);
        if expr_count > MAX_URI_TEMPLATE_EXPRESSIONS {
            return None;
        }
        rest = after_open.get(close_pos.saturating_add(1)..)?;
    }

    if rest.contains('}') {
        return None;
    }
    literals.push(rest);
    Some(literals)
}

fn percent_encode_unreserved(input: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            let hi = usize::from(byte >> 4);
            let lo = usize::from(byte & 0x0F);
            out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
            out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_uri_parses_and_normalizes_paths_and_nested_schemes() {
        let relative = McpResourceUri::parse("mcp://docs/notes/./sub//readme.md").unwrap();
        assert_eq!(relative.server_id(), "docs");
        assert_eq!(relative.resource_uri(), "notes/sub/readme.md");
        assert_eq!(
            relative.to_canonical_string(),
            "mcp://docs/notes/sub/readme.md"
        );

        let file_uri =
            McpResourceUri::parse("MCP://files/FILE:///workspace/./dir//guide.md").unwrap();
        assert_eq!(file_uri.server_id(), "files");
        assert_eq!(file_uri.resource_uri(), "file:///workspace/dir/guide.md");

        let nested =
            McpResourceUri::parse("mcp://db/postgres://main/tables/users?limit=10#top").unwrap();
        assert_eq!(nested.server_id(), "db");
        assert_eq!(
            nested.resource_uri(),
            "postgres://main/tables/users?limit=10#top"
        );

        assert!(is_bare_mcp_catalog_uri("mcp://"));
        assert!(is_bare_mcp_catalog_uri("MCP:///"));
        assert!(!is_bare_mcp_catalog_uri("mcp://docs/readme"));
    }

    #[test]
    fn mcp_uri_refuses_traversal_encoding_injection_and_bad_authorities() {
        let forbidden = [
            "",
            "http://docs/readme.md",
            "mcp://",
            "mcp://docs",
            "mcp://docs/",
            "mcp://docs/.",
            "mcp://../secret",
            "mcp://bad__server/doc",
            "mcp://user:pass@docs/doc",
            "mcp://docs:8443/doc",
            "mcp://docs/../../../etc/passwd",
            "mcp://docs/a/b/../../secret",
            "mcp://docs/file:///workspace/../etc/shadow",
            "mcp://docs/%2e%2e/secret",
            "mcp://docs/%2e./secret",
            "mcp://docs/%252e%252e/secret",
            "mcp://docs/a%2f..%2fb",
            "mcp://docs/foo%00bar",
            "mcp://docs/foo%0d%0aX-Injected:1",
            "mcp://docs/foo\nbar",
            "mcp://docs/foo\\bar",
            "mcp://docs/foo%5cbar",
            "mcp://docs/foo%ZZbar",
            "mcp://docs/javascript:alert(1)",
            "mcp://docs/data:text/plain,evil",
            "mcp://docs/https://user:secret@host/path",
            "mcp://docs/bidi\u{202E}name",
            "mcp://docs/has space",
            "mcp://docs/%2525252e%2525252e/secret",
            "mcp://docs/foo%25252500bar",
            "mcp://docs/foo%2525250d%2525250a",
            "mcp://docs/foo%2525255cbar",
            "mcp://docs/file://",
            "mcp://docs/file://?q=1",
            "mcp://docs/file://#frag",
        ];

        for raw in forbidden {
            let err = McpResourceUri::parse(raw)
                .expect_err(&format!("URI `{raw}` must be rejected fail-closed"));
            assert!(
                matches!(err, McpError::InvalidDescriptor(_)),
                "URI `{raw}` returned unexpected error: {err:?}"
            );
        }

        let oversized = format!("mcp://docs/{}", "a".repeat(MAX_MCP_URI_BYTES));
        assert!(McpResourceUri::parse(&oversized).is_err());
    }

    #[test]
    fn uri_template_matching_scores_specificity_and_expansion_validates_output() {
        let broad = match_uri_template("docs://api/users/42", "docs://{section}/{id}").unwrap();
        let specific = match_uri_template("docs://api/users/42", "docs://api/users/{id}").unwrap();
        assert!(specific.literal_chars > broad.literal_chars);
        assert!(specific.expression_count < broad.expression_count);
        assert!(match_uri_template("other://api/users/42", "docs://api/users/{id}").is_none());

        let vars = BTreeMap::from([("id".to_owned(), "42".to_owned())]);
        let expanded = expand_uri_template("docs://api/users/{id}", &vars).unwrap();
        assert_eq!(expanded, "docs://api/users/42");

        // Attempting to smuggle traversal through a template variable fails closed!
        let evil_vars = BTreeMap::from([("id".to_owned(), "../secret".to_owned())]);
        assert!(expand_uri_template("docs://api/users/{id}", &evil_vars).is_err());

        // Multi-layer percent-encoded traversal in template variables also fails closed!
        let deep_evil_vars = BTreeMap::from([("id".to_owned(), "%25252e%25252e".to_owned())]);
        assert!(expand_uri_template("docs://api/users/{id}", &deep_evil_vars).is_err());
    }

    #[test]
    fn mcp_uri_rejects_encoded_delimiter_traversal_decoded_authority_and_query_hazards() {
        let bypasses = [
            // Percent-encoded `#` (`%23`) and `?` (`%3f`) must never truncate base traversal scans.
            "mcp://docs/a%23/%2e%2e/etc/passwd",
            "mcp://docs/a%3f/%2e%2e/etc/passwd",
            "mcp://files/file:///workspace/a%23/%2e%2e/%2e%2e/etc/shadow",
            "mcp://files/file:///workspace/a%2523/%252e%252e/etc/shadow",
            "mcp://docs/a/%2e%2e%23frag",
            "mcp://docs/a/%2e%2e%3fq=1",
            // Encoded `@` userinfo and dot-segment authorities in nested scheme URIs.
            "mcp://docs/https://user%40evil.example/path",
            "mcp://docs/https://user%2540evil.example/path",
            "mcp://docs/https://%2e/path",
            "mcp://docs/https://%252e/path",
            "mcp://docs/https://%2e%2e/path",
            "mcp://docs/https://..%23host/path",
            "mcp://docs/https://%2f/path",
            "mcp://docs/https://evil.example%2f%40good.example/path",
            "mcp://docs/https://%2e%2fhost/path",
            "mcp://docs/https:%2f%2fuser@evil.example/path",
            "mcp://docs/javascript%3aalert(1)",
            // Raw query/fragment components scanned separately for controls, backslash, bidi, and depth.
            "mcp://docs/safe/path?q=foo%00bar",
            "mcp://docs/safe/path?q=foo%0d%0abar",
            "mcp://docs/safe/path?q=foo%5cbar",
            "mcp://docs/safe/path?q=foo%e2%80%ae",
            "mcp://docs/safe/path?q=%25252500",
            "mcp://docs/safe/path#frag%00",
            "mcp://docs/safe/path#frag%5c",
            "mcp://docs/safe/path#frag%e2%80%ae",
            "mcp://docs/safe/path#frag%2525252e",
        ];

        for raw in bypasses {
            let err = McpResourceUri::parse(raw)
                .expect_err(&format!("URI `{raw}` must be rejected fail-closed"));
            assert!(
                matches!(err, McpError::InvalidDescriptor(_)),
                "URI `{raw}` returned unexpected error: {err:?}"
            );
        }

        // Template expansion with encoded `#`/`?` preceding an encoded traversal segment must fail.
        let hash_traversal = BTreeMap::from([
            ("a".to_owned(), "x#".to_owned()),
            ("b".to_owned(), "%2e%2e".to_owned()),
        ]);
        assert!(expand_uri_template("docs://api/{a}/{b}", &hash_traversal).is_err());

        let query_traversal = BTreeMap::from([
            ("a".to_owned(), "x?".to_owned()),
            ("b".to_owned(), "%2e%2e".to_owned()),
        ]);
        assert!(expand_uri_template("docs://api/{a}/{b}", &query_traversal).is_err());

        // Benign encoded `#`, template expansion, and dot-range query parameters remain accepted.
        let benign_hash = McpResourceUri::parse("mcp://docs/a%23b/readme.md").unwrap();
        assert_eq!(benign_hash.resource_uri(), "a%23b/readme.md");

        let benign_query =
            McpResourceUri::parse("mcp://docs/notes/readme.md?range=a..b#section").unwrap();
        assert_eq!(
            benign_query.resource_uri(),
            "notes/readme.md?range=a..b#section"
        );

        let benign_vars = BTreeMap::from([
            ("a".to_owned(), "x#".to_owned()),
            ("b".to_owned(), "guide".to_owned()),
        ]);
        assert_eq!(
            expand_uri_template("docs://api/{a}/{b}", &benign_vars).unwrap(),
            "docs://api/x%23/guide"
        );
    }
}
