//! Bounded SSE framing and URL origin helpers shared by Streamable HTTP and Legacy SSE
//! transports, reusing [`oms_provider_support::sse`] (`CS-37`).

use std::collections::{BTreeMap, VecDeque};

use oms_provider_support::sse::{MAX_SSE_BODY_BYTES, MAX_SSE_LINE_BYTES, SseDecoder, SseFrame};
use serde_json::Value;
use url::Url;

use crate::error::McpError;

/// Maximum JSON-RPC messages accepted inside a single SSE JSON batch array (`CS-37`).
const MAX_JSONRPC_BATCH_SIZE: usize = 64;

/// Maximum accepted length of a server-supplied `Mcp-Session-Id` header value (`CS-37`).
pub(super) const MAX_MCP_SESSION_ID_BYTES: usize = 512;

/// Maximum accepted length of a server-supplied `Mcp-Protocol-Version` header value (`CS-37`).
pub(super) const MAX_MCP_PROTOCOL_VERSION_BYTES: usize = 64;

/// Upper cap on the extra wire-framing allowance added to `max_frame_bytes` for a single raw SSE
/// line (`event:`, `data: `, comments, etc.).
const MAX_RAW_LINE_OVERHEAD_BYTES: usize = 64 * 1024;

/// Incremental SSE decoder wrapping [`oms_provider_support::sse::SseDecoder`] with explicit
/// per-line, per-frame, and optional total-body caps (`CS-37`).
///
/// Accounts strictly for the currently buffered raw line and in-progress frame `data:` payload,
/// never leaking SSE wire overhead (`event:`, `data:`, newlines), keepalive comments (`:...`),
/// or ignored fields (`id:`, `retry:`) across frames on long-lived streams.
pub(super) struct BoundedSseDecoder {
    inner: SseDecoder,
    max_frame_bytes: usize,
    max_raw_line_bytes: usize,
    max_total_bytes: Option<usize>,
    total_bytes: usize,
    current_line_bytes: usize,
    current_line_prefix: [u8; 6],
    current_line_prefix_len: usize,
    pending_cr: bool,
    pending_frame_data_bytes: usize,
    pending_frame_has_data: bool,
    ready_frames: VecDeque<SseFrame<'static>>,
}

impl BoundedSseDecoder {
    /// Construct a bounded SSE decoder.
    ///
    /// `max_frame_bytes` is clamped to [`MAX_SSE_LINE_BYTES`]; `max_total_bytes` (when `Some`)
    /// is clamped to [`MAX_SSE_BODY_BYTES`].
    pub(super) fn new(max_frame_bytes: usize, max_total_bytes: Option<usize>) -> Self {
        let clamped_frame = max_frame_bytes.clamp(1, MAX_SSE_LINE_BYTES);
        // Allow `data: ` / `event: ` framing overhead on a single raw line while keeping every
        // unterminated line strictly bounded.
        let line_overhead = clamped_frame.clamp(8, MAX_RAW_LINE_OVERHEAD_BYTES);
        Self {
            inner: SseDecoder::new(),
            max_frame_bytes: clamped_frame,
            max_raw_line_bytes: clamped_frame.saturating_add(line_overhead),
            max_total_bytes: max_total_bytes.map(|limit| limit.min(MAX_SSE_BODY_BYTES)),
            total_bytes: 0,
            current_line_bytes: 0,
            current_line_prefix: [0; 6],
            current_line_prefix_len: 0,
            pending_cr: false,
            pending_frame_data_bytes: 0,
            pending_frame_has_data: false,
            ready_frames: VecDeque::new(),
        }
    }

    /// Push the next raw wire chunk into the decoder, enforcing total, per-line, and per-frame
    /// byte limits while draining completed frames incrementally.
    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<(), McpError> {
        if chunk.is_empty() {
            return Ok(());
        }

        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if let Some(total_limit) = self.max_total_bytes {
            if self.total_bytes > total_limit {
                return Err(McpError::LineTooLong {
                    max_bytes: total_limit,
                });
            }
        }

        let mut pos = 0;
        if self.pending_cr {
            self.pending_cr = false;
            if chunk.first() == Some(&b'\n') {
                self.inner.push(b"\n");
                self.drain_inner_frames()?;
                pos = 1;
            }
        }

        while pos < chunk.len() {
            let rest = chunk.get(pos..).unwrap_or_default();
            let line_break = rest.iter().position(|byte| matches!(byte, b'\n' | b'\r'));

            let Some(rel_end) = line_break else {
                self.record_line_bytes(rest)?;
                self.inner.push(rest);
                self.drain_inner_frames()?;
                break;
            };

            let line_body = rest.get(..rel_end).unwrap_or_default();
            self.record_line_bytes(line_body)?;
            self.account_completed_line()?;

            let break_pos = pos.saturating_add(rel_end);
            let break_byte = chunk.get(break_pos).copied();
            let next_pos = if break_byte == Some(b'\r') {
                let after_cr = break_pos.saturating_add(1);
                if chunk.get(after_cr) == Some(&b'\n') {
                    after_cr.saturating_add(1)
                } else {
                    if after_cr == chunk.len() {
                        self.pending_cr = true;
                    }
                    after_cr
                }
            } else {
                break_pos.saturating_add(1)
            };

            let slice = chunk.get(pos..next_pos).unwrap_or_default();
            self.inner.push(slice);
            self.drain_inner_frames()?;
            pos = next_pos;
        }

        Ok(())
    }

    /// Drain the next complete SSE frame, enforcing `max_frame_bytes` on the decoded payload.
    pub(super) fn next_frame(&mut self) -> Result<Option<SseFrame<'static>>, McpError> {
        if let Some(frame) = self.ready_frames.pop_front() {
            return Ok(Some(frame));
        }
        self.drain_inner_frames()?;
        Ok(self.ready_frames.pop_front())
    }

    /// Flush any trailing frame at EOF.
    pub(super) fn finish(&mut self) -> Result<Option<SseFrame<'static>>, McpError> {
        if let Some(frame) = self.ready_frames.pop_front() {
            return Ok(Some(frame));
        }
        self.current_line_bytes = 0;
        self.current_line_prefix_len = 0;
        self.pending_cr = false;
        self.pending_frame_data_bytes = 0;
        self.pending_frame_has_data = false;

        let frame = self
            .inner
            .finish()
            .map_err(|err| McpError::Protocol(format!("invalid UTF-8 at MCP SSE EOF: {err}")))?;
        if let Some(parsed) = frame {
            if parsed.data.len() > self.max_frame_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.max_frame_bytes,
                });
            }
            return Ok(Some(parsed));
        }
        Ok(None)
    }

    fn record_line_bytes(&mut self, bytes: &[u8]) -> Result<(), McpError> {
        for &byte in bytes {
            if self.current_line_prefix_len < self.current_line_prefix.len() {
                if let Some(slot) = self
                    .current_line_prefix
                    .get_mut(self.current_line_prefix_len)
                {
                    *slot = byte;
                }
                self.current_line_prefix_len = self.current_line_prefix_len.saturating_add(1);
            } else {
                break;
            }
        }
        self.current_line_bytes = self.current_line_bytes.saturating_add(bytes.len());
        if self.current_line_bytes > self.max_raw_line_bytes {
            return Err(McpError::LineTooLong {
                max_bytes: self.max_frame_bytes,
            });
        }
        Ok(())
    }

    fn account_completed_line(&mut self) -> Result<(), McpError> {
        let line_len = self.current_line_bytes;
        let prefix_len = self.current_line_prefix_len;
        let prefix = self.current_line_prefix;
        self.current_line_bytes = 0;
        self.current_line_prefix_len = 0;

        if line_len == 0 {
            self.pending_frame_data_bytes = 0;
            self.pending_frame_has_data = false;
            return Ok(());
        }

        if prefix_len >= 5 && prefix.get(..5) == Some(b"data:".as_slice()) {
            let strip_len = if prefix_len >= 6 && prefix.get(5) == Some(&b' ') {
                6
            } else {
                5
            };
            let data_len = line_len.saturating_sub(strip_len);
            let added = if self.pending_frame_has_data {
                data_len.saturating_add(1)
            } else {
                data_len
            };
            self.pending_frame_data_bytes = self.pending_frame_data_bytes.saturating_add(added);
            self.pending_frame_has_data = true;
            if self.pending_frame_data_bytes > self.max_frame_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.max_frame_bytes,
                });
            }
        }

        Ok(())
    }

    fn drain_inner_frames(&mut self) -> Result<(), McpError> {
        while let Some(parsed) = self
            .inner
            .next_frame()
            .map_err(|err| McpError::Protocol(format!("invalid UTF-8 in MCP SSE stream: {err}")))?
        {
            if parsed.data.len() > self.max_frame_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.max_frame_bytes,
                });
            }
            self.ready_frames.push_back(parsed);
        }
        Ok(())
    }
}

/// Parse JSON-RPC 2.0 message(s) from one SSE `data` payload (single object or bounded batch).
pub(super) fn parse_sse_jsonrpc_messages(data: &str) -> Result<Vec<Value>, McpError> {
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_json::from_str(trimmed)
        .map_err(|err| McpError::Protocol(format!("invalid JSON in MCP SSE data frame: {err}")))?;
    match parsed {
        Value::Object(_) => Ok(vec![parsed]),
        Value::Array(items) => {
            if items.len() > MAX_JSONRPC_BATCH_SIZE {
                return Err(McpError::Protocol(format!(
                    "MCP SSE JSON-RPC batch exceeds maximum of {MAX_JSONRPC_BATCH_SIZE} messages"
                )));
            }
            let mut objects = Vec::with_capacity(items.len());
            for item in items {
                if !item.is_object() {
                    return Err(McpError::Protocol(
                        "MCP SSE JSON-RPC batch contained non-object entry".to_owned(),
                    ));
                }
                objects.push(item);
            }
            Ok(objects)
        }
        _ => Err(McpError::Protocol(
            "MCP SSE data payload must be a JSON-RPC object or batch array".to_owned(),
        )),
    }
}

/// Resolve a legacy MCP SSE `endpoint` event URL against `base_sse_url` and enforce strict
/// same-origin containment (prevents SSRF and cross-origin credential leakage, `R13`).
pub(super) fn resolve_same_origin_endpoint(
    base_sse_url: &str,
    raw_endpoint: &str,
) -> Result<String, McpError> {
    // The errors leave out both URLs: ours can hold secrets from the environment, and the server
    // controls the text and the length of the other one.
    let base = Url::parse(base_sse_url)
        .map_err(|err| McpError::InvalidDescriptor(format!("invalid MCP SSE URL: {err}")))?;
    if !matches!(base.scheme(), "http" | "https") {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP SSE URL must use http or https scheme, got `{}`",
            base.scheme()
        )));
    }

    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(McpError::Protocol(
            "legacy SSE `endpoint` event payload is empty or contains control characters"
                .to_owned(),
        ));
    }

    let resolved = base.join(trimmed).map_err(|err| {
        McpError::Protocol(format!("failed resolving legacy SSE endpoint: {err}"))
    })?;

    if resolved.origin() != base.origin() {
        return Err(McpError::Protocol(format!(
            "legacy SSE endpoint origin mismatch: expected {}",
            base.origin().ascii_serialization()
        )));
    }

    Ok(resolved.into())
}

/// Case-insensitive HTTP header lookup.
fn find_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.as_str())
}

/// The valid, non-empty `Mcp-Session-Id` of a response, if the server sent one.
pub(super) fn session_id_from_headers(
    headers: &BTreeMap<String, String>,
) -> Result<Option<String>, McpError> {
    let Some(sid) =
        find_header_case_insensitive(headers, "mcp-session-id").filter(|sid| !sid.is_empty())
    else {
        return Ok(None);
    };
    validate_mcp_session_id(sid)?;
    Ok(Some(sid.to_owned()))
}

/// Validate a server-supplied `Mcp-Session-Id` header value before storing or reflecting it
/// (`CS-34`, `CS-37`, MCP 2025-03-26 visible-ASCII `0x21..=0x7E` rule).
fn validate_mcp_session_id(raw: &str) -> Result<(), McpError> {
    if raw.len() > MAX_MCP_SESSION_ID_BYTES {
        return Err(McpError::Protocol(format!(
            "server-supplied Mcp-Session-Id exceeds maximum of {MAX_MCP_SESSION_ID_BYTES} bytes"
        )));
    }
    if !raw.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
        return Err(McpError::Protocol(
            "server-supplied Mcp-Session-Id contains forbidden control, whitespace, or non-ASCII bytes"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validate a server-negotiated `Mcp-Protocol-Version` value before sending it in HTTP headers
/// (`CS-34`, `CS-37`).
pub(super) fn validate_protocol_version_header(raw: &str) -> Result<(), McpError> {
    if raw.is_empty() || raw.len() > MAX_MCP_PROTOCOL_VERSION_BYTES {
        return Err(McpError::Protocol(format!(
            "negotiated MCP protocolVersion must be 1..={MAX_MCP_PROTOCOL_VERSION_BYTES} bytes"
        )));
    }
    if !raw.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
        return Err(McpError::Protocol(
            "negotiated MCP protocolVersion contains forbidden header characters".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_sse_decoder_parses_split_chunks_and_enforces_limits() {
        let mut decoder = BoundedSseDecoder::new(256, Some(1024));
        decoder.push(b"event: message\nda").unwrap();
        assert!(decoder.next_frame().unwrap().is_none());
        decoder
            .push(b"ta: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n")
            .unwrap();
        let frame = decoder.next_frame().unwrap().unwrap();
        assert_eq!(frame.event.as_deref(), Some("message"));
        let msgs = parse_sse_jsonrpc_messages(&frame.data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0]["id"], 1);

        // Oversized chunk triggers LineTooLong fail-closed.
        let mut tiny = BoundedSseDecoder::new(16, Some(64));
        let err = tiny.push(&[b'a'; 40]).unwrap_err();
        assert!(matches!(err, McpError::LineTooLong { max_bytes: 16 }));
    }

    #[test]
    fn long_lived_sse_stream_does_not_leak_overhead_comments_or_ignored_fields() {
        // Small frame limit with unbounded total stream length (LegacySseMcpClient mode).
        let mut decoder = BoundedSseDecoder::new(64, None);
        for seq in 0..200_u32 {
            // Keepalive comments (both blank-line and single-newline) + ignored id/retry fields.
            decoder
                .push(b": keepalive\n\n: heartbeat\nid: 99\nretry: 1000\n\n")
                .unwrap();
            assert!(decoder.next_frame().unwrap().is_none());

            let frame_wire = format!(
                "event: message\nid: {seq}\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{seq},\"result\":{{}}}}\n\n"
            );
            decoder.push(frame_wire.as_bytes()).unwrap();
            let frame = decoder.next_frame().unwrap().expect("expected frame");
            assert_eq!(frame.event.as_deref(), Some("message"));
            let msgs = parse_sse_jsonrpc_messages(&frame.data).unwrap();
            assert_eq!(msgs[0]["id"], seq);
            assert!(decoder.next_frame().unwrap().is_none());
        }
    }

    #[test]
    fn single_chunk_with_many_valid_small_frames_exceeding_twice_frame_limit_succeeds() {
        use std::fmt::Write as _;

        let mut decoder = BoundedSseDecoder::new(48, None);
        let mut chunk = String::new();
        for seq in 0..25_u32 {
            writeln!(
                chunk,
                "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{seq}}}\n"
            )
            .unwrap();
        }
        assert!(
            chunk.len() > 48 * 10,
            "chunk ({} bytes) must far exceed 2 * max_frame_bytes",
            chunk.len()
        );

        decoder.push(chunk.as_bytes()).unwrap();
        let mut seen = Vec::new();
        while let Some(frame) = decoder.next_frame().unwrap() {
            let msgs = parse_sse_jsonrpc_messages(&frame.data).unwrap();
            seen.push(msgs[0]["id"].as_u64().unwrap());
        }
        let expected: Vec<u64> = (0..25).collect();
        assert_eq!(seen, expected);
    }

    #[test]
    fn split_crlf_and_multiline_data_respect_per_frame_bounds() {
        let mut decoder = BoundedSseDecoder::new(16, None);
        decoder.push(b"da").unwrap();
        decoder.push(b"ta: hello\r").unwrap();
        decoder.push(b"\ndata: world\r").unwrap();
        decoder.push(b"\n\r").unwrap();
        decoder.push(b"\n").unwrap();
        let frame = decoder.next_frame().unwrap().expect("multiline frame");
        assert_eq!(frame.data, "hello\nworld");

        // Multi-line data exceeding max_frame_bytes fails closed before blank line arrives.
        let mut bounded = BoundedSseDecoder::new(16, None);
        bounded.push(b"data: 1234567890\n").unwrap();
        let err = bounded.push(b"data: 1234567890\n").unwrap_err();
        assert!(matches!(err, McpError::LineTooLong { max_bytes: 16 }));
    }

    #[test]
    fn session_id_validation_rejects_control_chars_whitespace_and_oversized_values() {
        validate_mcp_session_id("sess-123_ABC.xyz").unwrap();
        assert!(validate_mcp_session_id("good\r\nX-Injected: evil").is_err());
        assert!(validate_mcp_session_id("good\nnext").is_err());
        assert!(validate_mcp_session_id("good\0nul").is_err());
        assert!(validate_mcp_session_id("has space").is_err());
        assert!(validate_mcp_session_id("non-ascii-é").is_err());
        let exact_max = "a".repeat(MAX_MCP_SESSION_ID_BYTES);
        validate_mcp_session_id(&exact_max).unwrap();
        let too_long = "a".repeat(MAX_MCP_SESSION_ID_BYTES + 1);
        assert!(validate_mcp_session_id(&too_long).is_err());
    }

    #[test]
    fn legacy_sse_endpoint_resolution_enforces_same_origin() {
        let relative = resolve_same_origin_endpoint(
            "https://mcp.example.test:8443/sse",
            "/messages?sessionId=abc-123",
        )
        .unwrap();
        assert_eq!(
            relative,
            "https://mcp.example.test:8443/messages?sessionId=abc-123"
        );

        let same_origin_abs = resolve_same_origin_endpoint(
            "https://mcp.example.test/sse",
            "https://mcp.example.test/rpc/v1",
        )
        .unwrap();
        assert_eq!(same_origin_abs, "https://mcp.example.test/rpc/v1");

        let cross_host = resolve_same_origin_endpoint(
            "https://mcp.example.test/sse",
            "https://evil.example.test/steal",
        )
        .unwrap_err();
        assert!(
            matches!(cross_host, McpError::Protocol(ref msg) if msg.contains("origin mismatch"))
        );

        let downgrade = resolve_same_origin_endpoint(
            "https://mcp.example.test/sse",
            "http://mcp.example.test/messages",
        )
        .unwrap_err();
        assert!(
            matches!(downgrade, McpError::Protocol(ref msg) if msg.contains("origin mismatch"))
        );
    }

    #[test]
    fn endpoint_errors_do_not_repeat_the_urls() {
        let own = resolve_same_origin_endpoint("https://user:SECRET@[bad/sse?key=SECRET", "/rpc")
            .unwrap_err();
        assert!(!own.to_string().contains("SECRET"), "{own}");

        for endpoint in ["https://[TOKEN/rpc", "https://token.example.test/rpc"] {
            let error =
                resolve_same_origin_endpoint("https://mcp.example.test/sse", endpoint).unwrap_err();
            let text = error.to_string().to_ascii_lowercase();
            assert!(!text.contains("token"), "{text}");
        }
    }
}
