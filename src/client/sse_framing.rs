//! Bounded SSE framing and URL origin helpers shared by Streamable HTTP and Legacy SSE
//! transports, reusing [`oms_provider_support::sse`] (`CS-37`).

use std::collections::BTreeMap;

use oms_provider_support::sse::{MAX_SSE_BODY_BYTES, MAX_SSE_LINE_BYTES, SseDecoder, SseFrame};
use serde_json::Value;
use url::Url;

use crate::error::McpError;

/// Maximum JSON-RPC messages accepted inside a single SSE JSON batch array (`CS-37`).
const MAX_JSONRPC_BATCH_SIZE: usize = 64;

/// Incremental SSE decoder wrapping [`oms_provider_support::sse::SseDecoder`] with explicit
/// per-frame, buffered-bytes, and optional total-body caps (`CS-37`).
pub(super) struct BoundedSseDecoder {
    inner: SseDecoder,
    max_frame_bytes: usize,
    max_total_bytes: Option<usize>,
    pending_bytes: usize,
    total_bytes: usize,
}

impl BoundedSseDecoder {
    /// Construct a bounded SSE decoder.
    ///
    /// `max_frame_bytes` is clamped to [`MAX_SSE_LINE_BYTES`]; `max_total_bytes` (when `Some`)
    /// is clamped to [`MAX_SSE_BODY_BYTES`].
    pub(super) fn new(max_frame_bytes: usize, max_total_bytes: Option<usize>) -> Self {
        Self {
            inner: SseDecoder::new(),
            max_frame_bytes: max_frame_bytes.clamp(1, MAX_SSE_LINE_BYTES),
            max_total_bytes: max_total_bytes.map(|limit| limit.min(MAX_SSE_BODY_BYTES)),
            pending_bytes: 0,
            total_bytes: 0,
        }
    }

    /// Push the next raw wire chunk into the decoder, enforcing total and pending byte limits.
    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<(), McpError> {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if let Some(total_limit) = self.max_total_bytes {
            if self.total_bytes > total_limit {
                return Err(McpError::LineTooLong {
                    max_bytes: total_limit,
                });
            }
        }
        self.pending_bytes = self.pending_bytes.saturating_add(chunk.len());
        // Allow up to 2x max_frame_bytes in raw chunk buffer before draining frames so a chunk
        // carrying multiple small frames does not trip the single-frame cap prematurely.
        let pending_cap = self.max_frame_bytes.saturating_mul(2);
        if self.pending_bytes > pending_cap {
            return Err(McpError::LineTooLong {
                max_bytes: self.max_frame_bytes,
            });
        }
        self.inner.push(chunk);
        Ok(())
    }

    /// Drain the next complete SSE frame, enforcing `max_frame_bytes` on the decoded payload.
    pub(super) fn next_frame(&mut self) -> Result<Option<SseFrame<'static>>, McpError> {
        let frame = self
            .inner
            .next_frame()
            .map_err(|err| McpError::Protocol(format!("invalid UTF-8 in MCP SSE stream: {err}")))?;
        if let Some(parsed) = frame {
            let data_len = parsed.data.len();
            if data_len > self.max_frame_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.max_frame_bytes,
                });
            }
            self.pending_bytes = self.pending_bytes.saturating_sub(data_len);
            return Ok(Some(parsed));
        }
        Ok(None)
    }

    /// Flush any trailing frame at EOF.
    pub(super) fn finish(&mut self) -> Result<Option<SseFrame<'static>>, McpError> {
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
            self.pending_bytes = 0;
            return Ok(Some(parsed));
        }
        self.pending_bytes = 0;
        Ok(None)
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
    let base = Url::parse(base_sse_url).map_err(|err| {
        McpError::InvalidDescriptor(format!("invalid MCP SSE URL `{base_sse_url}`: {err}"))
    })?;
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
        McpError::Protocol(format!(
            "failed resolving legacy SSE endpoint `{trimmed}`: {err}"
        ))
    })?;

    if resolved.origin() != base.origin() {
        return Err(McpError::Protocol(format!(
            "legacy SSE endpoint origin mismatch: expected {}, got {}",
            base.origin().ascii_serialization(),
            resolved.origin().ascii_serialization()
        )));
    }

    Ok(resolved.into())
}

/// Case-insensitive HTTP header lookup.
pub(super) fn find_header_case_insensitive<'a>(
    headers: &'a BTreeMap<String, String>,
    target: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(target))
        .map(|(_, value)| value.as_str())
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
}
