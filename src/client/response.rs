//! Parsers for JSON-RPC 2.0 responses and rich MCP `tools/call` results (`image`, `resource`,
//! `resource_link`, `audio`, and `structuredContent`).

use std::future::Future;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use oms_contracts::{
    BlobRef, ContentBlock, ContentDigest, MAX_ARTIFACTS_PER_OUTPUT, MAX_CONTENT_BLOCKS,
    ToolArtifact,
};
use oms_provider_support::media::{
    EncodedImageBlock, MAX_INLINE_IMAGE_BYTES, validate_image_media_type,
};
use oms_sdk::sanitize_terminal_text;
use serde_json::Value;

use super::{
    notifications::truncate_utf8,
    protocol::{MCP_PROTOCOL_VERSION, McpCallResult, McpMediaPayload, McpServerInfo, McpToolInfo},
};
use crate::error::McpError;

/// A server that keeps naming a next page would otherwise be asked without end (`CS-37`).
const MAX_TOOL_PAGES: usize = 100;

/// Maximum size of an error message of the server (`CS-37`).
const MAX_ERROR_MESSAGE_BYTES: usize = 4 * 1024;

/// Maximum formatted JSON size appended to text content for `structuredContent` (`CS-37`).
const MAX_STRUCTURED_TEXT_BYTES: usize = 256 * 1024;

pub(super) fn extract_jsonrpc_result(msg: &Value) -> Result<Value, McpError> {
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(McpError::Protocol(
            "missing or invalid jsonrpc=\"2.0\" header".to_owned(),
        ));
    }
    if let Some(err) = msg.get("error") {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32603);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown JSON-RPC error");
        let message = truncate_utf8(&sanitize_terminal_text(message), MAX_ERROR_MESSAGE_BYTES);
        let data = err.get("data").cloned();
        return Err(McpError::JsonRpc {
            code,
            message,
            data,
        });
    }
    msg.get("result")
        .cloned()
        .ok_or_else(|| McpError::Protocol("JSON-RPC response missing `result` field".to_owned()))
}

pub(super) fn parse_server_info(result: &Value) -> McpServerInfo {
    let protocol_version = result
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(MCP_PROTOCOL_VERSION)
        .to_owned();
    let info_obj = result.get("serverInfo");
    let name = info_obj
        .and_then(|object| object.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("unknown-mcp-server")
        .to_owned();
    let version = info_obj
        .and_then(|object| object.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("0.0.0")
        .to_owned();
    McpServerInfo {
        name,
        version,
        protocol_version,
    }
}

fn parse_tool_list(result: &Value) -> Result<Vec<McpToolInfo>, McpError> {
    let tools_val = result.get("tools").ok_or_else(|| {
        McpError::Protocol("MCP tools/list result missing `tools` array".to_owned())
    })?;
    // The error repeats the rejected value, which the server controls.
    serde_json::from_value(tools_val.clone()).map_err(|error| {
        let reason = sanitize_label(&error.to_string());
        McpError::Protocol(format!("invalid MCP tools/list entry: {reason}"))
    })
}

/// All tools of a server that may answer `tools/list` in pages. `request` sends one such request.
pub(super) async fn list_all_tools<Answer>(
    request: impl FnMut(Value) -> Answer,
) -> Result<Vec<McpToolInfo>, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    list_all_pages("tools/list", usize::MAX, parse_tool_list, request).await
}

/// Paginate any cursor-based MCP list endpoint (`tools/list`, `resources/list`,
/// `resources/templates/list`, `prompts/list`) with explicit page and total item bounds (`CS-37`).
pub(super) async fn list_all_pages<Item, Answer>(
    method: &str,
    max_items: usize,
    mut parse_page: impl FnMut(&Value) -> Result<Vec<Item>, McpError>,
    mut request: impl FnMut(Value) -> Answer,
) -> Result<Vec<Item>, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    let mut items = Vec::new();
    let mut params = serde_json::json!({});
    for _ in 0..MAX_TOOL_PAGES {
        let page = request(params).await?;
        let batch = parse_page(&page)?;
        let next_total = items.len().saturating_add(batch.len());
        if next_total > max_items {
            return Err(McpError::TooManyItems {
                kind: method.to_owned(),
                max_items,
                actual_items: next_total,
            });
        }
        items.extend(batch);
        let Some(cursor) = page.get("nextCursor").and_then(Value::as_str) else {
            return Ok(items);
        };
        params = serde_json::json!({ "cursor": cursor });
    }
    Err(McpError::Protocol(format!(
        "MCP {method} has more than {MAX_TOOL_PAGES} pages"
    )))
}

/// Map a single MCP content item (`text`, `image`, `resource`, `resource_link`, `audio`) into
/// bounded OMS [`ContentBlock`]s, [`ToolArtifact`]s, and decoded [`McpMediaPayload`]s.
pub(super) fn map_mcp_content_item(
    item: &Value,
    idx: usize,
    max_media_bytes: usize,
    content: &mut Vec<ContentBlock>,
    artifacts: &mut Vec<ToolArtifact>,
    media_payloads: &mut Vec<McpMediaPayload>,
) {
    let effective_media_cap = max_media_bytes.min(MAX_INLINE_IMAGE_BYTES);
    let kind = item.get("type").and_then(Value::as_str);
    match kind {
        Some("text") => {
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            content.push(ContentBlock::Text { text });
        }
        Some("image") => {
            map_image_item(
                item,
                idx,
                effective_media_cap,
                content,
                artifacts,
                media_payloads,
            );
        }
        Some("resource") => {
            map_embedded_resource(
                item,
                idx,
                effective_media_cap,
                content,
                artifacts,
                media_payloads,
            );
        }
        Some("resource_link") => {
            content.push(ContentBlock::Text {
                text: format_resource_link(item),
            });
        }
        Some("audio") => {
            let raw_mime = item.get("mimeType").and_then(Value::as_str);
            map_binary_media(
                item.get("data").and_then(Value::as_str),
                &sanitize_mime_label(raw_mime.unwrap_or_default()),
                &format!("mcp-audio-{idx}"),
                Some("audio".to_owned()),
                effective_media_cap,
                false,
                content,
                artifacts,
                media_payloads,
            );
        }
        other => {
            let label = sanitize_label(other.unwrap_or("unknown"));
            content.push(ContentBlock::Text {
                text: format!("[Unsupported MCP content block type `{label}`]"),
            });
        }
    }
}

/// Map an MCP `tools/call` JSON result into typed OMS [`ContentBlock`]s, content-addressed
/// [`ToolArtifact`]s, validated [`McpMediaPayload`]s, and preserved `structuredContent`.
pub(super) fn parse_call_result(result: Value, max_media_bytes: usize) -> McpCallResult {
    let effective_media_cap = max_media_bytes.min(MAX_INLINE_IMAGE_BYTES);
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let structured_content = result.get("structuredContent").cloned();

    let mut content: Vec<ContentBlock> = Vec::new();
    let mut artifacts: Vec<ToolArtifact> = Vec::new();
    let mut media_payloads: Vec<McpMediaPayload> = Vec::new();
    let mut raw_text_blocks: Vec<String> = Vec::new();

    if let Some(items) = result.get("content").and_then(Value::as_array) {
        for (idx, item) in items.iter().enumerate() {
            if content.len() >= MAX_CONTENT_BLOCKS {
                break;
            }
            if item.get("type").and_then(Value::as_str) == Some("text") {
                let text = item
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                raw_text_blocks.push(text);
            }
            map_mcp_content_item(
                item,
                idx,
                effective_media_cap,
                &mut content,
                &mut artifacts,
                &mut media_payloads,
            );
        }
    }

    if let Some(structured) = &structured_content {
        if !structured.is_null()
            && content.len() < MAX_CONTENT_BLOCKS
            && !structured_content_already_in_text(structured, &raw_text_blocks)
        {
            if let Some(rendered) = format_structured_content(structured) {
                content.push(ContentBlock::Text { text: rendered });
            }
        }
    }

    McpCallResult {
        content,
        is_error,
        raw_json: strip_raw_media_payloads(result),
        structured_content,
        artifacts,
        media_payloads,
    }
}

/// Remove raw base64 media payloads (`image`/`audio` `data` and embedded `resource.blob`) from
/// the preserved JSON result so multi-megabyte base64 strings are never duplicated into session
/// transcripts via `details_json.raw`.
fn strip_raw_media_payloads(mut raw: Value) -> Value {
    let Some(items) = raw.get_mut("content").and_then(Value::as_array_mut) else {
        return raw;
    };
    for item in items {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        match obj.get("type").and_then(Value::as_str) {
            Some("image" | "audio") => {
                if obj.remove("data").is_some() {
                    obj.insert("data_omitted".to_owned(), Value::Bool(true));
                }
            }
            Some("resource") => {
                if let Some(res_obj) = obj.get_mut("resource").and_then(Value::as_object_mut) {
                    if res_obj.remove("blob").is_some() {
                        res_obj.insert("blob_omitted".to_owned(), Value::Bool(true));
                    }
                }
            }
            _ => {}
        }
    }
    raw
}

fn map_image_item(
    item: &Value,
    idx: usize,
    max_media_bytes: usize,
    content: &mut Vec<ContentBlock>,
    artifacts: &mut Vec<ToolArtifact>,
    media_payloads: &mut Vec<McpMediaPayload>,
) {
    let raw_mime = item
        .get("mimeType")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let raw_data = item.get("data").and_then(Value::as_str);

    let Ok(allowed_mime) = validate_image_media_type(raw_mime) else {
        // Non-raster or unsupported image MIME (e.g. image/svg+xml): fail closed for inline
        // raster `ImageRef`; store as bounded binary artifact if valid, or emit safe warning.
        let safe_mime = sanitize_mime_label(raw_mime);
        map_binary_media(
            raw_data,
            &safe_mime,
            &format!("mcp-image-{idx}"),
            Some(format!("unsupported inline image ({safe_mime})")),
            max_media_bytes,
            false,
            content,
            artifacts,
            media_payloads,
        );
        return;
    };

    map_binary_media(
        raw_data,
        allowed_mime.as_mime_str(),
        &format!("mcp-image-{idx}.{}", allowed_mime.short_format()),
        None,
        max_media_bytes,
        true,
        content,
        artifacts,
        media_payloads,
    );
}

fn map_embedded_resource(
    item: &Value,
    idx: usize,
    max_media_bytes: usize,
    content: &mut Vec<ContentBlock>,
    artifacts: &mut Vec<ToolArtifact>,
    media_payloads: &mut Vec<McpMediaPayload>,
) {
    let Some(resource) = item.get("resource").and_then(Value::as_object) else {
        content.push(ContentBlock::Text {
            text: "[Resource: malformed embedded resource]".to_owned(),
        });
        return;
    };

    let uri = resource
        .get("uri")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mime_type = resource.get("mimeType").and_then(Value::as_str);
    let text = resource.get("text").and_then(Value::as_str);
    let blob = resource.get("blob").and_then(Value::as_str);

    if let Some(resource_text) = text {
        let header = match mime_type {
            Some(mime) if !mime.is_empty() => format!("[Resource: {uri} ({mime})]"),
            _ => format!("[Resource: {uri}]"),
        };
        let rendered = if resource_text.is_empty() {
            header
        } else {
            format!("{header}\n{resource_text}")
        };
        content.push(ContentBlock::Text { text: rendered });
        return;
    }

    if let Some(blob_b64) = blob {
        let is_inline_image = mime_type.is_some_and(|mime| validate_image_media_type(mime).is_ok());
        let resolved_mime = mime_type.map_or_else(
            || "application/octet-stream".to_owned(),
            sanitize_mime_label,
        );
        let canonical_mime = if is_inline_image {
            validate_image_media_type(&resolved_mime)
                .map(|parsed| parsed.as_mime_str().to_owned())
                .unwrap_or(resolved_mime)
        } else {
            resolved_mime
        };
        map_binary_media(
            Some(blob_b64),
            &canonical_mime,
            &format!("mcp-resource-{idx}"),
            Some(uri.to_owned()),
            max_media_bytes,
            is_inline_image,
            content,
            artifacts,
            media_payloads,
        );
        return;
    }

    let header = match mime_type {
        Some(mime) if !mime.is_empty() => format!("[Resource: {uri} ({mime})]"),
        _ => format!("[Resource: {uri}]"),
    };
    content.push(ContentBlock::Text { text: header });
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper shared by image, audio, and embedded blob resource mapping"
)]
fn map_binary_media(
    raw_base64: Option<&str>,
    media_type: &str,
    artifact_name: &str,
    label: Option<String>,
    max_media_bytes: usize,
    as_inline_image: bool,
    content: &mut Vec<ContentBlock>,
    artifacts: &mut Vec<ToolArtifact>,
    media_payloads: &mut Vec<McpMediaPayload>,
) {
    if artifacts.len() >= MAX_ARTIFACTS_PER_OUTPUT
        || media_payloads.len() >= MAX_ARTIFACTS_PER_OUTPUT
    {
        content.push(ContentBlock::Text {
            text: format!(
                "[MCP media `{artifact_name}` ({media_type}) omitted: artifact limit ({MAX_ARTIFACTS_PER_OUTPUT}) reached]"
            ),
        });
        return;
    }

    let Some(b64) = raw_base64 else {
        content.push(ContentBlock::Text {
            text: format!("[MCP media `{artifact_name}` ({media_type}) missing base64 data]"),
        });
        return;
    };

    let bytes = match decode_base64_bounded(b64, max_media_bytes) {
        Ok(decoded) if !decoded.is_empty() => decoded,
        Ok(_) => {
            content.push(ContentBlock::Text {
                text: format!("[MCP media `{artifact_name}` ({media_type}) was empty]"),
            });
            return;
        }
        Err(reason) => {
            content.push(ContentBlock::Text {
                text: format!("[MCP media `{artifact_name}` ({media_type}) rejected: {reason}]"),
            });
            return;
        }
    };

    if as_inline_image {
        if let Err(err) =
            EncodedImageBlock::from_bytes_with_limit(media_type, &bytes, max_media_bytes, None)
        {
            content.push(ContentBlock::Text {
                text: format!("[MCP image `{artifact_name}` ({media_type}) rejected: {err}]"),
            });
            return;
        }
    }

    let digest = ContentDigest::sha256_of(&bytes);
    let blob_ref = BlobRef::from_sha256_digest(&digest);
    let byte_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);

    if as_inline_image {
        content.push(ContentBlock::ImageRef {
            blob_ref: blob_ref.clone(),
            media_type: media_type.to_owned(),
        });
    } else {
        content.push(ContentBlock::ArtifactRef {
            blob_ref: blob_ref.clone(),
            media_type: media_type.to_owned(),
            label,
        });
    }

    artifacts.push(ToolArtifact {
        name: artifact_name.to_owned(),
        media_type: media_type.to_owned(),
        blob_ref: blob_ref.clone(),
        digest: digest.clone(),
        byte_size,
    });

    media_payloads.push(McpMediaPayload {
        blob_ref,
        digest,
        media_type: media_type.to_owned(),
        bytes,
    });
}

pub(super) fn decode_base64_bounded(
    raw: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    // Check upper bound BEFORE allocating or decoding (`CS-37`).
    let max_b64_len = max_decoded_bytes
        .saturating_add(2)
        .checked_div(3)
        .unwrap_or(0)
        .saturating_mul(4);
    let compact: String = if trimmed.bytes().any(|byte| byte.is_ascii_whitespace()) {
        if trimmed.len() > max_b64_len.saturating_mul(2) {
            return Err(format!(
                "payload exceeds maximum of {max_decoded_bytes} bytes"
            ));
        }
        trimmed
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect()
    } else {
        if trimmed.len() > max_b64_len {
            return Err(format!(
                "payload exceeds maximum of {max_decoded_bytes} bytes"
            ));
        }
        trimmed.to_owned()
    };

    if compact.len() > max_b64_len {
        return Err(format!(
            "payload exceeds maximum of {max_decoded_bytes} bytes"
        ));
    }

    let decoded = BASE64_STANDARD
        .decode(compact.as_bytes())
        .map_err(|err| format!("invalid base64 payload: {err}"))?;
    if decoded.len() > max_decoded_bytes {
        return Err(format!(
            "decoded payload ({} bytes) exceeds maximum of {max_decoded_bytes} bytes",
            decoded.len()
        ));
    }
    Ok(decoded)
}

/// A short label that a server sent, without control characters.
fn sanitize_label(raw: &str) -> String {
    raw.trim()
        .chars()
        .take(128)
        .filter(|ch| !ch.is_control())
        .collect()
}

pub(super) fn sanitize_mime_label(raw: &str) -> String {
    let cleaned = sanitize_label(raw);
    if cleaned.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        cleaned
    }
}

fn format_resource_link(item: &Value) -> String {
    let uri = item.get("uri").and_then(Value::as_str).unwrap_or("unknown");
    let mime = item.get("mimeType").and_then(Value::as_str);
    let title = item
        .get("title")
        .and_then(Value::as_str)
        .or_else(|| item.get("name").and_then(Value::as_str));
    let description = item.get("description").and_then(Value::as_str);

    let header = match mime {
        Some(mime_str) if !mime_str.is_empty() => format!("[Resource: {uri} ({mime_str})]"),
        _ => format!("[Resource: {uri}]"),
    };
    let mut lines = vec![header];
    if let Some(label) = title.filter(|val| !val.is_empty()) {
        lines.push(label.to_owned());
    }
    if let Some(desc) = description.filter(|val| !val.is_empty()) {
        lines.push(desc.to_owned());
    }
    lines.join("\n")
}

fn format_structured_content(structured: &Value) -> Option<String> {
    let pretty = serde_json::to_string_pretty(structured).ok()?;
    if pretty.len() > MAX_STRUCTURED_TEXT_BYTES {
        let mut end = MAX_STRUCTURED_TEXT_BYTES;
        while end > 0 && !pretty.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        let prefix = pretty.get(..end).unwrap_or_default();
        return Some(format!("```json\n{prefix}\n... (truncated)\n```"));
    }
    Some(format!("```json\n{pretty}\n```"))
}

fn structured_content_already_in_text(structured: &Value, text_blocks: &[String]) -> bool {
    let wrapped = structured.as_object().and_then(|map| {
        if map.len() == 1 {
            map.get("result")
        } else {
            None
        }
    });

    for block in text_blocks {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        if structured.as_str() == Some(trimmed) {
            return true;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            if &parsed == structured {
                return true;
            }
            if wrapped.is_some_and(|inner| &parsed == inner) {
                return true;
            }
        }
        if let Some(inner) = wrapped {
            if inner.as_str() == Some(trimmed) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use oms_provider_support::media::{
        InMemoryImagePayloadResolver, encode_base64, resolve_and_encode_image_ref,
    };
    use serde_json::json;

    use super::*;

    #[tokio::test]
    async fn tools_of_all_pages_are_listed_and_the_pages_are_limited() {
        let mut asked = Vec::new();
        let tools = list_all_tools(|params| {
            let page = match params.get("cursor").and_then(Value::as_str) {
                None => json!({ "tools": [{ "name": "first" }], "nextCursor": "two" }),
                Some(_) => json!({ "tools": [{ "name": "second" }] }),
            };
            asked.push(params);
            ready(Ok(page))
        })
        .await
        .unwrap();
        let names: Vec<_> = tools.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, ["first", "second"]);
        assert_eq!(asked, [json!({}), json!({ "cursor": "two" })]);

        let endless =
            list_all_tools(|_| ready(Ok(json!({ "tools": [], "nextCursor": "x" })))).await;
        assert!(matches!(endless, Err(McpError::Protocol(_))), "{endless:?}");

        let capped = list_all_pages(
            "resources/list",
            2,
            |page| Ok(page["items"].as_array().cloned().unwrap_or_default()),
            |_| ready(Ok(json!({ "items": [1, 2, 3] }))),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            &capped,
            McpError::TooManyItems {
                kind,
                max_items: 2,
                actual_items: 3
            } if kind == "resources/list"
        ));
        assert!(capped.to_string().contains("items"));
        assert!(!capped.to_string().contains("bytes"));
    }

    #[test]
    fn image_resource_and_structured_content_map_to_typed_blocks() {
        let png_bytes = b"\x89PNG\r\n\x1a\nfake-png-payload";
        let png_b64 = encode_base64(png_bytes);
        let pdf_b64 = encode_base64(b"%PDF-1.7");

        let raw = json!({
            "content": [
                { "type": "text", "text": "Report summary" },
                { "type": "image", "data": png_b64, "mimeType": "image/png" },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "file:///ws/doc.md",
                        "mimeType": "text/markdown",
                        "text": "# Heading"
                    }
                },
                {
                    "type": "resource",
                    "resource": {
                        "uri": "mcp://files/report.pdf",
                        "mimeType": "application/pdf",
                        "blob": pdf_b64
                    }
                },
                {
                    "type": "resource_link",
                    "uri": "mcp://docs/api",
                    "title": "API Guide",
                    "description": "Reference docs",
                    "mimeType": "text/markdown"
                }
            ],
            "structuredContent": { "score": 99, "ok": true },
            "isError": false
        });

        let parsed = parse_call_result(raw, MAX_INLINE_IMAGE_BYTES);
        assert!(!parsed.is_error);
        assert_eq!(
            parsed.structured_content,
            Some(json!({ "score": 99, "ok": true }))
        );
        assert_eq!(parsed.artifacts.len(), 2);
        assert_eq!(parsed.media_payloads.len(), 2);

        // Verify ContentBlock::ImageRef resolves cleanly through oms_provider_support::media!
        let mut resolver = InMemoryImagePayloadResolver::new();
        parsed.populate_image_resolver(&mut resolver);

        match &parsed.content[1] {
            ContentBlock::ImageRef {
                blob_ref,
                media_type,
            } => {
                assert_eq!(media_type, "image/png");
                let encoded =
                    resolve_and_encode_image_ref(blob_ref, media_type, &resolver, None).unwrap();
                assert_eq!(encoded.raw_byte_len(), png_bytes.len());
                assert_eq!(encoded.base64_data(), png_b64);
            }
            other => panic!("expected ContentBlock::ImageRef, got {other:?}"),
        }

        // Embedded text resource mapped structurally (not raw JSON dump).
        assert_eq!(
            parsed.content[2],
            ContentBlock::Text {
                text: "[Resource: file:///ws/doc.md (text/markdown)]\n# Heading".to_owned(),
            }
        );

        // Embedded binary PDF resource mapped to ContentBlock::ArtifactRef.
        assert!(matches!(
            &parsed.content[3],
            ContentBlock::ArtifactRef {
                media_type,
                label: Some(lbl),
                ..
            } if media_type == "application/pdf" && lbl == "mcp://files/report.pdf"
        ));

        // Resource link mapped cleanly.
        assert_eq!(
            parsed.content[4],
            ContentBlock::Text {
                text: "[Resource: mcp://docs/api (text/markdown)]\nAPI Guide\nReference docs"
                    .to_owned(),
            }
        );

        // Non-redundant structuredContent surfaced as JSON text block.
        assert!(matches!(
            &parsed.content[5],
            ContentBlock::Text { text } if text.contains("\"score\": 99")
        ));
    }

    #[test]
    fn unsupported_svg_image_fails_closed_for_inline_image_ref() {
        let svg_b64 = encode_base64(b"<svg></svg>");
        let raw = json!({
            "content": [
                { "type": "image", "data": svg_b64, "mimeType": "image/svg+xml" }
            ],
            "isError": false
        });
        let parsed = parse_call_result(raw, MAX_INLINE_IMAGE_BYTES);
        assert!(
            matches!(&parsed.content[0], ContentBlock::ArtifactRef { media_type, .. } if media_type == "image/svg+xml"),
            "SVG must not be emitted as inline ImageRef: {:?}",
            parsed.content
        );
    }

    #[test]
    fn errors_of_the_server_are_sanitized_and_bounded() {
        let hostile = format!("\u{1b}[31mbad{}", "x".repeat(100_000));
        let remote = extract_jsonrpc_result(&json!({
            "jsonrpc": "2.0",
            "error": { "code": 1, "message": hostile }
        }))
        .unwrap_err();
        let schema = parse_tool_list(&json!({ "tools": hostile })).unwrap_err();
        for text in [remote.to_string(), schema.to_string()] {
            assert!(text.contains("bad"), "{text}");
            assert!(text.len() < 5_000, "{} bytes", text.len());
            assert!(!text.contains('\u{1b}'), "{text:?}");
        }
    }

    #[test]
    fn audio_type_and_unknown_block_type_are_sanitized_and_bounded() {
        let hostile = format!("audio/wav\u{1b}[31m\r\n{}", "x".repeat(10_000));
        let parsed = parse_call_result(
            json!({
                "content": [
                    { "type": "audio", "data": encode_base64(b"RIFF"), "mimeType": hostile },
                    { "type": hostile }
                ]
            }),
            MAX_INLINE_IMAGE_BYTES,
        );

        let ContentBlock::ArtifactRef { media_type, .. } = &parsed.content[0] else {
            panic!("expected an artifact, got {:?}", parsed.content[0]);
        };
        let ContentBlock::Text { text } = &parsed.content[1] else {
            panic!("expected text, got {:?}", parsed.content[1]);
        };
        for shown in [
            media_type,
            &parsed.artifacts[0].media_type,
            &parsed.media_payloads[0].media_type,
            text,
        ] {
            assert!(shown.contains("audio/wav"), "{shown:?}");
            assert!(shown.len() < 256, "{} bytes", shown.len());
            assert!(!shown.contains(char::is_control), "{shown:?}");
        }
    }

    #[test]
    fn redundant_structured_content_is_preserved_without_duplicating_text() {
        let raw = json!({
            "content": [
                { "type": "text", "text": "{\"a\":1}" }
            ],
            "structuredContent": { "a": 1 },
            "isError": false
        });
        let parsed = parse_call_result(raw, MAX_INLINE_IMAGE_BYTES);
        assert_eq!(parsed.content.len(), 1);
        assert_eq!(parsed.structured_content, Some(json!({ "a": 1 })));
    }

    #[test]
    fn media_beyond_artifact_cap_does_not_emit_dangling_blob_refs() {
        let total_items = MAX_ARTIFACTS_PER_OUTPUT + 16;
        let items: Vec<Value> = (0..total_items)
            .map(|idx| {
                let mut payload = b"\x89PNG\r\n\x1a\n".to_vec();
                payload.extend_from_slice(&idx.to_be_bytes());
                json!({
                    "type": "image",
                    "data": encode_base64(&payload),
                    "mimeType": "image/png"
                })
            })
            .collect();

        let parsed = parse_call_result(
            json!({ "content": items, "isError": false }),
            MAX_INLINE_IMAGE_BYTES,
        );
        assert_eq!(parsed.artifacts.len(), MAX_ARTIFACTS_PER_OUTPUT);
        assert_eq!(parsed.media_payloads.len(), MAX_ARTIFACTS_PER_OUTPUT);
        assert_eq!(parsed.content.len(), total_items);

        let mut resolver = InMemoryImagePayloadResolver::new();
        parsed.populate_image_resolver(&mut resolver);

        let mut ref_count = 0_usize;
        let mut omitted_text_count = 0_usize;
        for block in &parsed.content {
            match block {
                ContentBlock::ImageRef {
                    blob_ref,
                    media_type,
                } => {
                    ref_count += 1;
                    resolve_and_encode_image_ref(blob_ref, media_type, &resolver, None)
                        .expect("every emitted ImageRef must resolve in media_payloads");
                }
                ContentBlock::ArtifactRef { .. } => {
                    panic!("unexpected ArtifactRef in image-only result");
                }
                ContentBlock::Text { text } => {
                    assert!(text.contains("artifact limit"), "unexpected text: {text}");
                    omitted_text_count += 1;
                }
                other => {
                    panic!("unexpected content block variant: {other:?}");
                }
            }
        }
        assert_eq!(ref_count, MAX_ARTIFACTS_PER_OUTPUT);
        assert_eq!(omitted_text_count, 16);
    }
}
