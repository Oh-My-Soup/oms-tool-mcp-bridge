//! MCP server capabilities and resource protocol types (`resources/list`,
//! `resources/templates/list`, `resources/read`, `resources/subscribe`, `resources/unsubscribe`)
//! with explicit payload bounds and secret/binary redaction (`CS-34`, `CS-36`, `CS-37`, `CS-54`).

use std::fmt;

use oms_contracts::{BlobRef, ContentDigest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::response::{decode_base64_bounded, sanitize_mime_label};
use crate::error::McpError;

/// Default maximum decoded payload size returned by `resources/read` (2 MiB, `CS-37`).
pub const DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES: usize = 2 * 1024 * 1024;

/// Hard upper ceiling on decoded payload size returned by `resources/read` (16 MiB, `CS-37`).
pub const HARD_MAX_RESOURCE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Hard maximum concrete resources retained per MCP server (`CS-37`).
pub const MAX_RESOURCES_PER_SERVER: usize = 4096;

/// Hard maximum resource templates retained per MCP server (`CS-37`).
pub const MAX_RESOURCE_TEMPLATES_PER_SERVER: usize = 1024;

/// Hard maximum content items accepted in a single `resources/read` response (`CS-37`).
pub const MAX_RESOURCE_CONTENT_ITEMS: usize = 64;

/// Hard maximum active resource subscriptions tracked per MCP server (`CS-37`).
pub const MAX_SUBSCRIBED_RESOURCES_PER_SERVER: usize = 256;

/// Server `tools` capability flags advertised during MCP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolsCapability {
    #[serde(rename = "listChanged", default)]
    pub list_changed: bool,
}

/// Server `resources` capability flags advertised during MCP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourcesCapability {
    #[serde(default)]
    pub subscribe: bool,
    #[serde(rename = "listChanged", default)]
    pub list_changed: bool,
}

/// Server `prompts` capability flags advertised during MCP `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPromptsCapability {
    #[serde(rename = "listChanged", default)]
    pub list_changed: bool,
}

/// Capabilities advertised by an MCP server during `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerCapabilities {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<McpToolsCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<McpResourcesCapability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompts: Option<McpPromptsCapability>,
}

impl McpServerCapabilities {
    /// Returns `true` when the server advertises `tools` support.
    pub const fn supports_tools(&self) -> bool {
        self.tools.is_some()
    }

    /// Returns `true` when the server advertises `resources` support.
    pub const fn supports_resources(&self) -> bool {
        self.resources.is_some()
    }

    /// Returns `true` when the server advertises `resources.subscribe = true`.
    pub const fn supports_resource_subscriptions(&self) -> bool {
        match &self.resources {
            Some(cap) => cap.subscribe,
            None => false,
        }
    }

    /// Returns `true` when the server advertises `prompts` support.
    pub const fn supports_prompts(&self) -> bool {
        self.prompts.is_some()
    }
}

/// Optional annotations attached to an MCP resource or resource template.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct McpResourceAnnotations {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<f64>,
    #[serde(
        rename = "lastModified",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_modified: Option<String>,
}

/// Concrete resource entry returned by MCP `resources/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpResourceInfo {
    pub uri: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "mimeType", default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpResourceAnnotations>,
}

/// Parameterized RFC 6570 URI template returned by MCP `resources/templates/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpResourceTemplateInfo {
    #[serde(rename = "uriTemplate")]
    pub uri_template: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "mimeType", default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<McpResourceAnnotations>,
}

/// Decoded payload of a single `resources/read` content item.
///
/// Redacts raw binary bytes in [`fmt::Debug`] (`CS-54`, `CS-56`).
#[derive(Clone, PartialEq, Eq)]
pub enum McpResourcePayload {
    Text(String),
    Blob {
        bytes: Vec<u8>,
        digest: ContentDigest,
        blob_ref: BlobRef,
    },
}

impl fmt::Debug for McpResourcePayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => formatter
                .debug_struct("Text")
                .field("byte_len", &text.len())
                .finish(),
            Self::Blob {
                bytes,
                digest,
                blob_ref,
            } => formatter
                .debug_struct("Blob")
                .field("blob_ref", blob_ref)
                .field("digest", digest)
                .field("byte_len", &bytes.len())
                .finish(),
        }
    }
}

impl McpResourcePayload {
    /// Decoded byte length of this resource item.
    pub const fn byte_len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::Blob { bytes, .. } => bytes.len(),
        }
    }
}

/// Single content item returned by MCP `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpResourceContent {
    pub uri: String,
    pub mime_type: Option<String>,
    pub payload: McpResourcePayload,
}

/// Bounded result returned by MCP `resources/read`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpResourceReadResult {
    pub contents: Vec<McpResourceContent>,
    pub total_bytes: usize,
}

impl McpResourceReadResult {
    /// Render text items (joined by `\n---\n`) and safe placeholders for binary blobs.
    pub fn render_text(&self) -> String {
        if self.contents.is_empty() {
            return "(empty resource)".to_owned();
        }
        let mut parts = Vec::with_capacity(self.contents.len());
        for item in &self.contents {
            match &item.payload {
                McpResourcePayload::Text(text) => parts.push(text.clone()),
                McpResourcePayload::Blob {
                    bytes, blob_ref, ..
                } => {
                    let mime = item
                        .mime_type
                        .as_deref()
                        .unwrap_or("application/octet-stream");
                    parts.push(format!(
                        "[Binary resource: {} ({mime}, {} bytes, {})]",
                        item.uri,
                        bytes.len(),
                        blob_ref.as_str()
                    ));
                }
            }
        }
        parts.join("\n---\n")
    }

    /// If this result contains a single binary blob item, return its raw bytes and MIME type.
    pub fn single_binary(&self) -> Option<(&[u8], &str)> {
        if self.contents.len() != 1 {
            return None;
        }
        let first = self.contents.first()?;
        match &first.payload {
            McpResourcePayload::Blob { bytes, .. } => Some((
                bytes.as_slice(),
                first
                    .mime_type
                    .as_deref()
                    .unwrap_or("application/octet-stream"),
            )),
            McpResourcePayload::Text(_) => None,
        }
    }
}

/// Parse `capabilities` from an MCP `initialize` result fail-safely.
pub(super) fn parse_server_capabilities(result: &Value) -> McpServerCapabilities {
    let Some(caps) = result.get("capabilities").and_then(Value::as_object) else {
        return McpServerCapabilities::default();
    };
    let tools = caps
        .get("tools")
        .filter(|val| val.is_object())
        .map(|val| McpToolsCapability {
            list_changed: val
                .get("listChanged")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    let resources = caps
        .get("resources")
        .filter(|val| val.is_object())
        .map(|val| McpResourcesCapability {
            subscribe: val
                .get("subscribe")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            list_changed: val
                .get("listChanged")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    let prompts = caps
        .get("prompts")
        .filter(|val| val.is_object())
        .map(|val| McpPromptsCapability {
            list_changed: val
                .get("listChanged")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    McpServerCapabilities {
        tools,
        resources,
        prompts,
    }
}

pub(super) fn parse_resource_list(result: &Value) -> Result<Vec<McpResourceInfo>, McpError> {
    let list_val = result.get("resources").ok_or_else(|| {
        McpError::Protocol("MCP resources/list result missing `resources` array".to_owned())
    })?;
    serde_json::from_value(list_val.clone())
        .map_err(|err| McpError::Protocol(format!("invalid MCP resources/list entry: {err}")))
}

pub(super) fn parse_resource_template_list(
    result: &Value,
) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
    let list_val = result.get("resourceTemplates").ok_or_else(|| {
        McpError::Protocol(
            "MCP resources/templates/list result missing `resourceTemplates` array".to_owned(),
        )
    })?;
    serde_json::from_value(list_val.clone()).map_err(|err| {
        McpError::Protocol(format!("invalid MCP resources/templates/list entry: {err}"))
    })
}

/// Parse an MCP `resources/read` JSON result while enforcing `max_payload_bytes` (`CS-37`).
pub(super) fn parse_resource_read_result(
    result: &Value,
    max_payload_bytes: usize,
) -> Result<McpResourceReadResult, McpError> {
    let effective_cap = max_payload_bytes.clamp(1, HARD_MAX_RESOURCE_PAYLOAD_BYTES);
    let items = result
        .get("contents")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            McpError::Protocol("MCP resources/read result missing `contents` array".to_owned())
        })?;
    if items.len() > MAX_RESOURCE_CONTENT_ITEMS {
        return Err(McpError::TooManyItems {
            kind: "resources/read content".to_owned(),
            max_items: MAX_RESOURCE_CONTENT_ITEMS,
            actual_items: items.len(),
        });
    }

    let mut contents = Vec::with_capacity(items.len());
    let mut total_bytes: usize = 0;

    for item in items {
        let obj = item.as_object().ok_or_else(|| {
            McpError::Protocol("MCP resources/read item must be a JSON object".to_owned())
        })?;
        let uri = obj
            .get("uri")
            .and_then(Value::as_str)
            .filter(|val| !val.is_empty())
            .ok_or_else(|| {
                McpError::Protocol("MCP resources/read item missing non-empty `uri`".to_owned())
            })?
            .to_owned();
        let mime_type = obj
            .get("mimeType")
            .and_then(Value::as_str)
            .map(sanitize_mime_label);

        let text_opt = obj.get("text").and_then(Value::as_str);
        let blob_opt = obj.get("blob").and_then(Value::as_str);

        let payload = if let Some(text) = text_opt {
            let next_total = total_bytes.saturating_add(text.len());
            if next_total > effective_cap {
                return Err(McpError::PayloadTooLarge {
                    max_bytes: effective_cap,
                    actual_bytes: next_total,
                });
            }
            total_bytes = next_total;
            McpResourcePayload::Text(text.to_owned())
        } else if let Some(blob_b64) = blob_opt {
            let remaining = effective_cap.saturating_sub(total_bytes);
            let bytes = decode_base64_bounded(blob_b64, remaining).map_err(|reason| {
                if reason.contains("exceeds maximum") {
                    McpError::PayloadTooLarge {
                        max_bytes: effective_cap,
                        actual_bytes: effective_cap.saturating_add(1),
                    }
                } else {
                    McpError::Protocol(format!("invalid MCP resource blob: {reason}"))
                }
            })?;
            let next_total = total_bytes.saturating_add(bytes.len());
            if next_total > effective_cap {
                return Err(McpError::PayloadTooLarge {
                    max_bytes: effective_cap,
                    actual_bytes: next_total,
                });
            }
            total_bytes = next_total;
            let digest = ContentDigest::sha256_of(&bytes);
            let blob_ref = BlobRef::from_sha256_digest(&digest);
            McpResourcePayload::Blob {
                bytes,
                digest,
                blob_ref,
            }
        } else {
            return Err(McpError::Protocol(format!(
                "MCP resources/read item `{uri}` missing `text` and `blob` fields"
            )));
        };

        contents.push(McpResourceContent {
            uri,
            mime_type,
            payload,
        });
    }

    Ok(McpResourceReadResult {
        contents,
        total_bytes,
    })
}
