//! MCP prompt protocol types (`prompts/list`, `prompts/get`), typed argument validation,
//! CLI/token argument mapping (`prompt-args`), and safe message rendering (`CS-34`, `CS-37`).

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{ContentBlock, MAX_CONTENT_BLOCKS, ToolArtifact};
use oms_provider_support::media::InMemoryImagePayloadResolver;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{protocol::McpMediaPayload, response::map_mcp_content_item};
use crate::error::McpError;

/// Hard maximum prompts retained per MCP server (`CS-37`).
pub const MAX_PROMPTS_PER_SERVER: usize = 1024;

/// Hard maximum arguments accepted on a single `prompts/get` call (`CS-37`).
pub const MAX_PROMPT_ARGUMENTS: usize = 64;

/// Hard maximum byte length of a prompt argument name (`CS-37`).
pub const MAX_PROMPT_ARGUMENT_NAME_BYTES: usize = 128;

/// Hard maximum byte length of a single prompt argument value (`CS-37`).
pub const MAX_PROMPT_ARGUMENT_VALUE_BYTES: usize = 64 * 1024;

/// Hard maximum messages accepted in a single `prompts/get` response (`CS-37`).
pub const MAX_PROMPT_MESSAGES: usize = 256;

/// Argument definition declared on an MCP prompt (`prompts/list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPromptArgument {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub required: bool,
}

/// Prompt descriptor advertised via MCP `prompts/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPromptInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<McpPromptArgument>,
}

/// Role of a rendered message returned by MCP `prompts/get`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpPromptRole {
    User,
    Assistant,
}

impl McpPromptRole {
    /// Canonical lowercase role label (`"user"` or `"assistant"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
        }
    }
}

/// Typed argument value accepted before validating and formatting into MCP `prompts/get`
/// string arguments (`Record<string, string>` per MCP spec).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum McpPromptArgValue {
    String(String),
    Integer(i64),
    Float(f64),
    Bool(bool),
}

impl McpPromptArgValue {
    /// Convert a typed argument value into its validated wire string representation.
    pub fn to_wire_string(&self) -> Result<String, McpError> {
        match self {
            Self::String(text) => Ok(text.clone()),
            Self::Integer(num) => Ok(num.to_string()),
            Self::Float(num) => {
                if !num.is_finite() {
                    return Err(McpError::InvalidDescriptor(
                        "MCP prompt float argument must be finite".to_owned(),
                    ));
                }
                Ok(num.to_string())
            }
            Self::Bool(flag) => Ok(flag.to_string()),
        }
    }
}

/// Rendered message inside an [`McpPromptResult`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpPromptMessage {
    pub role: McpPromptRole,
    pub content: Vec<ContentBlock>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ToolArtifact>,
    #[serde(skip)]
    pub media_payloads: Vec<McpMediaPayload>,
}

impl McpPromptMessage {
    /// Render this prompt message into human-readable text.
    pub fn render_text(&self) -> String {
        let mut lines = Vec::with_capacity(self.content.len());
        for block in &self.content {
            match block {
                ContentBlock::Text { text } => lines.push(text.clone()),
                ContentBlock::ImageRef {
                    blob_ref,
                    media_type,
                } => lines.push(format!("[Image: {media_type} ({})]", blob_ref.as_str())),
                ContentBlock::ArtifactRef {
                    blob_ref,
                    media_type,
                    label,
                } => match label {
                    Some(lbl) => lines.push(format!(
                        "[Artifact: {lbl} ({media_type}, {})]",
                        blob_ref.as_str()
                    )),
                    None => lines.push(format!("[Artifact: {media_type} ({})]", blob_ref.as_str())),
                },
                other => lines.push(format!("[Content: {other:?}]")),
            }
        }
        lines.join("\n")
    }
}

/// Structured result of an MCP `prompts/get` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpPromptResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub messages: Vec<McpPromptMessage>,
    pub raw_json: Value,
}

impl McpPromptResult {
    /// Render all prompt messages into a formatted multi-turn transcript.
    pub fn render_text(&self) -> String {
        if self.messages.is_empty() {
            return String::new();
        }
        let mut sections = Vec::with_capacity(self.messages.len());
        for message in &self.messages {
            let body = message.render_text();
            sections.push(format!("[{}]\n{body}", message.role.as_str()));
        }
        sections.join("\n\n")
    }

    /// Flatten all message content blocks (capped at [`MAX_CONTENT_BLOCKS`]).
    pub fn to_content_blocks(&self) -> Vec<ContentBlock> {
        let mut out = Vec::new();
        for message in &self.messages {
            for block in &message.content {
                if out.len() >= MAX_CONTENT_BLOCKS {
                    return out;
                }
                out.push(block.clone());
            }
        }
        out
    }

    /// Register all validated decoded media payloads from every prompt message into `resolver`.
    pub fn populate_image_resolver(&self, resolver: &mut InMemoryImagePayloadResolver) {
        for message in &self.messages {
            for payload in &message.media_payloads {
                resolver.insert(payload.blob_ref.clone(), payload.bytes.clone());
            }
        }
    }
}

/// Map user tokens into a `prompts/get` argument map (parity with `prompt-args.ts`).
///
/// - `key=value` tokens land under `key` (requiring non-empty `key`).
/// - Remaining positional tokens fill free declared argument slots in declaration order,
///   skipping any argument already set by a `key=value` token.
/// - Extra positional tokens beyond the declared slots are ignored.
pub fn map_prompt_arguments<S: AsRef<str>>(
    declared: &[McpPromptArgument],
    tokens: &[S],
) -> BTreeMap<String, String> {
    let mut named: BTreeMap<String, String> = BTreeMap::new();
    let mut positional: Vec<&str> = Vec::new();

    for raw in tokens {
        let token = raw.as_ref();
        if let Some((key, val)) = token.split_once('=') {
            if !key.is_empty() {
                named.insert(key.to_owned(), val.to_owned());
                continue;
            }
        }
        if !token.is_empty() {
            positional.push(token);
        }
    }

    let mut slot_idx: usize = 0;
    for value in positional {
        while let Some(arg) = declared.get(slot_idx) {
            if named.contains_key(&arg.name) {
                slot_idx = slot_idx.saturating_add(1);
            } else {
                break;
            }
        }
        let Some(arg) = declared.get(slot_idx) else {
            break;
        };
        named.insert(arg.name.clone(), value.to_owned());
        slot_idx = slot_idx.saturating_add(1);
    }

    named
}

/// Validate `raw_args` strictly against a prompt's declared [`McpPromptInfo::arguments`].
///
/// Fails closed if:
/// - total arguments exceed [`MAX_PROMPT_ARGUMENTS`],
/// - any argument name is empty, oversized, or contains control characters,
/// - any argument value exceeds [`MAX_PROMPT_ARGUMENT_VALUE_BYTES`] or contains NUL bytes,
/// - any undeclared argument is supplied,
/// - any declared argument with `required == true` is missing.
pub fn validate_prompt_arguments(
    prompt: &McpPromptInfo,
    raw_args: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, McpError> {
    validate_raw_prompt_argument_bounds(raw_args)?;

    let declared_names: BTreeSet<&str> = prompt
        .arguments
        .iter()
        .map(|arg| arg.name.as_str())
        .collect();

    for key in raw_args.keys() {
        if !declared_names.contains(key.as_str()) {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt `{}` received unknown argument `{key}`",
                prompt.name
            )));
        }
    }

    for decl in &prompt.arguments {
        if decl.required && !raw_args.contains_key(&decl.name) {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt `{}` is missing required argument `{}`",
                prompt.name, decl.name
            )));
        }
    }

    Ok(raw_args.clone())
}

/// Validate typed prompt arguments (`String`, `Integer`, `Float`, `Bool`) against `prompt` and
/// serialize them into canonical MCP string arguments.
pub fn validate_typed_prompt_arguments(
    prompt: &McpPromptInfo,
    raw_args: &BTreeMap<String, McpPromptArgValue>,
) -> Result<BTreeMap<String, String>, McpError> {
    if raw_args.len() > MAX_PROMPT_ARGUMENTS {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP prompt `{}` received {} arguments, exceeding max {MAX_PROMPT_ARGUMENTS}",
            prompt.name,
            raw_args.len()
        )));
    }
    let mut wire_args = BTreeMap::new();
    for (key, value) in raw_args {
        wire_args.insert(key.clone(), value.to_wire_string()?);
    }
    validate_prompt_arguments(prompt, &wire_args)
}

/// Validate raw prompt argument map bounds before sending `prompts/get` over the wire (`CS-37`).
pub(super) fn validate_raw_prompt_argument_bounds(
    args: &BTreeMap<String, String>,
) -> Result<(), McpError> {
    if args.len() > MAX_PROMPT_ARGUMENTS {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP prompts/get received {} arguments, exceeding max {MAX_PROMPT_ARGUMENTS}",
            args.len()
        )));
    }
    for (key, value) in args {
        if key.is_empty() || key.len() > MAX_PROMPT_ARGUMENT_NAME_BYTES {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt argument name must be 1..={MAX_PROMPT_ARGUMENT_NAME_BYTES} bytes"
            )));
        }
        if key.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt argument name `{key}` contains forbidden control characters"
            )));
        }
        if value.len() > MAX_PROMPT_ARGUMENT_VALUE_BYTES {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt argument `{key}` value exceeds max {MAX_PROMPT_ARGUMENT_VALUE_BYTES} bytes"
            )));
        }
        if value.bytes().any(|byte| byte == 0) {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP prompt argument `{key}` value must not contain NUL bytes"
            )));
        }
    }
    Ok(())
}

pub(super) fn parse_prompt_list(result: &Value) -> Result<Vec<McpPromptInfo>, McpError> {
    let list_val = result.get("prompts").ok_or_else(|| {
        McpError::Protocol("MCP prompts/list result missing `prompts` array".to_owned())
    })?;
    serde_json::from_value(list_val.clone())
        .map_err(|err| McpError::Protocol(format!("invalid MCP prompts/list entry: {err}")))
}

/// Parse an MCP `prompts/get` result into typed [`McpPromptMessage`]s with bounded media mapping.
pub(super) fn parse_prompt_result(
    result: Value,
    max_media_bytes: usize,
) -> Result<McpPromptResult, McpError> {
    let description = result
        .get("description")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let raw_messages = result
        .get("messages")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            McpError::Protocol("MCP prompts/get result missing `messages` array".to_owned())
        })?;
    if raw_messages.len() > MAX_PROMPT_MESSAGES {
        return Err(McpError::TooManyItems {
            kind: "prompts/get message".to_owned(),
            max_items: MAX_PROMPT_MESSAGES,
            actual_items: raw_messages.len(),
        });
    }

    let mut messages = Vec::with_capacity(raw_messages.len());
    for raw_msg in raw_messages {
        let obj = raw_msg.as_object().ok_or_else(|| {
            McpError::Protocol("MCP prompts/get message must be a JSON object".to_owned())
        })?;
        let role = match obj.get("role").and_then(Value::as_str) {
            Some("user") => McpPromptRole::User,
            Some("assistant") => McpPromptRole::Assistant,
            other => {
                return Err(McpError::Protocol(format!(
                    "MCP prompts/get message has invalid role `{}`",
                    other.unwrap_or("<missing>")
                )));
            }
        };

        let raw_content = obj.get("content").ok_or_else(|| {
            McpError::Protocol("MCP prompts/get message missing `content`".to_owned())
        })?;

        let mut content = Vec::new();
        let mut artifacts = Vec::new();
        let mut media_payloads = Vec::new();

        match raw_content {
            Value::Object(_) => {
                map_mcp_content_item(
                    raw_content,
                    0,
                    max_media_bytes,
                    &mut content,
                    &mut artifacts,
                    &mut media_payloads,
                );
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if content.len() >= MAX_CONTENT_BLOCKS {
                        break;
                    }
                    map_mcp_content_item(
                        item,
                        idx,
                        max_media_bytes,
                        &mut content,
                        &mut artifacts,
                        &mut media_payloads,
                    );
                }
            }
            _ => {
                return Err(McpError::Protocol(
                    "MCP prompts/get message `content` must be an object or array".to_owned(),
                ));
            }
        }

        messages.push(McpPromptMessage {
            role,
            content,
            artifacts,
            media_payloads,
        });
    }

    Ok(McpPromptResult {
        description,
        messages,
        raw_json: result,
    })
}

#[cfg(test)]
mod tests {
    use oms_provider_support::media::MAX_INLINE_IMAGE_BYTES;
    use serde_json::json;

    use super::*;

    fn sample_prompt() -> McpPromptInfo {
        McpPromptInfo {
            name: "review_code".to_owned(),
            title: Some("Review Code".to_owned()),
            description: Some("Review a file".to_owned()),
            arguments: vec![
                McpPromptArgument {
                    name: "path".to_owned(),
                    description: Some("File path".to_owned()),
                    required: true,
                },
                McpPromptArgument {
                    name: "depth".to_owned(),
                    description: Some("Review depth".to_owned()),
                    required: false,
                },
            ],
        }
    }

    #[test]
    fn prompt_token_mapping_combines_named_and_positional_arguments() {
        let prompt = sample_prompt();
        let mapped =
            map_prompt_arguments(&prompt.arguments, &["depth=deep", "src/lib.rs", "extra"]);
        assert_eq!(mapped.get("path").map(String::as_str), Some("src/lib.rs"));
        assert_eq!(mapped.get("depth").map(String::as_str), Some("deep"));
        assert_eq!(mapped.len(), 2);
    }

    #[test]
    fn prompt_argument_validation_enforces_required_unknown_and_typed_bounds() {
        let prompt = sample_prompt();

        let missing = BTreeMap::from([("depth".to_owned(), "fast".to_owned())]);
        assert!(validate_prompt_arguments(&prompt, &missing).is_err());

        let unknown = BTreeMap::from([
            ("path".to_owned(), "src/lib.rs".to_owned()),
            ("bogus".to_owned(), "1".to_owned()),
        ]);
        assert!(validate_prompt_arguments(&prompt, &unknown).is_err());

        let typed_ok = BTreeMap::from([
            (
                "path".to_owned(),
                McpPromptArgValue::String("src/lib.rs".to_owned()),
            ),
            ("depth".to_owned(), McpPromptArgValue::Integer(3)),
        ]);
        let wire = validate_typed_prompt_arguments(&prompt, &typed_ok).unwrap();
        assert_eq!(wire.get("depth").map(String::as_str), Some("3"));

        let nan_err = BTreeMap::from([
            (
                "path".to_owned(),
                McpPromptArgValue::String("src/lib.rs".to_owned()),
            ),
            ("depth".to_owned(), McpPromptArgValue::Float(f64::NAN)),
        ]);
        assert!(validate_typed_prompt_arguments(&prompt, &nan_err).is_err());
    }

    #[test]
    fn prompt_result_parses_single_and_array_messages_and_renders_transcript() {
        let raw = json!({
            "description": "Code review prompt",
            "messages": [
                {
                    "role": "user",
                    "content": { "type": "text", "text": "Please review src/lib.rs" }
                },
                {
                    "role": "assistant",
                    "content": [
                        { "type": "text", "text": "Reviewing now." },
                        {
                            "type": "resource",
                            "resource": {
                                "uri": "file:///ws/src/lib.rs",
                                "mimeType": "text/x-rust",
                                "text": "pub fn ok() {}"
                            }
                        }
                    ]
                }
            ]
        });

        let parsed = parse_prompt_result(raw, MAX_INLINE_IMAGE_BYTES).unwrap();
        assert_eq!(parsed.description.as_deref(), Some("Code review prompt"));
        assert_eq!(parsed.messages.len(), 2);
        let rendered = parsed.render_text();
        assert!(rendered.contains("[user]\nPlease review src/lib.rs"));
        assert!(rendered.contains("[assistant]\nReviewing now."));
        assert!(rendered.contains("pub fn ok() {}"));
    }
}
