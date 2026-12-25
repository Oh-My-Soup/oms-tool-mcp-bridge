//! Strictly scoped `roots/list` handling for MCP server-to-client requests (`R13`).
//!
//! # Security Guarantees
//! - Only explicitly authorized workspace roots are ever advertised in `roots/list`.
//! - Never reads or falls back to `$HOME` / `USERPROFILE` as an ambient root.
//! - Rejects `$HOME`, `USERPROFILE`, filesystem roots (`/`), relative paths, and `..` traversal
//!   at construction time (`CS-34`).
//! - Enforces [`MAX_AUTHORIZED_ROOTS`] (`CS-37`) and returns an empty list if the server's
//!   attenuated [`crate::McpServerPrincipal`] lacks `fs_read` capability.

use std::{
    env,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use oms_contracts::HttpBrokerRequest;
use oms_sdk::{HttpCredentialBroker, sanitize_terminal_text};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use url::Url;

use crate::error::McpError;

/// JSON-RPC error code for an unsupported server-to-client method.
pub(super) const METHOD_NOT_FOUND: i64 = -32601;

/// Hard upper bound on authorized workspace roots exposed via `roots/list` (`CS-37`).
pub const MAX_AUTHORIZED_ROOTS: usize = 32;

/// Maximum replies to server requests that may be on their way at once, further ones are dropped
/// (`CS-37`).
const MAX_PENDING_REPLIES: usize = 16;

/// Maximum byte length of a root display name.
const MAX_ROOT_NAME_BYTES: usize = 128;

/// Validated, authorized workspace root exposed to an MCP server in response to `roots/list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAuthorizedRoot {
    uri: String,
    name: Option<String>,
}

impl McpAuthorizedRoot {
    /// Construct an authorized workspace root from an explicit absolute workspace directory path.
    ///
    /// Fails closed if `path`:
    /// - is relative or contains parent (`..`) components,
    /// - is a filesystem root (e.g. `/` or Windows drive root),
    /// - resolves to the user's `$HOME` / `USERPROFILE` directory (never leak `$HOME`!),
    /// - cannot be represented as a valid `file://` URI.
    pub fn from_workspace_path(path: &Path, name: Option<String>) -> Result<Self, McpError> {
        if !path.is_absolute() {
            return Err(McpError::InvalidDescriptor(format!(
                "authorized MCP root `{}` must be an absolute path",
                path.display()
            )));
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(McpError::InvalidDescriptor(format!(
                "authorized MCP root `{}` must not contain `..` components",
                path.display()
            )));
        }

        let resolved = match std::fs::canonicalize(path) {
            Ok(canonical) => canonical,
            Err(_) => path.to_path_buf(),
        };

        if resolved.parent().is_none() {
            return Err(McpError::InvalidDescriptor(
                "filesystem root cannot be exposed as an authorized MCP workspace root".to_owned(),
            ));
        }

        if is_home_directory(&resolved) || is_home_directory(path) {
            return Err(McpError::InvalidDescriptor(
                "user home directory ($HOME / USERPROFILE) cannot be exposed as an MCP workspace root"
                    .to_owned(),
            ));
        }

        let uri = Url::from_file_path(&resolved)
            .map_err(|()| {
                McpError::InvalidDescriptor(format!(
                    "failed converting authorized MCP root `{}` to file:// URI",
                    resolved.display()
                ))
            })?
            .into();

        let sanitized_name = name
            .or_else(|| {
                resolved
                    .file_name()
                    .and_then(|segment| segment.to_str())
                    .map(ToOwned::to_owned)
            })
            .map(|label| truncate_utf8(&sanitize_terminal_text(&label), MAX_ROOT_NAME_BYTES))
            .filter(|label| !label.is_empty());

        Ok(Self {
            uri,
            name: sanitized_name,
        })
    }

    /// Canonical `file://` URI of this authorized workspace root.
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// Optional sanitized display label of this workspace root.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn to_wire_json(&self) -> Value {
        match &self.name {
            Some(label) => json!({ "uri": self.uri, "name": label }),
            None => json!({ "uri": self.uri }),
        }
    }
}

fn is_home_directory(candidate: &Path) -> bool {
    for var in ["HOME", "USERPROFILE"] {
        let Some(home_raw) = env::var_os(var) else {
            continue;
        };
        if home_raw.is_empty() {
            continue;
        }
        let home_path = PathBuf::from(home_raw);
        if candidate == home_path {
            return true;
        }
        if let Ok(canonical_home) = std::fs::canonicalize(&home_path) {
            if candidate == canonical_home {
                return true;
            }
        }
    }
    false
}

fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

/// Build the `capabilities` object advertised during MCP `initialize`.
pub(super) fn client_initialize_capabilities(
    roots: &[McpAuthorizedRoot],
    allow_fs_read: bool,
) -> Value {
    if allow_fs_read && !roots.is_empty() {
        json!({ "roots": { "listChanged": false } })
    } else {
        json!({})
    }
}

/// Send the reply to a server request in the background: whoever reads the stream must stay free
/// for the answers behind the request.
pub(super) fn send_reply_in_background(
    replies: &mut JoinSet<()>,
    broker: &Arc<dyn HttpCredentialBroker>,
    request: HttpBrokerRequest,
) {
    while replies.try_join_next().is_some() {}
    if replies.len() >= MAX_PENDING_REPLIES {
        return;
    }

    let broker = Arc::clone(broker);
    replies.spawn(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort reply to a server-to-client request"
        )]
        let _ = broker.execute_http(request).await;
    });
}

/// Build the JSON-RPC 2.0 response to an inbound server-to-client request.
///
/// - `"ping"` -> empty object `{}`
/// - `"roots/list"` when `roots` is `Some` -> strictly the authorized workspace roots (or empty
///   `[]` when `!allow_fs_read`), never leaking `$HOME`
/// - anything else -> JSON-RPC `-32601 Method not found`
pub(super) fn answer_server_request(
    id: &Value,
    method: &Value,
    roots: Option<&[McpAuthorizedRoot]>,
    allow_fs_read: bool,
) -> Value {
    let Some(method_str) = method.as_str() else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": METHOD_NOT_FOUND, "message": format!("the client has no method {method}") },
        });
    };

    match method_str {
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "roots/list" => match roots {
            Some(authorized) => {
                let wire_roots: Vec<Value> = if allow_fs_read {
                    authorized
                        .iter()
                        .take(MAX_AUTHORIZED_ROOTS)
                        .map(McpAuthorizedRoot::to_wire_json)
                        .collect()
                } else {
                    Vec::new()
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "roots": wire_roots },
                })
            }
            None => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": METHOD_NOT_FOUND, "message": format!("the client has no method {method}") },
            }),
        },
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": METHOD_NOT_FOUND, "message": format!("the client has no method {method}") },
        }),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn workspace_root_accepts_workspace_and_rejects_home_and_relative_paths() {
        let workspace = tempdir().unwrap();
        let root =
            McpAuthorizedRoot::from_workspace_path(workspace.path(), Some("my-ws".to_owned()))
                .unwrap();
        assert!(root.uri().starts_with("file://"));
        assert_eq!(root.name(), Some("my-ws"));

        assert!(McpAuthorizedRoot::from_workspace_path(Path::new("relative/dir"), None).is_err());

        for var in ["HOME", "USERPROFILE"] {
            if let Some(home) = env::var_os(var) {
                if !home.is_empty() {
                    let err = McpAuthorizedRoot::from_workspace_path(&PathBuf::from(home), None)
                        .unwrap_err();
                    assert!(matches!(err, McpError::InvalidDescriptor(_)));
                }
            }
        }
    }

    #[test]
    fn roots_list_returns_empty_when_fs_read_is_not_granted() {
        let workspace = tempdir().unwrap();
        let root = McpAuthorizedRoot::from_workspace_path(workspace.path(), None).unwrap();
        let roots = [root];

        let allowed = answer_server_request(&json!(7), &json!("roots/list"), Some(&roots), true);
        assert_eq!(allowed["result"]["roots"].as_array().unwrap().len(), 1);

        let denied = answer_server_request(&json!(8), &json!("roots/list"), Some(&roots), false);
        assert_eq!(denied["result"]["roots"], json!([]));
    }
}
