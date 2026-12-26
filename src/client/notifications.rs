//! MCP server notification handling (`notifications/tools/list_changed`, `notifications/progress`)
//! with explicit queue and per-call forwarding bounds (`CS-36`, `CS-37`).

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use oms_sdk::{ProgressReporter, sanitize_terminal_text};
use serde_json::{Value, json};
use tokio::sync::broadcast;

/// Bounded capacity for per-client MCP server notification broadcast channels (`CS-37`).
pub const MAX_NOTIFICATION_QUEUE: usize = 64;

/// Default maximum number of `notifications/progress` frames forwarded per tool call (`CS-37`).
pub const DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL: usize = 256;

/// Hard ceiling on `notifications/progress` frames forwarded per tool call (`CS-37`).
pub const HARD_MAX_PROGRESS_UPDATES_PER_CALL: usize = 1024;

/// Hard maximum byte length for a single sanitized progress message (`CS-37`).
pub const MAX_PROGRESS_MESSAGE_BYTES: usize = 512;

/// How long one progress update may wait for the host. The answer to the call can arrive behind the
/// update, so a host that stalls must not hold it back.
const MAX_PROGRESS_WAIT: Duration = Duration::from_millis(250);

/// JSON-RPC correlation token carried in `_meta.progressToken` and `notifications/progress`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum McpProgressToken {
    Number(u64),
    String(String),
}

impl McpProgressToken {
    pub(super) fn to_json_value(&self) -> Value {
        match self {
            Self::Number(num) => json!(num),
            Self::String(text) => json!(text),
        }
    }

    fn from_json_value(value: &Value) -> Option<Self> {
        if let Some(num) = value.as_u64() {
            return Some(Self::Number(num));
        }
        if let Some(text) = value.as_str() {
            if !text.is_empty() && text.len() <= 256 {
                return Some(Self::String(text.to_owned()));
            }
        }
        None
    }
}

/// Validated, sanitized payload of an MCP `notifications/progress` notification.
#[derive(Debug, Clone, PartialEq)]
pub struct McpProgressNotification {
    pub token: McpProgressToken,
    pub progress: f64,
    pub total: Option<f64>,
    pub message: Option<String>,
}

/// Typed server-initiated MCP notification delivered by
/// [`McpTransportClient::subscribe_notifications`](super::McpTransportClient::subscribe_notifications).
#[derive(Debug, Clone, PartialEq)]
pub enum McpServerNotification {
    /// Server emitted `notifications/tools/list_changed`; bridged catalogs should refresh.
    ToolsListChanged { revision: u64 },
    /// Server emitted `notifications/resources/list_changed`; resource catalogs should refresh.
    ResourcesListChanged { revision: u64 },
    /// Server emitted `notifications/resources/updated` for a specific resource URI.
    ResourceUpdated { uri: String },
    /// Server emitted `notifications/prompts/list_changed`; prompt catalogs should refresh.
    PromptsListChanged { revision: u64 },
    /// Server emitted a valid `notifications/progress` update.
    Progress(McpProgressNotification),
    /// Any other server notification method.
    Other { method: String, params: Value },
}

/// Parse and sanitize an untrusted `notifications/progress` params object fail-closed (`CS-34`).
pub fn parse_progress_notification(params: &Value) -> Option<McpProgressNotification> {
    let obj = params.as_object()?;
    let token = McpProgressToken::from_json_value(obj.get("progressToken")?)?;
    let progress = obj.get("progress").and_then(Value::as_f64)?;
    if !progress.is_finite() || progress < 0.0 {
        return None;
    }
    let total = match obj.get("total") {
        None | Some(Value::Null) => None,
        Some(raw) => {
            let val = raw.as_f64()?;
            if !val.is_finite() || val < 0.0 {
                return None;
            }
            Some(val)
        }
    };
    let message = obj
        .get("message")
        .and_then(Value::as_str)
        .map(|raw| truncate_utf8(&sanitize_terminal_text(raw), MAX_PROGRESS_MESSAGE_BYTES))
        .filter(|sanitized| !sanitized.is_empty());

    Some(McpProgressNotification {
        token,
        progress,
        total,
        message,
    })
}

/// Convert a validated [`McpProgressNotification`] into bounded OMS `ToolProgressUpdate` fields.
///
/// MCP progress tokens are unitless step/fraction counters (not byte offsets), so `bytes_processed`
/// and `total_bytes` are reported as `None` while the original numeric progress is included in the
/// message.
pub(super) fn to_tool_progress_fields(
    notification: &McpProgressNotification,
) -> (String, Option<u64>, Option<u64>) {
    let amount = match notification.total {
        Some(all) => format!("{}/{all}", notification.progress),
        None => format!("{}", notification.progress),
    };
    let formatted = match &notification.message {
        Some(msg) => truncate_utf8(&format!("{msg} ({amount})"), MAX_PROGRESS_MESSAGE_BYTES),
        None => format!("MCP progress {amount}"),
    };
    (formatted, None, None)
}

pub(super) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

/// Attach `_meta.progressToken` to a `tools/call` params object without mutating unrelated fields.
pub(super) fn attach_progress_token(mut params: Value, token: &McpProgressToken) -> Value {
    let Some(obj) = params.as_object_mut() else {
        return params;
    };
    let meta = obj.entry("_meta").or_insert_with(|| json!({}));
    if let Some(meta_obj) = meta.as_object_mut() {
        meta_obj.insert("progressToken".to_owned(), token.to_json_value());
    }
    params
}

/// Per-call bounded bridge forwarding matching `notifications/progress` frames to an OMS
/// [`ProgressReporter`].
pub(super) struct McpProgressBridge {
    token: McpProgressToken,
    reporter: ProgressReporter,
    forwarded: usize,
    max_updates: usize,
}

impl McpProgressBridge {
    pub(super) fn new(
        token: McpProgressToken,
        reporter: ProgressReporter,
        max_updates: usize,
    ) -> Self {
        Self {
            token,
            reporter,
            forwarded: 0,
            max_updates: max_updates.min(HARD_MAX_PROGRESS_UPDATES_PER_CALL),
        }
    }

    pub(super) const fn token(&self) -> &McpProgressToken {
        &self.token
    }

    /// Forward an already-parsed [`McpProgressNotification`] if the per-call budget allows. A host
    /// that does not take it within [`MAX_PROGRESS_WAIT`] gets no more updates of this call.
    pub(super) async fn forward_notification(&mut self, parsed: &McpProgressNotification) {
        if self.forwarded >= self.max_updates {
            return;
        }
        self.forwarded = self.forwarded.saturating_add(1);
        let (message, processed, total) = to_tool_progress_fields(parsed);
        // Best effort: an error of the host must not fail an otherwise healthy call.
        let delivery = self.reporter.emit(message, processed, total);
        if tokio::time::timeout(MAX_PROGRESS_WAIT, delivery)
            .await
            .is_err()
        {
            self.forwarded = self.max_updates;
        }
    }

    /// Forward `params` if `method == "notifications/progress"`, the token matches, and the
    /// per-call forwarding budget has not been exhausted.
    pub(super) async fn handle_notification(&mut self, method: &str, params: &Value) -> bool {
        if method != "notifications/progress" {
            return false;
        }
        let Some(parsed) = parse_progress_notification(params) else {
            return false;
        };
        if parsed.token != self.token {
            return false;
        }
        self.forward_notification(&parsed).await;
        true
    }
}

/// Shared notification hub owned by each MCP transport client.
#[derive(Debug)]
pub(super) struct McpNotificationHub {
    tools_list_revision: AtomicU64,
    resources_list_revision: AtomicU64,
    prompts_list_revision: AtomicU64,
    sender: broadcast::Sender<McpServerNotification>,
}

impl Default for McpNotificationHub {
    fn default() -> Self {
        Self::new()
    }
}

impl McpNotificationHub {
    pub(super) fn new() -> Self {
        let (sender, _) = broadcast::channel(MAX_NOTIFICATION_QUEUE);
        Self {
            tools_list_revision: AtomicU64::new(0),
            resources_list_revision: AtomicU64::new(0),
            prompts_list_revision: AtomicU64::new(0),
            sender,
        }
    }

    pub(super) fn tools_list_revision(&self) -> u64 {
        self.tools_list_revision.load(Ordering::SeqCst)
    }

    pub(super) fn resources_list_revision(&self) -> u64 {
        self.resources_list_revision.load(Ordering::SeqCst)
    }

    pub(super) fn prompts_list_revision(&self) -> u64 {
        self.prompts_list_revision.load(Ordering::SeqCst)
    }

    pub(super) fn subscribe(&self) -> broadcast::Receiver<McpServerNotification> {
        self.sender.subscribe()
    }

    /// Announce that the tools may differ, because a reconnect reached a new server session.
    pub(super) fn announce_new_session(&self) {
        self.emit("notifications/tools/list_changed", Value::Null);
    }

    /// Record and broadcast an inbound server notification.
    pub(super) fn emit(&self, method: &str, params: Value) {
        let event = match method {
            "notifications/tools/list_changed" => {
                let revision = self
                    .tools_list_revision
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                McpServerNotification::ToolsListChanged { revision }
            }
            "notifications/resources/list_changed" => {
                let revision = self
                    .resources_list_revision
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                McpServerNotification::ResourcesListChanged { revision }
            }
            "notifications/resources/updated" => {
                let Some(raw_uri) = params.get("uri").and_then(Value::as_str) else {
                    return;
                };
                let Ok(uri) = crate::resource_uri::normalize_resource_uri(raw_uri) else {
                    return;
                };
                McpServerNotification::ResourceUpdated { uri }
            }
            "notifications/prompts/list_changed" => {
                let revision = self
                    .prompts_list_revision
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                McpServerNotification::PromptsListChanged { revision }
            }
            "notifications/progress" => {
                if let Some(parsed) = parse_progress_notification(&params) {
                    McpServerNotification::Progress(parsed)
                } else {
                    return;
                }
            }
            other => McpServerNotification::Other {
                method: other.to_owned(),
                params,
            },
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "having zero active subscribers is normal for broadcast notifications"
        )]
        let _ = self.sender.send(event);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use oms_contracts::{LogicalCallId, ToolProgressUpdate};
    use oms_sdk::{ProgressSink, SdkError};

    use super::*;

    struct RecordingSink {
        updates: Mutex<Vec<ToolProgressUpdate>>,
    }

    #[async_trait]
    impl ProgressSink for RecordingSink {
        async fn report(
            &self,
            update: ToolProgressUpdate,
            _chunk: Vec<u8>,
        ) -> Result<(), SdkError> {
            self.updates.lock().unwrap().push(update);
            Ok(())
        }
    }

    #[tokio::test]
    async fn progress_bridge_sanitizes_matches_token_and_enforces_bound() {
        let sink = Arc::new(RecordingSink {
            updates: Mutex::new(Vec::new()),
        });
        let reporter = ProgressReporter::new(LogicalCallId::new(11), sink.clone());
        let mut bridge = McpProgressBridge::new(McpProgressToken::Number(42), reporter, 2);

        // Wrong token ignored.
        assert!(
            !bridge
                .handle_notification(
                    "notifications/progress",
                    &json!({ "progressToken": 99, "progress": 1, "total": 5 }),
                )
                .await
        );

        // Negative / non-finite ignored.
        assert!(
            !bridge
                .handle_notification(
                    "notifications/progress",
                    &json!({ "progressToken": 42, "progress": -1 }),
                )
                .await
        );

        // Two valid updates forwarded, third dropped by bound.
        for step in 1..=3 {
            assert!(
                bridge
                    .handle_notification(
                        "notifications/progress",
                        &json!({
                            "progressToken": 42,
                            "progress": step,
                            "total": 3,
                            "message": format!("step\x1b[31m-{step}")
                        }),
                    )
                    .await
            );
        }

        let updates = sink.updates.lock().unwrap();
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].bytes_processed, None);
        assert_eq!(updates[0].total_bytes, None);
        assert!(!updates[0].message.contains('\x1b'));
        assert!(updates[0].message.contains("(1/3)"));
    }

    #[test]
    fn notification_hub_increments_revision_on_tools_list_changed() {
        let hub = McpNotificationHub::new();
        let mut rx = hub.subscribe();
        assert_eq!(hub.tools_list_revision(), 0);

        hub.emit("notifications/tools/list_changed", json!({}));
        assert_eq!(hub.tools_list_revision(), 1);
        assert_eq!(
            rx.try_recv().unwrap(),
            McpServerNotification::ToolsListChanged { revision: 1 }
        );
    }
}
