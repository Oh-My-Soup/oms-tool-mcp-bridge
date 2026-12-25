//! Shared internal connection state and broker request builders for [`super::LegacySseMcpClient`].

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, PoisonError},
    time::Duration,
};

use oms_contracts::{HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_sdk::HttpCredentialBroker;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::pending::PendingEntry;
use crate::{
    client::{
        notifications::{McpNotificationHub, parse_progress_notification},
        protocol::McpClientConfig,
        response::extract_jsonrpc_result,
        roots::answer_server_request,
        sse_framing::{find_header_case_insensitive, validate_mcp_session_id},
        streamable_http::HttpBrokerEpochs,
    },
    error::McpError,
    scope::McpServerPrincipal,
};

pub(super) struct LegacySseStreamState {
    /// Monotonically increasing generation assigned to each opened SSE reader task.
    pub(super) active_generation: u64,
    /// Generation whose reader received `event: endpoint` and has not yet exited.
    pub(super) connected_generation: Option<u64>,
    /// Highest generation that completed `initialize` -> `notifications/initialized`.
    pub(super) ready_generation: u64,
    /// Same-origin POST endpoint URL for `connected_generation`.
    pub(super) post_endpoint_url: Option<String>,
}

pub(super) struct LegacySseShared {
    pub(super) principal: Arc<McpServerPrincipal>,
    pub(super) sse_url: String,
    pub(super) broker: Arc<dyn HttpCredentialBroker>,
    pub(super) secret_handle: StdMutex<Option<SecretHandleId>>,
    pub(super) credential_header: Option<String>,
    pub(super) credential_prefix: Option<String>,
    pub(super) epochs: HttpBrokerEpochs,
    pub(super) config: McpClientConfig,
    pub(super) stream_state: StdMutex<LegacySseStreamState>,
    pub(super) mcp_session_id: Mutex<Option<String>>,
    pub(super) pending: StdMutex<HashMap<u64, PendingEntry>>,
    pub(super) notifications: Arc<McpNotificationHub>,
}

impl LegacySseShared {
    pub(super) fn lock_stream_state(&self) -> StdMutexGuard<'_, LegacySseStreamState> {
        self.stream_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn lock_pending(&self) -> StdMutexGuard<'_, HashMap<u64, PendingEntry>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    fn build_broker_request(
        &self,
        method: &str,
        url: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<HttpBrokerRequest, McpError> {
        self.principal.check_active()?;
        let secret_handle = self
            .secret_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // Never send `0`, which the HTTP broker interprets as its default 30-second timeout.
        let timeout_ms = (timeout.as_millis() as u64).max(1);
        Ok(HttpBrokerRequest {
            method: method.to_owned(),
            url,
            headers,
            body,
            secret_handle,
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        })
    }

    pub(super) async fn build_post_request(
        &self,
        endpoint_url: &str,
        payload: &Value,
    ) -> Result<HttpBrokerRequest, McpError> {
        let body = serde_json::to_vec(payload).map_err(|error| {
            McpError::Protocol(format!("failed serializing legacy SSE POST body: {error}"))
        })?;
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert(
            "accept".to_owned(),
            "application/json, text/event-stream".to_owned(),
        );
        if let Some(sid) = self.mcp_session_id.lock().await.clone() {
            headers.insert("mcp-session-id".to_owned(), sid);
        }
        self.build_broker_request(
            "POST",
            endpoint_url.to_owned(),
            headers,
            body,
            self.config.request_timeout,
        )
    }

    /// Build the long-lived SSE GET request using `sse_stream_idle_timeout` instead of the shorter
    /// per-call `request_timeout`. If the broker later ends the stream at its response-byte cap,
    /// the reader tears down the generation and subsequent calls reconnect automatically.
    pub(super) fn build_get_sse_request(&self) -> Result<HttpBrokerRequest, McpError> {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), "text/event-stream".to_owned());
        self.build_broker_request(
            "GET",
            self.sse_url.clone(),
            headers,
            Vec::new(),
            self.config.sse_stream_idle_timeout,
        )
    }

    pub(super) async fn replace_session_id(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), McpError> {
        let next_sid = match find_header_case_insensitive(headers, "mcp-session-id") {
            Some(sid) if !sid.is_empty() => {
                validate_mcp_session_id(sid)?;
                Some(sid.to_owned())
            }
            _ => None,
        };
        *self.mcp_session_id.lock().await = next_sid;
        Ok(())
    }

    pub(super) async fn capture_session_id(
        &self,
        headers: &BTreeMap<String, String>,
    ) -> Result<(), McpError> {
        if let Some(sid) = find_header_case_insensitive(headers, "mcp-session-id") {
            if !sid.is_empty() {
                validate_mcp_session_id(sid)?;
                *self.mcp_session_id.lock().await = Some(sid.to_owned());
            }
        }
        Ok(())
    }

    pub(super) fn fail_pending_matching(&self, reason: &str, matches: impl Fn(u64) -> bool) {
        let removed: Vec<PendingEntry> = {
            let mut map = self.lock_pending();
            let stale_ids: Vec<u64> = map
                .iter()
                .filter(|(_, entry)| matches(entry.generation))
                .map(|(&id, _)| id)
                .collect();
            stale_ids
                .into_iter()
                .filter_map(|id| map.remove(&id))
                .collect()
        };
        for entry in removed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller may have already timed out or dropped its receiver"
            )]
            let _ = entry
                .sender
                .send(Err(McpError::TransportClosed(reason.to_owned())));
        }
    }

    pub(super) async fn dispatch_message(&self, generation: u64, message: Value) {
        if let Some(method_val) = message.get("method") {
            if let Some(server_id) = message.get("id") {
                let reply = answer_server_request(
                    server_id,
                    method_val,
                    Some(&self.config.authorized_roots),
                    self.principal.granted_caps.flags.fs_read,
                );
                let endpoint = {
                    let state = self.lock_stream_state();
                    if state.connected_generation == Some(generation) {
                        state.post_endpoint_url.clone()
                    } else {
                        None
                    }
                };
                if let Some(endpoint) = endpoint {
                    if let Ok(req) = self.build_post_request(&endpoint, &reply).await {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort reply to server-to-client request over legacy SSE"
                        )]
                        let _ = self.broker.execute_http(req).await;
                    }
                }
                return;
            }
            if let Some(method_str) = method_val.as_str() {
                let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
                if method_str == "notifications/progress" {
                    if let Some(parsed) = parse_progress_notification(&params) {
                        let map = self.lock_pending();
                        for entry in map.values() {
                            if entry.generation != generation {
                                continue;
                            }
                            if let Some(progress) = &entry.progress {
                                if progress.token == parsed.token {
                                    // Non-blocking enqueue so a slow host progress sink can never
                                    // stall the SSE reader or block sibling RPC calls (`CS-37`).
                                    if progress.tx.try_send(parsed).is_err() {
                                        // Bounded channel full or call already finished; drop per CS-37.
                                    }
                                    break;
                                }
                            }
                        }
                    }
                }
                self.notifications.emit(method_str, params);
            }
            return;
        }

        let Some(id) = message.get("id").and_then(Value::as_u64) else {
            return;
        };
        let entry = {
            let mut map = self.lock_pending();
            if map
                .get(&id)
                .is_some_and(|pending| pending.generation == generation)
            {
                map.remove(&id)
            } else {
                None
            }
        };
        if let Some(pending) = entry {
            let outcome = extract_jsonrpc_result(&message);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller may have already timed out or dropped its receiver"
            )]
            let _ = pending.sender.send(outcome);
        }
    }
}
