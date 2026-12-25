//! Shared internal connection state and broker request builders for [`super::LegacySseMcpClient`].

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, PoisonError},
    time::Duration,
};

use oms_contracts::{HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_sdk::HttpCredentialBroker;
use serde_json::{Value, json};
use tokio::task::JoinSet;

use super::pending::PendingEntry;
use crate::{
    client::{
        notifications::{McpNotificationHub, parse_progress_notification},
        protocol::McpClientConfig,
        response::extract_jsonrpc_result,
        roots::{answer_server_request, send_reply_in_background},
        sse_framing::session_id_from_headers,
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
    /// `Mcp-Session-Id` of `active_generation`. Kept here so that a new generation and its session
    /// id appear together.
    pub(super) mcp_session_id: Option<String>,
}

impl LegacySseStreamState {
    /// Where to send a request of `generation`, or `None` if that connection is gone.
    pub(super) fn post_target(&self, generation: u64) -> Option<PostTarget> {
        if self.connected_generation != Some(generation) {
            return None;
        }
        Some(PostTarget {
            endpoint_url: self.post_endpoint_url.clone()?,
            session_id: self.mcp_session_id.clone(),
        })
    }
}

/// Endpoint and session of one connection. They are read together, so that a reconnect in between
/// cannot send the new session id to the old endpoint.
pub(super) struct PostTarget {
    pub(super) endpoint_url: String,
    pub(super) session_id: Option<String>,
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
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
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

    pub(super) fn build_post_request(
        &self,
        target: PostTarget,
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
        if let Some(sid) = target.session_id {
            headers.insert("mcp-session-id".to_owned(), sid);
        }
        self.build_broker_request(
            "POST",
            target.endpoint_url,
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

    /// Store the session id of a response to a request of `sent_generation`.
    pub(super) fn capture_session_id(
        &self,
        headers: &BTreeMap<String, String>,
        sent_generation: u64,
    ) -> Result<(), McpError> {
        let Some(sid) = session_id_from_headers(headers)? else {
            return Ok(());
        };

        let mut state = self.lock_stream_state();
        // A late response must not bring back the session that a reconnect has replaced.
        if state.active_generation == sent_generation {
            state.mcp_session_id = Some(sid);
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

    fn send_reply(&self, generation: u64, reply: &Value, replies: &mut JoinSet<()>) {
        let target = self.lock_stream_state().post_target(generation);
        let Some(Ok(request)) = target.map(|target| self.build_post_request(target, reply)) else {
            return;
        };
        send_reply_in_background(replies, &self.broker, request);
    }

    pub(super) fn dispatch_message(
        &self,
        generation: u64,
        message: &Value,
        replies: &mut JoinSet<()>,
    ) {
        if let Some(method_val) = message.get("method") {
            if let Some(server_id) = message.get("id") {
                let reply = answer_server_request(
                    server_id,
                    method_val,
                    Some(&self.config.authorized_roots),
                    self.principal.granted_caps.flags.fs_read,
                );
                self.send_reply(generation, &reply, replies);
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
                                    drop(progress.tx.try_send(parsed));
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
            let outcome = extract_jsonrpc_result(message);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller may have already timed out or dropped its receiver"
            )]
            let _ = pending.sender.send(outcome);
        }
    }
}
