//! Legacy MCP HTTP+SSE client (2024-11-05 spec: `GET` SSE stream -> `event: endpoint` ->
//! `POST` JSON-RPC messages), routed strictly through [`oms_sdk::HttpCredentialBroker`] with
//! [`RedirectPolicy::DenyAll`], same-origin endpoint verification, bounded SSE framing,
//! bounded auto-reconnect, `roots/list` scoping, and lifecycle notification routing.

mod pending;
mod reader;

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_sdk::{HttpCredentialBroker, ProgressReporter};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, broadcast, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};

use self::{
    pending::{
        MAX_PENDING_PROGRESS_QUEUE, PendingEntry, PendingGuard, PendingProgressSender,
        ProgressConsumer, await_post_with_progress, await_rpc_response_with_progress,
        compute_deadline, timeout_opt,
    },
    reader::run_legacy_sse_reader,
};
use super::{
    notifications::{
        HARD_MAX_PROGRESS_UPDATES_PER_CALL, McpNotificationHub, McpProgressBridge,
        McpProgressToken, McpServerNotification, attach_progress_token,
        parse_progress_notification,
    },
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    response::{extract_jsonrpc_result, list_all_tools, parse_call_result, parse_server_info},
    roots::{answer_server_request, client_initialize_capabilities},
    sse_framing::session_id_from_headers,
    streamable_http::HttpBrokerEpochs,
};
use crate::{error::McpError, scope::McpServerPrincipal};

/// Maximum concurrent in-flight JSON-RPC requests tracked per legacy SSE client (`CS-37`).
const MAX_PENDING_REQUESTS: usize = 256;

/// Maximum replies to server requests that may be on their way at once, further ones are dropped
/// (`CS-37`).
const MAX_PENDING_REPLIES: usize = 16;

struct LegacySseStreamState {
    /// Monotonically increasing generation assigned to each opened SSE reader task.
    active_generation: u64,
    /// Generation whose reader received `event: endpoint` and has not yet exited.
    connected_generation: Option<u64>,
    /// Highest generation that completed `initialize` -> `notifications/initialized`.
    ready_generation: u64,
    /// Same-origin POST endpoint URL for `connected_generation`.
    post_endpoint_url: Option<String>,
    /// `Mcp-Session-Id` of `active_generation`. Kept here so that a new generation and its session
    /// id appear together.
    mcp_session_id: Option<String>,
}

struct RpcFailure {
    error: McpError,
    generation: u64,
    sent: bool,
}

impl RpcFailure {
    const fn not_sent(error: McpError, generation: u64) -> Self {
        Self {
            error,
            generation,
            sent: false,
        }
    }

    const fn sent(error: McpError, generation: u64) -> Self {
        Self {
            error,
            generation,
            sent: true,
        }
    }
}

struct LegacySseShared {
    principal: Arc<McpServerPrincipal>,
    sse_url: String,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_handle: Option<SecretHandleId>,
    credential_header: Option<String>,
    credential_prefix: Option<String>,
    epochs: HttpBrokerEpochs,
    config: McpClientConfig,
    stream_state: StdMutex<LegacySseStreamState>,
    pending: StdMutex<HashMap<u64, PendingEntry>>,
    notifications: Arc<McpNotificationHub>,
}

impl LegacySseShared {
    fn lock_stream_state(&self) -> StdMutexGuard<'_, LegacySseStreamState> {
        self.stream_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_pending(&self) -> StdMutexGuard<'_, HashMap<u64, PendingEntry>> {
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
        // Never send `0`, which the HTTP broker interprets as its default 30-second timeout.
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        Ok(HttpBrokerRequest {
            method: method.to_owned(),
            url,
            headers,
            body,
            secret_handle: self.secret_handle.clone(),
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

    fn build_post_request(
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
        if let Some(sid) = self.lock_stream_state().mcp_session_id.clone() {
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
    fn build_get_sse_request(&self) -> Result<HttpBrokerRequest, McpError> {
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
    fn capture_session_id(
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

    fn fail_pending_matching(&self, reason: &str, matches: impl Fn(u64) -> bool) {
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

    /// Send the reply to a server request in the background: the reader that calls this must stay
    /// free for the answers behind the request.
    fn send_reply(&self, generation: u64, reply: &Value, replies: &mut JoinSet<()>) {
        let endpoint = {
            let state = self.lock_stream_state();
            state
                .post_endpoint_url
                .clone()
                .filter(|_| state.connected_generation == Some(generation))
        };
        let Some(Ok(request)) = endpoint.map(|endpoint| self.build_post_request(&endpoint, reply))
        else {
            return;
        };

        while replies.try_join_next().is_some() {}
        if replies.len() >= MAX_PENDING_REPLIES {
            return;
        }
        let broker = Arc::clone(&self.broker);
        replies.spawn(async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort reply to server-to-client request over legacy SSE"
            )]
            let _ = broker.execute_http(request).await;
        });
    }

    fn dispatch_message(&self, generation: u64, message: &Value, replies: &mut JoinSet<()>) {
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
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "bounded progress channel full or call finished; drop update per CS-37"
                                    )]
                                    let _ = progress.tx.try_send(parsed);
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

/// Legacy MCP HTTP+SSE JSON-RPC 2.0 client (`event: endpoint` -> `POST`), routed strictly through
/// [`oms_sdk::HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`].
pub struct LegacySseMcpClient {
    shared: Arc<LegacySseShared>,
    server_info: McpServerInfo,
    next_id: AtomicU64,
    reader_task: StdMutex<Option<(u64, JoinHandle<()>)>>,
    reconnect_lock: Mutex<()>,
    reconnect_count: AtomicU64,
}

impl LegacySseMcpClient {
    /// Open a legacy MCP SSE stream at `sse_url` through `broker`, wait for the same-origin
    /// `event: endpoint` frame, and complete `initialize` -> `notifications/initialized`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors StreamableHttpMcpClient::connect constructor signature"
    )]
    pub async fn connect(
        principal: Arc<McpServerPrincipal>,
        sse_url: impl Into<String>,
        broker: Arc<dyn HttpCredentialBroker>,
        secret_handle: Option<SecretHandleId>,
        credential_header: Option<String>,
        credential_prefix: Option<String>,
        epochs: HttpBrokerEpochs,
        config: McpClientConfig,
    ) -> Result<Self, McpError> {
        principal.check_active()?;
        if !principal.granted_caps.flags.network_connect {
            return Err(McpError::AuthorityAmplification {
                server_id: principal.server_id.clone(),
                reason: "LegacySseMcpClient requires granted network_connect capability".to_owned(),
            });
        }

        let shared = Arc::new(LegacySseShared {
            principal,
            sse_url: sse_url.into(),
            broker,
            secret_handle,
            credential_header,
            credential_prefix,
            epochs,
            config,
            stream_state: StdMutex::new(LegacySseStreamState {
                active_generation: 0,
                connected_generation: None,
                ready_generation: 0,
                post_endpoint_url: None,
                mcp_session_id: None,
            }),
            pending: StdMutex::new(HashMap::new()),
            notifications: Arc::new(McpNotificationHub::new()),
        });

        let mut client = Self {
            shared,
            server_info: McpServerInfo {
                name: String::new(),
                version: String::new(),
                protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            },
            next_id: AtomicU64::new(1),
            reader_task: StdMutex::new(None),
            reconnect_lock: Mutex::new(()),
            reconnect_count: AtomicU64::new(0),
        };

        let generation = client.open_sse_stream_once().await?;
        let info = client.perform_initialize(generation).await?;
        client.mark_generation_ready(generation)?;
        client.server_info = info;
        Ok(client)
    }

    /// Resolved same-origin POST endpoint URL received from the server's `endpoint` SSE event.
    pub fn endpoint_url(&self) -> impl std::future::Future<Output = Option<String>> {
        std::future::ready(self.shared.lock_stream_state().post_endpoint_url.clone())
    }

    /// Current tracked `Mcp-Session-Id` header value, if supplied by the server.
    pub fn session_id(&self) -> impl std::future::Future<Output = Option<String>> {
        std::future::ready(self.shared.lock_stream_state().mcp_session_id.clone())
    }

    /// Number of successful bounded reconnects performed by this client.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::SeqCst)
    }

    fn set_reader_task(&self, generation: u64, handle: JoinHandle<()>) {
        let mut guard = self
            .reader_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, prev)) = guard.replace((generation, handle)) {
            prev.abort();
        }
    }

    fn abort_reader_task_for_generation(&self, generation: u64) {
        let mut guard = self
            .reader_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard
            .as_ref()
            .is_some_and(|(gen_id, _)| *gen_id == generation)
        {
            if let Some((_, handle)) = guard.take() {
                handle.abort();
            }
        }
    }

    fn teardown_generation(&self, generation: u64, reason: &str) {
        {
            let mut state = self.shared.lock_stream_state();
            if state.active_generation == generation {
                state.connected_generation = None;
                state.post_endpoint_url = None;
            }
        }
        self.abort_reader_task_for_generation(generation);
        self.shared
            .fail_pending_matching(reason, |entry_gen| entry_gen == generation);
    }

    fn mark_generation_ready(&self, generation: u64) -> Result<(), McpError> {
        let mut state = self.shared.lock_stream_state();
        if state.active_generation == generation && state.connected_generation == Some(generation) {
            state.ready_generation = generation;
            Ok(())
        } else {
            Err(McpError::TransportClosed(
                "legacy SSE stream closed before initialize completed".to_owned(),
            ))
        }
    }

    async fn open_sse_stream_once(&self) -> Result<u64, McpError> {
        let req = self.shared.build_get_sse_request()?;
        let connect_timeout = self.shared.config.request_timeout;
        let resp = timeout_opt(connect_timeout, self.shared.broker.execute_http_stream(req))
            .await
            .map_err(|()| McpError::Timeout {
                method: "legacy_sse/connect".to_owned(),
                timeout_ms: u64::try_from(connect_timeout.as_millis()).unwrap_or(u64::MAX),
            })?
            .map_err(McpError::HttpRequest)?;
        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP legacy SSE GET returned status {}",
                resp.status
            )));
        }
        let session_id = session_id_from_headers(&resp.headers)?;

        let generation = {
            let mut state = self.shared.lock_stream_state();
            let next_gen = state.active_generation.saturating_add(1);
            state.active_generation = next_gen;
            state.connected_generation = None;
            state.post_endpoint_url = None;
            state.mcp_session_id = session_id;
            next_gen
        };
        self.shared
            .fail_pending_matching("legacy SSE stream replaced during reconnect", |entry_gen| {
                entry_gen < generation
            });

        let (endpoint_tx, endpoint_rx) = oneshot::channel::<Result<String, McpError>>();
        let shared_ref = Arc::clone(&self.shared);
        let handle = tokio::spawn(run_legacy_sse_reader(
            shared_ref,
            generation,
            resp,
            endpoint_tx,
        ));
        self.set_reader_task(generation, handle);

        let timeout = self.shared.config.request_timeout;
        let endpoint_result = timeout_opt(timeout, endpoint_rx)
            .await
            .unwrap_or_else(|()| {
                Ok(Err(McpError::Timeout {
                    method: "legacy_sse/endpoint".to_owned(),
                    timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
                }))
            })
            .map_err(|_| {
                McpError::TransportClosed(
                    "legacy SSE reader terminated before delivering `endpoint` event".to_owned(),
                )
            })
            .and_then(|inner| inner);

        if let Err(err) = endpoint_result {
            self.teardown_generation(generation, "legacy SSE endpoint discovery failed");
            return Err(err);
        }

        // Do NOT overwrite `connected_generation` here: `run_legacy_sse_reader` publishes it
        // atomically before sending `endpoint_tx` and clears it on exit. Re-check so an
        // immediate EOF right after `event: endpoint` fails closed instead of stranding state.
        let still_connected = {
            let state = self.shared.lock_stream_state();
            state.active_generation == generation
                && state.connected_generation == Some(generation)
                && state.post_endpoint_url.is_some()
        };
        if !still_connected {
            return Err(McpError::TransportClosed(
                "legacy SSE stream closed immediately after delivering `endpoint` event".to_owned(),
            ));
        }

        Ok(generation)
    }

    async fn perform_initialize(&self, generation: u64) -> Result<McpServerInfo, McpError> {
        let capabilities = client_initialize_capabilities(
            &self.shared.config.authorized_roots,
            self.shared.principal.granted_caps.flags.fs_read,
        );
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": capabilities,
            "clientInfo": {
                "name": self.shared.config.client_name,
                "version": self.shared.config.client_version,
            }
        });
        let init_result = self
            .send_rpc_once("initialize", params, None, Some(generation))
            .await
            .map_err(|failure| failure.error)?;
        let info = parse_server_info(&init_result);
        self.send_notification_for_generation(generation, "notifications/initialized", json!({}))
            .await?;
        Ok(info)
    }

    async fn reconnect_once(&self) -> Result<(), McpError> {
        let generation = self.open_sse_stream_once().await?;
        let init_result = async {
            let _info = self.perform_initialize(generation).await?;
            self.mark_generation_ready(generation)
        }
        .await;
        if let Err(err) = init_result {
            self.teardown_generation(generation, "legacy SSE reconnect initialize failed");
            return Err(err);
        }
        Ok(())
    }

    async fn reconnect_with_backoff(&self, if_stale_gen: Option<u64>) -> Result<(), McpError> {
        let _guard = self.reconnect_lock.lock().await;
        self.shared.principal.check_active()?;

        if let Some(observed_gen) = if_stale_gen {
            let state = self.shared.lock_stream_state();
            if state.ready_generation > observed_gen
                && state.connected_generation == Some(state.ready_generation)
            {
                return Ok(());
            }
        }

        let max_attempts = self.shared.config.reconnect_policy.effective_max_attempts();
        if max_attempts == 0 {
            return Err(McpError::TransportClosed(
                "MCP legacy SSE transport dropped and auto-reconnect is disabled".to_owned(),
            ));
        }

        let mut last_error =
            McpError::TransportClosed("MCP legacy SSE reconnect failed".to_owned());
        for attempt in 1..=max_attempts {
            self.shared.principal.check_active()?;
            let delay = self
                .shared
                .config
                .reconnect_policy
                .delay_for_attempt(attempt);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.shared.principal.check_active()?;

            match self.reconnect_once().await {
                Ok(()) => {
                    self.reconnect_count.fetch_add(1, Ordering::SeqCst);
                    self.shared.notifications.announce_new_session();
                    return Ok(());
                }
                Err(err @ McpError::Revoked { .. }) => return Err(err),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    }

    async fn send_notification_for_generation(
        &self,
        generation: u64,
        method: &str,
        params: Value,
    ) -> Result<(), McpError> {
        self.shared.principal.check_active()?;
        let endpoint = {
            let state = self.shared.lock_stream_state();
            if state.connected_generation == Some(generation) {
                state.post_endpoint_url.clone()
            } else {
                None
            }
        }
        .ok_or_else(|| McpError::TransportClosed("legacy SSE endpoint not connected".to_owned()))?;
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let req = self.shared.build_post_request(&endpoint, &payload)?;
        let resp = self
            .shared
            .broker
            .execute_http(req)
            .await
            .map_err(McpError::HttpRequest)?;
        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP legacy SSE notification POST returned status {}",
                resp.status
            )));
        }
        self.shared.capture_session_id(&resp.headers, generation)
    }

    async fn send_rpc_once(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        init_generation: Option<u64>,
    ) -> Result<Value, RpcFailure> {
        if let Err(error) = self.shared.principal.check_active() {
            let generation = self.shared.lock_stream_state().ready_generation;
            return Err(RpcFailure::not_sent(error, generation));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let max_updates = self
            .shared
            .config
            .max_progress_updates
            .min(HARD_MAX_PROGRESS_UPDATES_PER_CALL);
        let (outgoing_params, pending_progress, mut progress_consumer) = match progress {
            Some(reporter) => {
                let token = McpProgressToken::Number(id);
                let params_with_token = attach_progress_token(params, &token);
                let queue_cap = max_updates.clamp(1, MAX_PENDING_PROGRESS_QUEUE);
                let (prog_tx, prog_rx) = mpsc::channel(queue_cap);
                let bridge = McpProgressBridge::new(token.clone(), reporter, max_updates);
                (
                    params_with_token,
                    Some(PendingProgressSender { token, tx: prog_tx }),
                    Some(ProgressConsumer {
                        bridge,
                        rx: prog_rx,
                    }),
                )
            }
            None => (params, None, None),
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": outgoing_params,
        });

        let (tx, mut rx) = oneshot::channel();
        // Lock ordering: `pending` -> `stream_state` (reader cleanup drops `stream_state` before
        // locking `pending`), eliminating the TOCTOU window between checking connection state and
        // registering the pending oneshot. Both locks are synchronous and never held across await.
        let (generation, endpoint) = {
            let mut pending = self.shared.lock_pending();
            let state = self.shared.lock_stream_state();
            let target_gen = match init_generation {
                Some(explicit_gen) => {
                    (state.connected_generation == Some(explicit_gen)).then_some(explicit_gen)
                }
                None => (state.ready_generation > 0
                    && state.connected_generation == Some(state.ready_generation))
                .then_some(state.ready_generation),
            };
            let (Some(gen_id), Some(endpoint_url)) = (target_gen, state.post_endpoint_url.clone())
            else {
                return Err(RpcFailure::not_sent(
                    McpError::TransportClosed("legacy SSE endpoint not connected".to_owned()),
                    state.ready_generation,
                ));
            };
            if pending.len() >= MAX_PENDING_REQUESTS {
                return Err(RpcFailure::not_sent(
                    McpError::Protocol(format!(
                        "legacy SSE pending requests exceeded max {MAX_PENDING_REQUESTS}"
                    )),
                    gen_id,
                ));
            }
            pending.insert(
                id,
                PendingEntry {
                    generation: gen_id,
                    sender: tx,
                    progress: pending_progress,
                },
            );
            (gen_id, endpoint_url)
        };
        let _pending_guard = PendingGuard {
            shared: &self.shared,
            id,
        };

        let request_timeout = self.shared.config.request_timeout;
        let deadline = compute_deadline(request_timeout);

        let post_fut = async {
            let req = self
                .shared
                .build_post_request(&endpoint, &payload)
                .map_err(|error| RpcFailure::not_sent(error, generation))?;
            let post_resp = self
                .shared
                .broker
                .execute_http(req)
                .await
                .map_err(|err| RpcFailure::sent(McpError::HttpRequest(err), generation))?;
            if !(200..300).contains(&post_resp.status) {
                return Err(RpcFailure::sent(
                    McpError::HttpBroker(format!(
                        "MCP legacy SSE POST returned status {}",
                        post_resp.status
                    )),
                    generation,
                ));
            }
            self.shared
                .capture_session_id(&post_resp.headers, generation)
                .map_err(|error| RpcFailure::sent(error, generation))?;

            // Hybrid servers may return the JSON-RPC response directly in a 200 OK POST body.
            if post_resp.status == 200 && !post_resp.body.trim_ascii().is_empty() {
                if post_resp.body.len() > self.shared.config.max_line_bytes {
                    return Err(RpcFailure::sent(
                        McpError::LineTooLong {
                            max_bytes: self.shared.config.max_line_bytes,
                        },
                        generation,
                    ));
                }
                if let Ok(direct_msg) = serde_json::from_slice::<Value>(&post_resp.body) {
                    if direct_msg.get("id").and_then(Value::as_u64) == Some(id)
                        && direct_msg.get("method").is_none()
                    {
                        let value = extract_jsonrpc_result(&direct_msg)
                            .map_err(|error| RpcFailure::sent(error, generation))?;
                        return Ok(Some(value));
                    }
                }
            }
            Ok(None)
        };

        let post_result =
            await_post_with_progress(post_fut, deadline, &mut progress_consumer).await;

        match post_result {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            Err(failure) => {
                // The answer can arrive over the stream although its POST fails.
                return match rx.try_recv() {
                    Ok(Ok(value)) => Ok(value),
                    Ok(Err(error @ McpError::JsonRpc { .. })) => {
                        Err(RpcFailure::sent(error, generation))
                    }
                    _ => Err(failure),
                };
            }
        }

        await_rpc_response_with_progress(
            method,
            generation,
            request_timeout,
            deadline,
            rx,
            progress_consumer,
        )
        .await
    }

    async fn send_rpc(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        idempotent: bool,
    ) -> Result<Value, McpError> {
        self.shared.principal.check_active()?;
        // If the SSE stream dropped before this request was sent, reconnect first!
        let (is_ready, observed_ready_gen) = {
            let state = self.shared.lock_stream_state();
            let ready = state.ready_generation > 0
                && state.connected_generation == Some(state.ready_generation);
            (ready, state.ready_generation)
        };
        if !is_ready {
            self.reconnect_with_backoff(Some(observed_ready_gen))
                .await?;
        }

        match self
            .send_rpc_once(method, params.clone(), progress.clone(), None)
            .await
        {
            Ok(val) => Ok(val),
            Err(RpcFailure {
                error: err @ McpError::TransportClosed(_),
                generation,
                sent,
            }) if !sent || idempotent => {
                if self.shared.config.reconnect_policy.effective_max_attempts() == 0 {
                    return Err(err);
                }
                self.reconnect_with_backoff(Some(generation)).await?;
                self.send_rpc_once(method, params, progress, None)
                    .await
                    .map_err(|failure| failure.error)
            }
            Err(failure) => Err(failure.error),
        }
    }
}

impl Drop for LegacySseMcpClient {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some((_, handle)) = guard.take() {
                handle.abort();
            }
        }
    }
}

#[async_trait]
impl McpTransportClient for LegacySseMcpClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.shared.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        list_all_tools(|params| self.send_rpc("tools/list", params, None, true)).await
    }

    async fn call_tool(&self, name: &str, arguments: Value) -> Result<McpCallResult, McpError> {
        self.call_tool_with_progress(name, arguments, None).await
    }

    async fn call_tool_with_progress(
        &self,
        name: &str,
        arguments: Value,
        progress: Option<ProgressReporter>,
    ) -> Result<McpCallResult, McpError> {
        let result = self
            .send_rpc(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
                progress,
                false,
            )
            .await?;
        Ok(parse_call_result(
            result,
            self.shared.config.max_media_bytes,
        ))
    }

    fn tools_list_revision(&self) -> u64 {
        self.shared.notifications.tools_list_revision()
    }

    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        Some(self.shared.notifications.subscribe())
    }

    async fn reconnect(&self) -> Result<(), McpError> {
        self.reconnect_with_backoff(None).await
    }
}
