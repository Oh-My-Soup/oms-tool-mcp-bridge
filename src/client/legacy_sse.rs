//! Legacy MCP HTTP+SSE client (2024-11-05 spec: `GET` SSE stream -> `event: endpoint` ->
//! `POST` JSON-RPC messages), routed strictly through [`oms_sdk::HttpCredentialBroker`] with
//! [`RedirectPolicy::DenyAll`], same-origin endpoint verification, bounded SSE framing,
//! bounded auto-reconnect, `roots/list` scoping, and lifecycle notification routing.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{HttpBrokerRequest, RedirectPolicy, SecretHandleId};
use oms_sdk::{HttpBrokerStreamResponse, HttpCredentialBroker, ProgressReporter};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, broadcast, oneshot},
    task::JoinHandle,
};

use super::{
    notifications::{
        McpNotificationHub, McpProgressBridge, McpProgressToken, McpServerNotification,
        attach_progress_token,
    },
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    response::{extract_jsonrpc_result, list_all_tools, parse_call_result, parse_server_info},
    roots::{answer_server_request, client_initialize_capabilities},
    sse_framing::{
        BoundedSseDecoder, find_header_case_insensitive, parse_sse_jsonrpc_messages,
        resolve_same_origin_endpoint,
    },
    streamable_http::HttpBrokerEpochs,
};
use crate::{error::McpError, scope::McpServerPrincipal};

/// Maximum concurrent in-flight JSON-RPC requests tracked per legacy SSE client (`CS-37`).
const MAX_PENDING_REQUESTS: usize = 256;

struct PendingEntry {
    sender: oneshot::Sender<Result<Value, McpError>>,
    progress: Option<McpProgressBridge>,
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
    post_endpoint_url: Mutex<Option<String>>,
    mcp_session_id: Mutex<Option<String>>,
    connected: AtomicBool,
    pending: Mutex<HashMap<u64, PendingEntry>>,
    notifications: Arc<McpNotificationHub>,
}

impl LegacySseShared {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn build_post_request(
        &self,
        endpoint_url: &str,
        payload: &Value,
    ) -> Result<HttpBrokerRequest, McpError> {
        self.principal.check_active()?;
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
        Ok(HttpBrokerRequest {
            method: "POST".to_owned(),
            url: endpoint_url.to_owned(),
            headers,
            body,
            secret_handle: self.secret_handle.clone(),
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: self.config.request_timeout.as_millis() as u64,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        })
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    fn build_get_sse_request(&self) -> Result<HttpBrokerRequest, McpError> {
        self.principal.check_active()?;
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_owned(), "text/event-stream".to_owned());
        Ok(HttpBrokerRequest {
            method: "GET".to_owned(),
            url: self.sse_url.clone(),
            headers,
            body: Vec::new(),
            secret_handle: self.secret_handle.clone(),
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: self.config.request_timeout.as_millis() as u64,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        })
    }

    async fn capture_session_id(&self, headers: &BTreeMap<String, String>) {
        if let Some(sid) = find_header_case_insensitive(headers, "mcp-session-id") {
            if !sid.is_empty() {
                *self.mcp_session_id.lock().await = Some(sid.to_owned());
            }
        }
    }

    async fn fail_all_pending(&self, reason: &str) {
        let mut map = self.pending.lock().await;
        for (_, entry) in map.drain() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "caller may have already timed out or dropped its receiver"
            )]
            let _ = entry
                .sender
                .send(Err(McpError::TransportClosed(reason.to_owned())));
        }
    }

    async fn dispatch_message(&self, message: Value) {
        if let Some(method_val) = message.get("method") {
            if let Some(server_id) = message.get("id") {
                let reply = answer_server_request(
                    server_id,
                    method_val,
                    Some(&self.config.authorized_roots),
                    self.principal.granted_caps.flags.fs_read,
                );
                if let Some(endpoint) = self.post_endpoint_url.lock().await.clone() {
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
                    let mut map = self.pending.lock().await;
                    for entry in map.values_mut() {
                        if let Some(bridge) = entry.progress.as_mut() {
                            if bridge.handle_notification(method_str, &params).await {
                                break;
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
        let entry = self.pending.lock().await.remove(&id);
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

/// Legacy MCP HTTP+SSE JSON-RPC 2.0 client (`event: endpoint` -> `POST`), routed strictly through
/// [`oms_sdk::HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`].
pub struct LegacySseMcpClient {
    shared: Arc<LegacySseShared>,
    server_info: McpServerInfo,
    next_id: AtomicU64,
    reader_task: std::sync::Mutex<Option<JoinHandle<()>>>,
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
            post_endpoint_url: Mutex::new(None),
            mcp_session_id: Mutex::new(None),
            connected: AtomicBool::new(false),
            pending: Mutex::new(HashMap::new()),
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
            reader_task: std::sync::Mutex::new(None),
            reconnect_lock: Mutex::new(()),
            reconnect_count: AtomicU64::new(0),
        };

        client.open_sse_stream_once().await?;
        let info = client.perform_initialize().await?;
        client.server_info = info;
        Ok(client)
    }

    /// Resolved same-origin POST endpoint URL received from the server's `endpoint` SSE event.
    pub async fn endpoint_url(&self) -> Option<String> {
        self.shared.post_endpoint_url.lock().await.clone()
    }

    /// Current tracked `Mcp-Session-Id` header value, if supplied by the server.
    pub async fn session_id(&self) -> Option<String> {
        self.shared.mcp_session_id.lock().await.clone()
    }

    /// Number of successful bounded reconnects performed by this client.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::SeqCst)
    }

    fn set_reader_task(&self, handle: JoinHandle<()>) {
        let mut guard = self
            .reader_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = guard.replace(handle) {
            prev.abort();
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn open_sse_stream_once(&self) -> Result<(), McpError> {
        let req = self.shared.build_get_sse_request()?;
        let resp = self
            .shared
            .broker
            .execute_http_stream(req)
            .await
            .map_err(McpError::HttpRequest)?;
        self.shared.capture_session_id(&resp.headers).await;
        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP legacy SSE GET returned status {}",
                resp.status
            )));
        }

        let (endpoint_tx, endpoint_rx) = oneshot::channel::<Result<String, McpError>>();
        let shared_ref = Arc::clone(&self.shared);
        let handle = tokio::spawn(run_legacy_sse_reader(shared_ref, resp, endpoint_tx));
        self.set_reader_task(handle);

        let timeout = self.shared.config.request_timeout;
        let endpoint_url = tokio::time::timeout(timeout, endpoint_rx)
            .await
            .unwrap_or_else(|_elapsed| {
                Ok(Err(McpError::Timeout {
                    method: "legacy_sse/endpoint".to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                }))
            })
            .map_err(|_| {
                McpError::TransportClosed(
                    "legacy SSE reader terminated before delivering `endpoint` event".to_owned(),
                )
            })??;

        *self.shared.post_endpoint_url.lock().await = Some(endpoint_url);
        self.shared.connected.store(true, Ordering::SeqCst);
        Ok(())
    }

    async fn perform_initialize(&self) -> Result<McpServerInfo, McpError> {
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
        let init_result = self.send_rpc_once("initialize", params, None).await?;
        let info = parse_server_info(&init_result);
        self.send_notification("notifications/initialized", json!({}))
            .await?;
        Ok(info)
    }

    async fn reconnect_with_backoff(&self) -> Result<(), McpError> {
        let _guard = self.reconnect_lock.lock().await;
        self.shared.principal.check_active()?;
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

            self.shared.connected.store(false, Ordering::SeqCst);
            *self.shared.post_endpoint_url.lock().await = None;

            match self.open_sse_stream_once().await {
                Ok(()) => match self.perform_initialize().await {
                    Ok(_info) => {
                        self.reconnect_count.fetch_add(1, Ordering::SeqCst);
                        return Ok(());
                    }
                    Err(err @ McpError::Revoked { .. }) => return Err(err),
                    Err(err) => last_error = err,
                },
                Err(err @ McpError::Revoked { .. }) => return Err(err),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    }

    async fn send_notification(&self, method: &str, params: Value) -> Result<(), McpError> {
        self.shared.principal.check_active()?;
        let endpoint = self
            .shared
            .post_endpoint_url
            .lock()
            .await
            .clone()
            .ok_or_else(|| {
                McpError::TransportClosed("legacy SSE endpoint not connected".to_owned())
            })?;
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let req = self.shared.build_post_request(&endpoint, &payload).await?;
        let resp = self
            .shared
            .broker
            .execute_http(req)
            .await
            .map_err(McpError::HttpRequest)?;
        self.shared.capture_session_id(&resp.headers).await;
        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP legacy SSE notification POST returned status {}",
                resp.status
            )));
        }
        Ok(())
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn send_rpc_once(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
    ) -> Result<Value, McpError> {
        self.shared.principal.check_active()?;
        let endpoint = self
            .shared
            .post_endpoint_url
            .lock()
            .await
            .clone()
            .ok_or_else(|| {
                McpError::TransportClosed("legacy SSE endpoint not connected".to_owned())
            })?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let progress_bridge = progress.map(|reporter| {
            McpProgressBridge::new(
                McpProgressToken::Number(id),
                reporter,
                self.shared.config.max_progress_updates,
            )
        });
        let outgoing_params = match &progress_bridge {
            Some(bridge) => attach_progress_token(params, bridge.token()),
            None => params,
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": outgoing_params,
        });

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.shared.pending.lock().await;
            if pending.len() >= MAX_PENDING_REQUESTS {
                return Err(McpError::Protocol(format!(
                    "legacy SSE pending requests exceeded max {MAX_PENDING_REQUESTS}"
                )));
            }
            pending.insert(
                id,
                PendingEntry {
                    sender: tx,
                    progress: progress_bridge,
                },
            );
        }

        let req = match self.shared.build_post_request(&endpoint, &payload).await {
            Ok(built) => built,
            Err(err) => {
                self.shared.pending.lock().await.remove(&id);
                return Err(err);
            }
        };

        let post_resp = match self.shared.broker.execute_http(req).await {
            Ok(resp) => resp,
            Err(err) => {
                self.shared.pending.lock().await.remove(&id);
                return Err(McpError::HttpRequest(err));
            }
        };
        self.shared.capture_session_id(&post_resp.headers).await;
        if !(200..300).contains(&post_resp.status) {
            self.shared.pending.lock().await.remove(&id);
            return Err(McpError::HttpBroker(format!(
                "MCP legacy SSE POST returned status {}",
                post_resp.status
            )));
        }

        // Hybrid servers may return the JSON-RPC response directly in a 200 OK POST body.
        if post_resp.status == 200 && !post_resp.body.trim_ascii().is_empty() {
            if post_resp.body.len() > self.shared.config.max_line_bytes {
                self.shared.pending.lock().await.remove(&id);
                return Err(McpError::LineTooLong {
                    max_bytes: self.shared.config.max_line_bytes,
                });
            }
            if let Ok(direct_msg) = serde_json::from_slice::<Value>(&post_resp.body) {
                if direct_msg.get("id").and_then(Value::as_u64) == Some(id)
                    && direct_msg.get("method").is_none()
                {
                    self.shared.pending.lock().await.remove(&id);
                    return extract_jsonrpc_result(&direct_msg);
                }
            }
        }

        let timeout = self.shared.config.request_timeout;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_closed)) => Err(McpError::TransportClosed(format!(
                "legacy SSE stream closed while awaiting `{method}` response"
            ))),
            Err(_elapsed) => {
                self.shared.pending.lock().await.remove(&id);
                Err(McpError::Timeout {
                    method: method.to_owned(),
                    timeout_ms: timeout.as_millis() as u64,
                })
            }
        }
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
        if !self.shared.connected.load(Ordering::SeqCst) {
            self.reconnect_with_backoff().await?;
        }

        match self
            .send_rpc_once(method, params.clone(), progress.clone())
            .await
        {
            Ok(val) => Ok(val),
            Err(err @ McpError::TransportClosed(_)) if idempotent => {
                if self.shared.config.reconnect_policy.effective_max_attempts() == 0 {
                    return Err(err);
                }
                self.reconnect_with_backoff().await?;
                self.send_rpc_once(method, params, progress).await
            }
            Err(err) => Err(err),
        }
    }
}

async fn run_legacy_sse_reader(
    shared: Arc<LegacySseShared>,
    mut resp: HttpBrokerStreamResponse,
    endpoint_tx: oneshot::Sender<Result<String, McpError>>,
) {
    let mut endpoint_sender = Some(endpoint_tx);
    let mut decoder = BoundedSseDecoder::new(shared.config.max_line_bytes, None);

    let result: Result<(), McpError> = async {
        while let Some(chunk) = resp
            .chunks
            .recv()
            .await
            .transpose()
            .map_err(McpError::HttpRequest)?
        {
            if shared.principal.is_revoked() {
                return Err(McpError::Revoked {
                    server_id: shared.principal.server_id.clone(),
                    session_id: shared.principal.session_id,
                });
            }
            decoder.push(&chunk)?;
            while let Some(frame) = decoder.next_frame()? {
                handle_legacy_sse_frame(
                    &shared,
                    frame.event.as_deref(),
                    &frame.data,
                    &mut endpoint_sender,
                )
                .await?;
            }
        }
        if let Some(frame) = decoder.finish()? {
            handle_legacy_sse_frame(
                &shared,
                frame.event.as_deref(),
                &frame.data,
                &mut endpoint_sender,
            )
            .await?;
        }
        Ok(())
    }
    .await;

    shared.connected.store(false, Ordering::SeqCst);
    let close_reason = match result {
        Ok(()) => "legacy SSE stream closed".to_owned(),
        Err(err) => {
            if let Some(sender) = endpoint_sender.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "connect caller may have already timed out"
                )]
                let _ = sender.send(Err(err));
                shared
                    .fail_all_pending("legacy SSE connection failed")
                    .await;
                return;
            }
            format!("legacy SSE stream error: {err}")
        }
    };
    if let Some(sender) = endpoint_sender.take() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connect caller may have already timed out"
        )]
        let _ = sender.send(Err(McpError::Protocol(
            "legacy SSE stream ended before receiving `endpoint` event".to_owned(),
        )));
    }
    shared.fail_all_pending(&close_reason).await;
}

async fn handle_legacy_sse_frame(
    shared: &LegacySseShared,
    event_name: Option<&str>,
    data: &str,
    endpoint_sender: &mut Option<oneshot::Sender<Result<String, McpError>>>,
) -> Result<(), McpError> {
    if event_name == Some("endpoint") {
        if let Some(sender) = endpoint_sender.take() {
            let resolved = resolve_same_origin_endpoint(&shared.sse_url, data);
            let is_err = resolved.is_err();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "connect caller may have already timed out"
            )]
            let _ = sender.send(resolved);
            if is_err {
                return Err(McpError::Protocol(
                    "legacy SSE endpoint validation failed".to_owned(),
                ));
            }
        }
        return Ok(());
    }

    let messages = parse_sse_jsonrpc_messages(data)?;
    for msg in messages {
        shared.dispatch_message(msg).await;
    }
    Ok(())
}

impl Drop for LegacySseMcpClient {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.reader_task.try_lock() {
            if let Some(handle) = guard.take() {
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
        self.reconnect_with_backoff().await
    }
}
