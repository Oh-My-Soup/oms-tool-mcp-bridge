//! MCP client over Streamable HTTP (`application/json` and `text/event-stream` SSE chunks),
//! with every request sent strictly through the credential broker with `RedirectPolicy::DenyAll`,
//! `Mcp-Session-Id` tracking, bounded auto-reconnect, `roots/list` scoping, and lifecycle
//! notification routing.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex as StdMutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, HttpBrokerRequest, LeaseEpoch, PolicyEpoch, RedirectPolicy, SecretHandleId,
};
use oms_provider_support::sse::{MAX_SSE_BODY_BYTES, is_sse_response};
use oms_sdk::{HttpBrokerStreamResponse, HttpCredentialBroker, ProgressReporter};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, broadcast},
    task::JoinSet,
};

use super::{
    methods::{
        get_prompt_rpc, http_status_error, list_all_prompts, list_all_resource_templates,
        list_all_resources, read_resource_rpc, subscribe_resource_rpc,
    },
    notifications::{
        McpNotificationHub, McpProgressBridge, McpProgressToken, McpServerNotification,
        attach_progress_token,
    },
    prompts::{McpPromptInfo, McpPromptResult},
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    resources::{
        McpResourceInfo, McpResourceReadResult, McpResourceTemplateInfo, McpServerCapabilities,
        parse_server_capabilities,
    },
    response::{extract_jsonrpc_result, list_all_tools, parse_call_result, parse_server_info},
    roots::{answer_server_request, client_initialize_capabilities, send_reply_in_background},
    sse_framing::{
        BoundedSseDecoder, parse_sse_jsonrpc_messages, session_id_from_headers,
        validate_protocol_version_header,
    },
};
use crate::{error::McpError, scope::McpServerPrincipal};

/// Fencing epochs supplied with every [`HttpBrokerRequest`] on [`StreamableHttpMcpClient`] and
/// [`LegacySseMcpClient`](super::LegacySseMcpClient).
#[derive(Debug, Clone, Copy)]
pub struct HttpBrokerEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for HttpBrokerEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

struct HttpSessionState {
    session_id: Option<String>,
    protocol_version: Option<String>,
    generation: u64,
}

/// Headers of the exchange in which the server sent a request. The reply repeats them, because the
/// session of the client can be another one by then, or not be set yet during `initialize`.
struct ExchangeSession {
    session_id: Option<String>,
    protocol_version: Option<String>,
}

struct ReinitTrigger {
    observed_generation: u64,
    stale_session_id: Option<String>,
}

/// Streamable HTTP MCP JSON-RPC 2.0 client routed strictly through
/// [`oms_sdk::HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`] (RFC-0001 §4.3, B5).
///
/// Supports both `application/json` and chunked `text/event-stream` SSE responses via the
/// bounded [`oms_provider_support::sse`] decoder, tracks `Mcp-Session-Id` across requests,
/// forwards bounded `notifications/progress` updates, emits `notifications/tools/list_changed`,
/// answers `roots/list` strictly from authorized workspace roots, and performs bounded
/// auto-reconnect on stale sessions (HTTP `404`).
pub struct StreamableHttpMcpClient {
    principal: Arc<McpServerPrincipal>,
    endpoint_url: String,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_handle: Mutex<Option<SecretHandleId>>,
    credential_header: Option<String>,
    credential_prefix: Option<String>,
    epochs: HttpBrokerEpochs,
    config: McpClientConfig,
    server_info: McpServerInfo,
    server_capabilities: McpServerCapabilities,
    session_state: Mutex<HttpSessionState>,
    next_id: AtomicU64,
    notifications: Arc<McpNotificationHub>,
    reconnect_count: AtomicU64,
    reconnect_lock: Mutex<()>,
    /// Replies to server requests that are on their way. Dropping the client ends them.
    replies: StdMutex<JoinSet<()>>,
}

enum PostOutcome {
    Value(Value),
    StaleSession {
        detail: String,
        stale_session_id: Option<String>,
        observed_generation: u64,
    },
    TransientStatus {
        detail: String,
        observed_generation: u64,
    },
    /// The response stream ended without the answer.
    StreamClosed {
        error: McpError,
        observed_generation: u64,
    },
}

impl PostOutcome {
    fn into_result(self) -> Result<Value, McpError> {
        match self {
            Self::Value(value) => Ok(value),
            Self::StaleSession { detail, .. } | Self::TransientStatus { detail, .. } => {
                Err(McpError::HttpBroker(detail))
            }
            Self::StreamClosed { error, .. } => Err(error),
        }
    }
}

impl StreamableHttpMcpClient {
    /// Connect to a remote Streamable HTTP MCP server exclusively via `broker` with
    /// [`RedirectPolicy::DenyAll`] and complete MCP `initialize` -> `notifications/initialized`.
    #[expect(
        clippy::too_many_arguments,
        reason = "public constructor signature that callers depend on"
    )]
    pub async fn connect(
        principal: Arc<McpServerPrincipal>,
        endpoint_url: impl Into<String>,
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
                reason: "StreamableHttpMcpClient requires granted network_connect capability"
                    .to_owned(),
            });
        }

        let mut client = Self {
            principal,
            endpoint_url: endpoint_url.into(),
            broker,
            secret_handle: Mutex::new(secret_handle),
            credential_header,
            credential_prefix,
            epochs,
            config,
            server_info: McpServerInfo {
                name: String::new(),
                version: String::new(),
                protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            },
            server_capabilities: McpServerCapabilities::default(),
            session_state: Mutex::new(HttpSessionState {
                session_id: None,
                protocol_version: None,
                generation: 0,
            }),
            next_id: AtomicU64::new(1),
            notifications: Arc::new(McpNotificationHub::new()),
            reconnect_count: AtomicU64::new(0),
            reconnect_lock: Mutex::new(()),
            replies: StdMutex::new(JoinSet::new()),
        };

        let (info, caps) = client.perform_initialize().await?;
        client.server_info = info;
        client.server_capabilities = caps;
        Ok(client)
    }

    /// Update the opaque [`SecretHandleId`] attached to subsequent brokered requests (e.g. after
    /// OAuth token rotation or step-up reauthorization).
    pub async fn set_secret_handle(&self, handle: Option<SecretHandleId>) {
        *self.secret_handle.lock().await = handle;
    }

    /// Current tracked `Mcp-Session-Id` header value, if assigned by the server.
    pub async fn session_id(&self) -> Option<String> {
        self.session_state.lock().await.session_id.clone()
    }

    /// Number of successful bounded reconnects performed by this client.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::SeqCst)
    }

    async fn perform_initialize(&self) -> Result<(McpServerInfo, McpServerCapabilities), McpError> {
        let capabilities = client_initialize_capabilities(
            &self.config.authorized_roots,
            self.principal.granted_caps.flags.fs_read,
        );
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": capabilities,
            "clientInfo": {
                "name": self.config.client_name,
                "version": self.config.client_version,
            }
        });
        // Keep in-flight initialization headers isolated from shared `session_state` so concurrent
        // callers never observe a half-cleared or half-initialized session during reconnects.
        let mut pending_session: Option<String> = None;
        let init_result = self
            .post_rpc_once(
                "initialize",
                params,
                None,
                Some((&mut pending_session, None)),
            )
            .await?
            .into_result()?;
        let info = parse_server_info(&init_result);
        let server_caps = parse_server_capabilities(&init_result);
        validate_protocol_version_header(&info.protocol_version)?;
        self.post_notification(
            "notifications/initialized",
            json!({}),
            Some((&mut pending_session, Some(info.protocol_version.as_str()))),
        )
        .await?;

        let mut state = self.session_state.lock().await;
        state.session_id = pending_session;
        state.protocol_version = Some(info.protocol_version.clone());
        state.generation = state.generation.saturating_add(1);
        drop(state);
        Ok((info, server_caps))
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn build_post_request(
        &self,
        payload: &Value,
        override_headers: Option<(Option<&str>, Option<&str>)>,
    ) -> Result<(HttpBrokerRequest, Option<String>, u64), McpError> {
        self.principal.check_active()?;
        let body = serde_json::to_vec(payload).map_err(|error| {
            McpError::Protocol(format!("failed serializing HTTP MCP body: {error}"))
        })?;

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert(
            "accept".to_owned(),
            "application/json, text/event-stream".to_owned(),
        );
        let (sent_session, sent_generation, protocol_version) =
            if let Some((sid_override, ver_override)) = override_headers {
                (
                    sid_override.map(ToOwned::to_owned),
                    self.session_state.lock().await.generation,
                    ver_override.map(ToOwned::to_owned),
                )
            } else {
                let state = self.session_state.lock().await;
                (
                    state.session_id.clone(),
                    state.generation,
                    state.protocol_version.clone(),
                )
            };
        if let Some(sid) = &sent_session {
            headers.insert("mcp-session-id".to_owned(), sid.clone());
        }
        if let Some(version) = protocol_version {
            headers.insert("mcp-protocol-version".to_owned(), version);
        }

        let secret_handle = self.secret_handle.lock().await.clone();
        let req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: self.endpoint_url.clone(),
            headers,
            body,
            secret_handle,
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            credential_scope: None,
            // RFC-0001 §4.3 / B5: NEVER follow redirects blindly with credentials!
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: self.config.request_timeout.as_millis() as u64,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        };
        Ok((req, sent_session, sent_generation))
    }

    /// Store the session id of a response to a request of `sent_generation`, in `target_override`
    /// if it is given.
    async fn capture_session_id(
        &self,
        headers: &BTreeMap<String, String>,
        sent_generation: u64,
        target_override: Option<&mut Option<String>>,
    ) -> Result<(), McpError> {
        let Some(sid) = session_id_from_headers(headers)? else {
            return Ok(());
        };
        if let Some(slot) = target_override {
            *slot = Some(sid);
            return Ok(());
        }

        let mut state = self.session_state.lock().await;
        // A late response must not bring back the session that a reconnect has replaced.
        if state.generation == sent_generation {
            state.session_id = Some(sid);
        }
        Ok(())
    }

    async fn post_notification(
        &self,
        method: &str,
        params: Value,
        init_override: Option<(&mut Option<String>, Option<&str>)>,
    ) -> Result<(), McpError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let override_for_req = init_override
            .as_ref()
            .map(|(slot, ver)| (slot.as_deref(), *ver));
        let (req, _, sent_generation) = self.build_post_request(&payload, override_for_req).await?;
        let resp = self
            .broker
            .execute_http_stream(req)
            .await
            .map_err(McpError::HttpRequest)?;
        if !(200..300).contains(&resp.status) {
            return Err(http_status_error(
                resp.status,
                &resp.headers,
                format!("MCP HTTP endpoint returned status {}", resp.status),
            ));
        }
        let session_target = init_override.map(|(slot, _)| slot);
        self.capture_session_id(&resp.headers, sent_generation, session_target)
            .await?;
        Ok(())
    }

    async fn post_server_reply_best_effort(&self, reply: &Value, exchange: &ExchangeSession) {
        let headers = (
            exchange.session_id.as_deref(),
            exchange.protocol_version.as_deref(),
        );
        if let Ok((req, _, _)) = self.build_post_request(reply, Some(headers)).await {
            let mut replies = self.replies.lock().unwrap_or_else(PoisonError::into_inner);
            send_reply_in_background(&mut replies, &self.broker, req);
        }
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn post_rpc_once(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        init_override: Option<(&mut Option<String>, Option<&str>)>,
    ) -> Result<PostOutcome, McpError> {
        let timeout = self.config.request_timeout;
        tokio::time::timeout(
            timeout,
            self.post_rpc_once_inner(method, params, progress, init_override),
        )
        .await
        .unwrap_or_else(|_elapsed| {
            Err(McpError::Timeout {
                method: method.to_owned(),
                timeout_ms: timeout.as_millis() as u64,
            })
        })
    }

    async fn post_rpc_once_inner(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        init_override: Option<(&mut Option<String>, Option<&str>)>,
    ) -> Result<PostOutcome, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut progress_bridge = progress.map(|reporter| {
            McpProgressBridge::new(
                McpProgressToken::Number(id),
                reporter,
                self.config.max_progress_updates,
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
        let override_for_req = init_override
            .as_ref()
            .map(|(slot, ver)| (slot.as_deref(), *ver));
        let (req, sent_session, sent_generation) =
            self.build_post_request(&payload, override_for_req).await?;
        let protocol_version = req.headers.get("mcp-protocol-version").cloned();
        let mut resp = self
            .broker
            .execute_http_stream(req)
            .await
            .map_err(McpError::HttpRequest)?;

        if resp.status == 404 && sent_session.is_some() {
            return Ok(PostOutcome::StaleSession {
                detail: "MCP HTTP endpoint returned status 404 for expired Mcp-Session-Id"
                    .to_owned(),
                stale_session_id: sent_session,
                observed_generation: sent_generation,
            });
        }
        if matches!(resp.status, 502 | 503) {
            return Ok(PostOutcome::TransientStatus {
                detail: format!("MCP HTTP endpoint returned status {}", resp.status),
                observed_generation: sent_generation,
            });
        }
        if !(200..300).contains(&resp.status) {
            return Err(http_status_error(
                resp.status,
                &resp.headers,
                format!("MCP HTTP endpoint returned status {}", resp.status),
            ));
        }

        let session_target = init_override.map(|(slot, _)| slot);
        self.capture_session_id(&resp.headers, sent_generation, session_target)
            .await?;

        let exchange = ExchangeSession {
            session_id: session_id_from_headers(&resp.headers)?.or(sent_session),
            protocol_version,
        };

        // Determine whether the response is SSE vs JSON using `oms_provider_support::sse`.
        let header_says_sse = is_sse_response(&resp.headers, b"{}");
        let header_says_json = !is_sse_response(&resp.headers, b":");

        let (is_sse, first_chunk) = if header_says_sse {
            (true, None)
        } else if header_says_json {
            (false, None)
        } else {
            let chunk = resp
                .chunks
                .recv()
                .await
                .transpose()
                .map_err(McpError::HttpRequest)?;
            let sniff = chunk.as_deref().unwrap_or_default();
            (is_sse_response(&resp.headers, sniff), chunk)
        };

        let result = if is_sse {
            self.read_sse_rpc_response(
                method,
                id,
                resp,
                first_chunk,
                &exchange,
                progress_bridge.as_mut(),
            )
            .await
        } else {
            self.read_json_rpc_response(method, id, resp, first_chunk)
                .await
        };
        match result {
            Ok(value) => Ok(PostOutcome::Value(value)),
            Err(error @ McpError::TransportClosed(_)) => Ok(PostOutcome::StreamClosed {
                error,
                observed_generation: sent_generation,
            }),
            Err(error) => Err(error),
        }
    }

    async fn read_json_rpc_response(
        &self,
        method: &str,
        expected_id: u64,
        mut resp: HttpBrokerStreamResponse,
        first_chunk: Option<Vec<u8>>,
    ) -> Result<Value, McpError> {
        let mut body = Vec::new();
        if let Some(chunk) = first_chunk {
            if chunk.len() > self.config.max_line_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.config.max_line_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }
        while let Some(chunk) = resp
            .chunks
            .recv()
            .await
            .transpose()
            .map_err(McpError::HttpRequest)?
        {
            if body.len().saturating_add(chunk.len()) > self.config.max_line_bytes {
                return Err(McpError::LineTooLong {
                    max_bytes: self.config.max_line_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }

        let msg: Value = serde_json::from_slice(&body).map_err(|error| {
            McpError::Protocol(format!("invalid HTTP JSON-RPC response: {error}"))
        })?;
        if msg.get("id").and_then(Value::as_u64) != Some(expected_id) {
            return Err(McpError::Protocol(format!(
                "mismatched HTTP JSON-RPC id for `{method}`"
            )));
        }
        extract_jsonrpc_result(&msg)
    }

    async fn read_sse_rpc_response(
        &self,
        method: &str,
        expected_id: u64,
        mut resp: HttpBrokerStreamResponse,
        first_chunk: Option<Vec<u8>>,
        exchange: &ExchangeSession,
        mut progress_bridge: Option<&mut McpProgressBridge>,
    ) -> Result<Value, McpError> {
        let mut decoder =
            BoundedSseDecoder::new(self.config.max_line_bytes, Some(MAX_SSE_BODY_BYTES));

        if let Some(chunk) = first_chunk {
            decoder.push(&chunk)?;
            if let Some(result) = self
                .drain_sse_frames(
                    &mut decoder,
                    expected_id,
                    exchange,
                    progress_bridge.as_deref_mut(),
                )
                .await?
            {
                return Ok(result);
            }
        }

        while let Some(chunk) = resp
            .chunks
            .recv()
            .await
            .transpose()
            .map_err(McpError::HttpRequest)?
        {
            self.principal.check_active()?;
            decoder.push(&chunk)?;
            if let Some(result) = self
                .drain_sse_frames(
                    &mut decoder,
                    expected_id,
                    exchange,
                    progress_bridge.as_deref_mut(),
                )
                .await?
            {
                return Ok(result);
            }
        }

        if let Some(frame) = decoder.finish()? {
            if let Some(result) = self
                .process_sse_data(
                    frame.event.as_deref(),
                    &frame.data,
                    expected_id,
                    exchange,
                    progress_bridge,
                )
                .await?
            {
                return Ok(result);
            }
        }

        Err(McpError::TransportClosed(format!(
            "MCP Streamable HTTP SSE stream ended without a response for `{method}` (id={expected_id})"
        )))
    }

    async fn drain_sse_frames(
        &self,
        decoder: &mut BoundedSseDecoder,
        expected_id: u64,
        exchange: &ExchangeSession,
        mut progress_bridge: Option<&mut McpProgressBridge>,
    ) -> Result<Option<Value>, McpError> {
        while let Some(frame) = decoder.next_frame()? {
            if let Some(result) = self
                .process_sse_data(
                    frame.event.as_deref(),
                    &frame.data,
                    expected_id,
                    exchange,
                    progress_bridge.as_deref_mut(),
                )
                .await?
            {
                return Ok(Some(result));
            }
        }
        Ok(None)
    }

    async fn process_sse_data(
        &self,
        event_name: Option<&str>,
        data: &str,
        expected_id: u64,
        exchange: &ExchangeSession,
        mut progress_bridge: Option<&mut McpProgressBridge>,
    ) -> Result<Option<Value>, McpError> {
        if !matches!(event_name, None | Some("message")) {
            return Ok(None);
        }
        let messages = parse_sse_jsonrpc_messages(data)?;
        let mut matched_result = None;
        for msg in messages {
            if let Some(notif_method) = msg.get("method") {
                if let Some(server_id) = msg.get("id") {
                    let reply = answer_server_request(
                        server_id,
                        notif_method,
                        Some(&self.config.authorized_roots),
                        self.principal.granted_caps.flags.fs_read,
                    );
                    self.post_server_reply_best_effort(&reply, exchange).await;
                } else if let Some(method_str) = notif_method.as_str() {
                    let notif_params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                    if let Some(bridge) = progress_bridge.as_deref_mut() {
                        bridge.handle_notification(method_str, &notif_params).await;
                    }
                    self.notifications.emit(method_str, notif_params);
                }
                continue;
            }
            if matched_result.is_none()
                && msg.get("id").and_then(Value::as_u64) == Some(expected_id)
            {
                matched_result = Some(extract_jsonrpc_result(&msg)?);
            }
        }
        Ok(matched_result)
    }

    async fn reinitialize_with_backoff(
        &self,
        trigger: Option<ReinitTrigger>,
    ) -> Result<(), McpError> {
        let _guard = self.reconnect_lock.lock().await;
        self.principal.check_active()?;

        if let Some(ref observed) = trigger {
            let state = self.session_state.lock().await;
            let generation_advanced = state.generation > observed.observed_generation;
            let session_rotated = observed.stale_session_id.is_some()
                && state.session_id.is_some()
                && state.session_id != observed.stale_session_id;
            if generation_advanced || session_rotated {
                return Ok(());
            }
        }

        let max_attempts = self.config.reconnect_policy.effective_max_attempts();
        if max_attempts == 0 {
            return Err(McpError::TransportClosed(
                "MCP Streamable HTTP reconnect is disabled".to_owned(),
            ));
        }

        let mut last_error =
            McpError::TransportClosed("MCP Streamable HTTP reconnect failed".to_owned());
        for attempt in 1..=max_attempts {
            self.principal.check_active()?;
            let delay = self.config.reconnect_policy.delay_for_attempt(attempt);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.principal.check_active()?;

            match self.perform_initialize().await {
                Ok(_info) => {
                    self.reconnect_count.fetch_add(1, Ordering::SeqCst);
                    self.notifications.announce_new_session();
                    return Ok(());
                }
                Err(err @ McpError::Revoked { .. }) => return Err(err),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    }

    async fn post_rpc(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        idempotent: bool,
    ) -> Result<Value, McpError> {
        let outcome = self
            .post_rpc_once(method, params.clone(), progress.clone(), None)
            .await?;
        if self.config.reconnect_policy.effective_max_attempts() == 0 {
            return outcome.into_result();
        }

        let trigger = match &outcome {
            // HTTP 404 with a sent `Mcp-Session-Id` proves the server rejected the stale session
            // before executing the request: re-initialize and retry once!
            PostOutcome::StaleSession {
                stale_session_id,
                observed_generation,
                ..
            } => ReinitTrigger {
                observed_generation: *observed_generation,
                stale_session_id: stale_session_id.clone(),
            },
            PostOutcome::TransientStatus {
                observed_generation,
                ..
            }
            | PostOutcome::StreamClosed {
                observed_generation,
                ..
            } if idempotent => ReinitTrigger {
                observed_generation: *observed_generation,
                stale_session_id: None,
            },
            _ => return outcome.into_result(),
        };
        self.reinitialize_with_backoff(Some(trigger)).await?;
        self.post_rpc_once(method, params, progress, None)
            .await?
            .into_result()
    }
}

#[async_trait]
impl McpTransportClient for StreamableHttpMcpClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    fn server_capabilities(&self) -> McpServerCapabilities {
        self.server_capabilities.clone()
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        list_all_tools(|params| self.post_rpc("tools/list", params, None, true)).await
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
            .post_rpc(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
                progress,
                false,
            )
            .await?;
        Ok(parse_call_result(result, self.config.max_media_bytes))
    }

    async fn list_resources(&self) -> Result<Vec<McpResourceInfo>, McpError> {
        list_all_resources(|params| self.post_rpc("resources/list", params, None, true)).await
    }

    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        list_all_resource_templates(|params| {
            self.post_rpc("resources/templates/list", params, None, true)
        })
        .await
    }

    async fn read_resource(&self, uri: &str) -> Result<McpResourceReadResult, McpError> {
        read_resource_rpc(uri, self.config.max_resource_bytes, |params| {
            self.post_rpc("resources/read", params, None, true)
        })
        .await
    }

    async fn subscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        subscribe_resource_rpc(uri, |params| {
            self.post_rpc("resources/subscribe", params, None, true)
        })
        .await
    }

    async fn unsubscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        subscribe_resource_rpc(uri, |params| {
            self.post_rpc("resources/unsubscribe", params, None, true)
        })
        .await
    }

    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        list_all_prompts(|params| self.post_rpc("prompts/list", params, None, true)).await
    }

    async fn get_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        get_prompt_rpc(name, arguments, self.config.max_media_bytes, |params| {
            self.post_rpc("prompts/get", params, None, true)
        })
        .await
    }

    fn tools_list_revision(&self) -> u64 {
        self.notifications.tools_list_revision()
    }

    fn resources_list_revision(&self) -> u64 {
        self.notifications.resources_list_revision()
    }

    fn prompts_list_revision(&self) -> u64 {
        self.notifications.prompts_list_revision()
    }

    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        Some(self.notifications.subscribe())
    }

    async fn reconnect(&self) -> Result<(), McpError> {
        self.reinitialize_with_backoff(None).await
    }
}
