//! MCP JSON-RPC 2.0 Stdio (confined via `oms-confinement`) & Streamable HTTP (brokered via
//! `HttpCredentialBroker` with `RedirectPolicy::DenyAll`) clients, plus [`McpBridgedTool`]
//! implementing [`oms_sdk::Tool`] (RFC-0001 §4.3, §4.4 Slot 3, §7.7).

use std::{
    collections::BTreeMap,
    ffi::OsStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinedChild, ConfinementPolicy, spawn_confined};
use oms_contracts::{
    ApprovalSeverity, CapabilityEpoch, ContentBlock, HttpBrokerRequest, LeaseEpoch, MountMode,
    PolicyEpoch, RedirectPolicy, SchedulingClass, SecretHandleId, SpeculationClass, ToolDescriptor,
    ToolInvocation, ToolOutput,
};
use oms_sdk::{HttpCredentialBroker, SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout},
    sync::Mutex,
};

use crate::{
    error::McpError,
    scope::{McpServerPrincipal, scoped_tool_name},
};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Default per-request MCP JSON-RPC timeout (10 seconds).
pub const DEFAULT_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default hard cap on a single NDJSON line received from an MCP server (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Configuration for [`StdioMcpClient`] and [`StreamableHttpMcpClient`].
#[derive(Debug, Clone)]
pub struct McpClientConfig {
    pub request_timeout: Duration,
    pub max_line_bytes: usize,
    pub client_name: String,
    pub client_version: String,
}

impl Default for McpClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            client_name: "oms-tool-mcp-bridge".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Discovered MCP server metadata from `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

/// Metadata for a single tool discovered via MCP `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "inputSchema", default = "default_object_schema")]
    pub input_schema: serde_json::Value,
}

fn default_object_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object" })
}

/// Structured result of an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallResult {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub raw_json: serde_json::Value,
}

/// Transport-neutral MCP client interface implemented by [`StdioMcpClient`] and
/// [`StreamableHttpMcpClient`].
#[async_trait]
pub trait McpTransportClient: Send + Sync {
    /// Bound authority principal for this MCP server connection.
    fn principal(&self) -> &Arc<McpServerPrincipal>;

    /// Server metadata negotiated during `initialize`.
    fn server_info(&self) -> &McpServerInfo;

    /// Call MCP `tools/list`.
    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError>;

    /// Call MCP `tools/call`.
    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError>;
}

/// Validate that a [`ConfinementPolicy`] grants zero ambient bridge permissions beyond
/// what the attenuated [`McpServerPrincipal`] holds.
fn validate_zero_ambient_confinement(
    principal: &McpServerPrincipal,
    policy: &ConfinementPolicy,
) -> Result<(), McpError> {
    if policy.authorization_domain_id != principal.auth_domain.as_str() {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason: format!(
                "confinement authorization_domain_id `{}` does not match principal auth_domain `{}`",
                policy.authorization_domain_id, principal.auth_domain
            ),
        });
    }
    if policy.allow_network && !principal.granted_caps.flags.network_connect {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason: "confinement policy enables allow_network without granted network_connect capability".to_owned(),
        });
    }
    if policy.allow_subprocess && !principal.granted_caps.flags.process_spawn {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason: "confinement policy enables allow_subprocess without granted process_spawn capability".to_owned(),
        });
    }
    if !policy.read_write_paths.is_empty() && !principal.granted_caps.flags.fs_write {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason:
                "confinement policy grants read_write_paths without granted fs_write capability"
                    .to_owned(),
        });
    }
    if !policy.read_only_paths.is_empty() && !principal.granted_caps.flags.fs_read {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason: "confinement policy grants read_only_paths without granted fs_read capability"
                .to_owned(),
        });
    }
    Ok(())
}

/// Read a single `\n`-terminated UTF-8 line from `reader`, failing closed with
/// [`McpError::LineTooLong`] if the line exceeds `max_bytes` before a newline is seen.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, McpError> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|error| McpError::Io(format!("failed reading MCP stdout: {error}")))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(pos) = available.iter().position(|&byte| byte == b'\n') {
            let chunk_len = pos + 1;
            if buf.len().saturating_add(chunk_len) > max_bytes {
                reader.consume(chunk_len);
                return Err(McpError::LineTooLong { max_bytes });
            }
            #[expect(
                clippy::indexing_slicing,
                reason = "`pos` was returned by `position` on `available`"
            )]
            buf.extend_from_slice(&available[..pos]);
            reader.consume(chunk_len);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            break;
        }
        let chunk_len = available.len();
        if buf.len().saturating_add(chunk_len) > max_bytes {
            reader.consume(chunk_len);
            return Err(McpError::LineTooLong { max_bytes });
        }
        buf.extend_from_slice(available);
        reader.consume(chunk_len);
    }

    String::from_utf8(buf)
        .map(Some)
        .map_err(|error| McpError::Protocol(format!("MCP server emitted non-UTF-8 line: {error}")))
}

struct StdioTransport {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Confined NDJSON JSON-RPC 2.0 MCP client over stdin/stdout.
///
/// Spawns the child server strictly through [`oms_confinement::spawn_confined`] with
/// zero ambient bridge permissions and attaches the [`ConfinedChild`] to
/// [`McpServerPrincipal`] so parent revocation immediately kills the child process tree.
pub struct StdioMcpClient {
    principal: Arc<McpServerPrincipal>,
    config: McpClientConfig,
    server_info: McpServerInfo,
    child: Arc<Mutex<Option<ConfinedChild>>>,
    pid: u32,
    transport: Mutex<StdioTransport>,
    next_id: AtomicU64,
}

impl StdioMcpClient {
    /// Spawn a confined stdio MCP server via [`oms_confinement::spawn_confined`] and
    /// complete the MCP `initialize` -> `notifications/initialized` handshake.
    pub async fn spawn_confined<I, S>(
        principal: Arc<McpServerPrincipal>,
        policy: ConfinementPolicy,
        args: I,
        config: McpClientConfig,
    ) -> Result<Self, McpError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        principal.check_active()?;
        validate_zero_ambient_confinement(&principal, &policy)?;

        let mut child = spawn_confined(&policy, args)?;
        let pid = child.id().unwrap_or(0);
        let stdin = child.take_stdin().ok_or_else(|| {
            McpError::TransportClosed("confined MCP server missing piped stdin".to_owned())
        })?;
        let stdout = child.take_stdout().ok_or_else(|| {
            McpError::TransportClosed("confined MCP server missing piped stdout".to_owned())
        })?;

        let child_slot = Arc::new(Mutex::new(Some(child)));
        principal.attach_child(Arc::clone(&child_slot)).await?;

        let mut client = Self {
            principal,
            config,
            server_info: McpServerInfo {
                name: String::new(),
                version: String::new(),
                protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            },
            child: child_slot,
            pid,
            transport: Mutex::new(StdioTransport {
                stdin,
                stdout: BufReader::new(stdout),
            }),
            next_id: AtomicU64::new(1),
        };

        let init_result = client.perform_initialize().await;
        match init_result {
            Ok(info) => {
                client.server_info = info;
                Ok(client)
            }
            Err(err) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the initialize error is the one to report"
                )]
                let _ = client.kill_child().await;
                Err(err)
            }
        }
    }

    /// OS PID captured when the confined MCP server was spawned.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Immediately terminate the confined MCP child process tree.
    pub async fn kill_child(&self) -> Result<(), McpError> {
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            child.kill_tree().await.map_err(|error| {
                McpError::Io(format!("failed to kill confined MCP server: {error}"))
            })?;
        }
        Ok(())
    }

    async fn perform_initialize(&self) -> Result<McpServerInfo, McpError> {
        let params = serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": self.config.client_name,
                "version": self.config.client_version,
            }
        });
        let result = self.rpc_request("initialize", params).await?;
        let info = parse_server_info(&result);
        self.rpc_notify("notifications/initialized", serde_json::json!({}))
            .await?;
        Ok(info)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn rpc_notify(&self, method: &str, params: serde_json::Value) -> Result<(), McpError> {
        self.principal.check_active()?;
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload).map_err(|error| {
            McpError::Protocol(format!("failed serializing notification: {error}"))
        })?;
        line.push('\n');

        let mut transport = self.transport.lock().await;
        tokio::time::timeout(self.config.request_timeout, async {
            transport
                .stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|error| McpError::Io(format!("write notification failed: {error}")))?;
            transport
                .stdin
                .flush()
                .await
                .map_err(|error| McpError::Io(format!("flush notification failed: {error}")))
        })
        .await
        .map_err(|_| McpError::Timeout {
            method: method.to_owned(),
            timeout_ms: self.config.request_timeout.as_millis() as u64,
        })??;
        Ok(())
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn rpc_request(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, McpError> {
        self.principal.check_active()?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&request)
            .map_err(|error| McpError::Protocol(format!("failed serializing request: {error}")))?;
        line.push('\n');

        let max_line_bytes = self.config.max_line_bytes;
        let timeout = self.config.request_timeout;

        let mut transport = self.transport.lock().await;
        tokio::time::timeout(timeout, async {
            transport
                .stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|error| McpError::Io(format!("write request failed: {error}")))?;
            transport
                .stdin
                .flush()
                .await
                .map_err(|error| McpError::Io(format!("flush request failed: {error}")))?;

            loop {
                self.principal.check_active()?;
                let Some(raw) = read_bounded_line(&mut transport.stdout, max_line_bytes).await?
                else {
                    return Err(McpError::TransportClosed(format!(
                        "MCP server closed stdout while awaiting `{method}` response"
                    )));
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg: serde_json::Value = serde_json::from_str(trimmed).map_err(|error| {
                    McpError::Protocol(format!("invalid JSON-RPC response from server: {error}"))
                })?;

                // Ignore asynchronous server notifications (no `id` field).
                let Some(resp_id) = msg.get("id") else {
                    continue;
                };
                if resp_id.as_u64() != Some(id) {
                    return Err(McpError::Protocol(format!(
                        "mismatched JSON-RPC response id: expected {id}, got {resp_id}"
                    )));
                }
                return extract_jsonrpc_result(&msg);
            }
        })
        .await
        .map_err(|_| McpError::Timeout {
            method: method.to_owned(),
            timeout_ms: timeout.as_millis() as u64,
        })?
    }
}

#[async_trait]
impl McpTransportClient for StdioMcpClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        let result = self
            .rpc_request("tools/list", serde_json::json!({}))
            .await?;
        parse_tool_list(&result)
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError> {
        let result = self
            .rpc_request(
                "tools/call",
                serde_json::json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;
        Ok(parse_call_result(result))
    }
}

/// Fencing epochs supplied with every [`HttpBrokerRequest`] on [`StreamableHttpMcpClient`].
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

/// Streamable HTTP MCP JSON-RPC 2.0 client routed strictly through
/// [`oms_sdk::HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`] (RFC-0001 §4.3, B5).
pub struct StreamableHttpMcpClient {
    principal: Arc<McpServerPrincipal>,
    endpoint_url: String,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_handle: Option<SecretHandleId>,
    credential_header: Option<String>,
    credential_prefix: Option<String>,
    epochs: HttpBrokerEpochs,
    config: McpClientConfig,
    server_info: McpServerInfo,
    mcp_session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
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
            secret_handle,
            credential_header,
            credential_prefix,
            epochs,
            config,
            server_info: McpServerInfo {
                name: String::new(),
                version: String::new(),
                protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            },
            mcp_session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        };

        let params = serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": client.config.client_name,
                "version": client.config.client_version,
            }
        });
        let init_result = client.post_rpc("initialize", params).await?;
        client.server_info = parse_server_info(&init_result);
        client
            .post_notification("notifications/initialized", serde_json::json!({}))
            .await?;

        Ok(client)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn send_broker_post(&self, payload: &serde_json::Value) -> Result<Vec<u8>, McpError> {
        self.principal.check_active()?;
        let body = serde_json::to_vec(payload).map_err(|error| {
            McpError::Protocol(format!("failed serializing HTTP MCP body: {error}"))
        })?;

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        if let Some(sid) = self.mcp_session_id.lock().await.clone() {
            headers.insert("mcp-session-id".to_owned(), sid);
        }

        let req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: self.endpoint_url.clone(),
            headers,
            body,
            secret_handle: self.secret_handle.clone(),
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            // RFC-0001 §4.3 / B5: NEVER follow redirects blindly with credentials!
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: self.config.request_timeout.as_millis() as u64,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        };

        let resp = self
            .broker
            .execute_http(req)
            .await
            .map_err(|error| McpError::HttpBroker(error.to_string()))?;

        if let Some(sid) = resp
            .headers
            .get("mcp-session-id")
            .or_else(|| resp.headers.get("Mcp-Session-Id"))
        {
            *self.mcp_session_id.lock().await = Some(sid.clone());
        }

        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP HTTP endpoint returned status {}",
                resp.status
            )));
        }
        if resp.body.len() > self.config.max_line_bytes {
            return Err(McpError::LineTooLong {
                max_bytes: self.config.max_line_bytes,
            });
        }
        Ok(resp.body)
    }

    async fn post_notification(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<(), McpError> {
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let _ = self.send_broker_post(&payload).await?;
        Ok(())
    }

    async fn post_rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let bytes = self.send_broker_post(&payload).await?;
        let msg: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
            McpError::Protocol(format!("invalid HTTP JSON-RPC response: {error}"))
        })?;
        if msg.get("id").and_then(serde_json::Value::as_u64) != Some(id) {
            return Err(McpError::Protocol(format!(
                "mismatched HTTP JSON-RPC id for `{method}`"
            )));
        }
        extract_jsonrpc_result(&msg)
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

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        let result = self.post_rpc("tools/list", serde_json::json!({})).await?;
        parse_tool_list(&result)
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError> {
        let result = self
            .post_rpc(
                "tools/call",
                serde_json::json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;
        Ok(parse_call_result(result))
    }
}

/// Slot 3 [`oms_sdk::Tool`] adapter exposing a single dynamically discovered MCP tool
/// (`mcp__<server>__<tool>`) strictly scoped to its [`McpServerPrincipal`].
pub struct McpBridgedTool {
    descriptor: ToolDescriptor,
    remote_tool_name: String,
    principal: Arc<McpServerPrincipal>,
    client: Arc<dyn McpTransportClient>,
}

impl McpBridgedTool {
    /// Construct an [`McpBridgedTool`] from an MCP client and discovered [`McpToolInfo`].
    pub fn new(client: Arc<dyn McpTransportClient>, info: McpToolInfo) -> Result<Self, McpError> {
        let principal = Arc::clone(client.principal());
        principal.check_active()?;
        let qualified = scoped_tool_name(&principal.server_id, &info.name)?;

        let scheduling_class = if principal.granted_caps.flags.fs_write
            || principal.granted_caps.flags.process_spawn
        {
            SchedulingClass::Exec
        } else {
            SchedulingClass::Read
        };
        let approval_severity = if principal.granted_caps.flags.fs_write
            || principal.granted_caps.flags.network_connect
            || principal.granted_caps.flags.process_spawn
        {
            ApprovalSeverity::High
        } else {
            ApprovalSeverity::Medium
        };

        let descriptor = ToolDescriptor {
            tool_id: qualified,
            description: info.description.unwrap_or_else(|| {
                format!(
                    "Bridged MCP tool `{}` from server `{}`",
                    info.name, principal.server_id
                )
            }),
            input_schema_json: info.input_schema,
            scheduling_class,
            conflict_footprint: None,
            approval_severity,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: principal.descriptor_capabilities(),
        };

        Ok(Self {
            descriptor,
            remote_tool_name: info.name,
            principal,
            client,
        })
    }

    /// Name of the underlying remote tool advertised by the MCP server.
    pub fn remote_tool_name(&self) -> &str {
        &self.remote_tool_name
    }

    /// Authority principal governing this bridged tool.
    pub fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }
}

#[async_trait]
impl Tool for McpBridgedTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(format!(
                "MCP tool `{}` cancelled before dispatch",
                self.descriptor.tool_id
            )));
        }

        // Enforce strict per-session scope isolation on every call.
        if invocation.session_id != self.principal.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.principal.session_id,
                actual: invocation.session_id,
            }
            .into());
        }

        // Fail closed immediately if parent authority was revoked!
        self.principal.check_active().map_err(SdkError::from)?;

        ctx.progress
            .emit(
                format!(
                    "calling MCP tool `{}` on server `{}`",
                    self.remote_tool_name, self.principal.server_id
                ),
                None,
                None,
            )
            .await?;

        let result = self
            .client
            .call_tool(&self.remote_tool_name, invocation.arguments_json)
            .await
            .map_err(SdkError::from)?;

        let content_blocks = if result.content.is_empty() {
            vec![ContentBlock::Text {
                text: if result.is_error {
                    "MCP tool returned error without content".to_owned()
                } else {
                    String::new()
                },
            }]
        } else {
            result.content
        };

        Ok(ToolOutput {
            content_blocks,
            details_json: serde_json::json!({
                "server_id": self.principal.server_id,
                "remote_tool": self.remote_tool_name,
                "session_id": self.principal.session_id.as_u64(),
                "raw": result.raw_json,
            }),
            is_error: result.is_error,
            artifacts: Vec::new(),
        })
    }
}

// ============================================================================
// JSON-RPC 2.0 Response Parsing Helpers
// ============================================================================

fn extract_jsonrpc_result(msg: &serde_json::Value) -> Result<serde_json::Value, McpError> {
    if msg.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        return Err(McpError::Protocol(
            "missing or invalid jsonrpc=\"2.0\" header".to_owned(),
        ));
    }
    if let Some(err) = msg.get("error") {
        let code = err
            .get("code")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(-32603);
        let message = err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown JSON-RPC error")
            .to_owned();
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

fn parse_server_info(result: &serde_json::Value) -> McpServerInfo {
    let protocol_version = result
        .get("protocolVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(MCP_PROTOCOL_VERSION)
        .to_owned();
    let info_obj = result.get("serverInfo");
    let name = info_obj
        .and_then(|object| object.get("name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown-mcp-server")
        .to_owned();
    let version = info_obj
        .and_then(|object| object.get("version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("0.0.0")
        .to_owned();
    McpServerInfo {
        name,
        version,
        protocol_version,
    }
}

fn parse_tool_list(result: &serde_json::Value) -> Result<Vec<McpToolInfo>, McpError> {
    let tools_val = result.get("tools").ok_or_else(|| {
        McpError::Protocol("MCP tools/list result missing `tools` array".to_owned())
    })?;
    serde_json::from_value(tools_val.clone())
        .map_err(|error| McpError::Protocol(format!("invalid MCP tools/list entry: {error}")))
}

fn parse_call_result(result: serde_json::Value) -> McpCallResult {
    let is_error = result
        .get("isError")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut content = Vec::new();
    if let Some(items) = result.get("content").and_then(serde_json::Value::as_array) {
        for item in items {
            let kind = item.get("type").and_then(serde_json::Value::as_str);
            match kind {
                Some("text") => {
                    let text = item
                        .get("text")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    content.push(ContentBlock::Text { text });
                }
                _ => {
                    content.push(ContentBlock::Text {
                        text: item.to_string(),
                    });
                }
            }
        }
    }
    McpCallResult {
        content,
        is_error,
        raw_json: result,
    }
}
