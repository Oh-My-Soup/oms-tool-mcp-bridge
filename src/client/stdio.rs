//! MCP client over the stdin and stdout of a confined server process.

use std::{
    ffi::OsStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_confinement::{
    ConfinedChild, ConfinementPolicy, StdioConfig, StdioMode, spawn_confined_with_stdio,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout},
    sync::Mutex,
};

use super::{
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    response::{extract_jsonrpc_result, list_all_tools, parse_call_result, parse_server_info},
};
use crate::{error::McpError, scope::McpServerPrincipal};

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
    let grants_read = !(policy.read_only_paths.is_empty() && policy.executable_paths.is_empty());
    if grants_read && !principal.granted_caps.flags.fs_read {
        return Err(McpError::InvalidPolicy {
            server_id: principal.server_id.clone(),
            reason: "confinement policy grants read_only_paths or executable_paths without granted fs_read capability"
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

/// Nobody reads the error stream of the server. A pipe would fill up and block it.
const SERVER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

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

        let mut child = spawn_confined_with_stdio(&policy, args, SERVER_STDIO)?;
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
        if let Some(child) = guard.as_mut() {
            child.kill_tree().await.map_err(|error| {
                McpError::Io(format!("failed to kill confined MCP server: {error}"))
            })?;
            *guard = None;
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
                self.principal.check_active().map_err(|error| {
                    McpError::TransportClosed(format!("while awaiting `{method}`: {error}"))
                })?;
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

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        // The principal can outlive this client, so the child must leave the shared slot. If
        // somebody holds the lock, the child is being killed already.
        if let Ok(mut child) = self.child.try_lock() {
            drop(child.take());
        }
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
        list_all_tools(|params| self.rpc_request("tools/list", params)).await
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
