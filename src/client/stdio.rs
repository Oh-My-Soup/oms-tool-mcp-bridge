//! MCP client over the stdin and stdout of a confined server process, with bounded
//! auto-reconnect, `roots/list` scoping, and lifecycle notification routing.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    sync::{
        Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_confinement::{
    ChildSlot, ConfinementPolicy, StdioConfig, StdioMode, spawn_confined_with_stdio,
};
use oms_sdk::ProgressReporter;
use serde_json::Value;
use tokio::{
    process::{ChildStdin, ChildStdout},
    sync::{Mutex, broadcast},
};

use super::{
    json_rpc_pipe::{JsonRpcPipe, PipeRequestError},
    methods::{
        get_prompt_rpc, list_all_prompts, list_all_resource_templates, list_all_resources,
        read_resource_rpc, subscribe_resource_rpc,
    },
    notifications::{McpNotificationHub, McpServerNotification},
    prompts::{McpPromptInfo, McpPromptResult},
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    resources::{
        McpResourceInfo, McpResourceReadResult, McpResourceTemplateInfo, McpServerCapabilities,
        parse_server_capabilities,
    },
    response::{list_all_tools, parse_call_result, parse_server_info},
    roots::client_initialize_capabilities,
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

/// Nobody reads the error stream of the server. A pipe would fill up and block it.
const SERVER_STDIO: StdioConfig = StdioConfig::Custom {
    stdin: StdioMode::Piped,
    stdout: StdioMode::Piped,
    stderr: StdioMode::Null,
};

type StdioPipe = JsonRpcPipe<ChildStdin, ChildStdout>;

/// A server process that no client owns yet. Dropping it ends the process, also if the caller
/// cancels the start: the principal shares the slot and would keep the process running.
struct StartingChild {
    slot: ChildSlot,
    is_started: bool,
}

impl StartingChild {
    fn into_started(mut self) -> ChildSlot {
        self.is_started = true;
        Arc::clone(&self.slot)
    }
}

impl Drop for StartingChild {
    fn drop(&mut self) {
        if !self.is_started {
            end_child(&self.slot);
        }
    }
}

/// End the process by taking it out of the shared slot. If somebody holds the lock, the process is
/// being killed already.
fn end_child(slot: &ChildSlot) {
    if let Ok(mut child) = slot.try_lock() {
        drop(child.take());
    }
}

/// Confined NDJSON JSON-RPC 2.0 MCP client over stdin/stdout.
///
/// Spawns the child server strictly through [`oms_confinement::spawn_confined_with_stdio`] with
/// zero ambient bridge permissions and attaches the child to [`McpServerPrincipal`] so parent
/// revocation immediately kills the child process tree.
pub struct StdioMcpClient {
    principal: Arc<McpServerPrincipal>,
    policy: ConfinementPolicy,
    args: Vec<OsString>,
    config: McpClientConfig,
    server_info: McpServerInfo,
    server_capabilities: McpServerCapabilities,
    /// Current confined child handle slot (protected by `StdMutex` so `Drop` can detach cleanly).
    child: StdMutex<ChildSlot>,
    pid: AtomicU32,
    pipe: Mutex<StdioPipe>,
    notifications: Arc<McpNotificationHub>,
    disconnected: AtomicBool,
    explicitly_killed: AtomicBool,
    reconnect_count: AtomicU64,
}

impl StdioMcpClient {
    /// Spawn a confined stdio MCP server via [`oms_confinement::spawn_confined_with_stdio`] and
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
        let args_owned: Vec<OsString> = args
            .into_iter()
            .map(|item| item.as_ref().to_os_string())
            .collect();
        let notifications = Arc::new(McpNotificationHub::new());

        let (child, pid, mut pipe) = spawn_child_and_pipe(
            &principal,
            &policy,
            &args_owned,
            &config,
            Arc::clone(&notifications),
        )
        .await?;

        let (server_info, server_capabilities) =
            initialize_pipe(&principal, &config, &mut pipe).await?;

        Ok(Self {
            principal,
            policy,
            args: args_owned,
            config,
            server_info,
            server_capabilities,
            child: StdMutex::new(child.into_started()),
            pid: AtomicU32::new(pid),
            pipe: Mutex::new(pipe),
            notifications,
            disconnected: AtomicBool::new(false),
            explicitly_killed: AtomicBool::new(false),
            reconnect_count: AtomicU64::new(0),
        })
    }

    /// OS PID captured when the current confined MCP server process was spawned.
    pub fn pid(&self) -> u32 {
        self.pid.load(Ordering::SeqCst)
    }

    /// Number of successful bounded reconnects performed by this client.
    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::SeqCst)
    }

    /// Immediately terminate the confined MCP child process tree and disable auto-reconnect.
    pub async fn kill_child(&self) -> Result<(), McpError> {
        let slot = {
            let current = self.lock_child();
            // Under the lock, so that a reconnect either sees this or has installed its child.
            self.explicitly_killed.store(true, Ordering::SeqCst);
            self.disconnected.store(true, Ordering::SeqCst);
            Arc::clone(&current)
        };
        let mut guard = slot.lock().await;
        if let Some(child) = guard.as_mut() {
            child.kill_tree().await.map_err(|error| {
                McpError::Io(format!("failed to kill confined MCP server: {error}"))
            })?;
            *guard = None;
        }
        Ok(())
    }

    fn lock_child(&self) -> StdMutexGuard<'_, ChildSlot> {
        self.child.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make `next` the server of this client and return the one before it. Fails, and ends `next`,
    /// if [`Self::kill_child`] was called while it started.
    fn install_child(&self, next: StartingChild) -> Result<ChildSlot, McpError> {
        let mut current = self.lock_child();
        self.check_not_killed()?;
        self.disconnected.store(false, Ordering::SeqCst);
        Ok(std::mem::replace(&mut *current, next.into_started()))
    }

    fn check_not_killed(&self) -> Result<(), McpError> {
        if self.explicitly_killed.load(Ordering::SeqCst) {
            return Err(McpError::TransportClosed(
                "MCP server was stopped on request".to_owned(),
            ));
        }
        Ok(())
    }

    async fn is_child_exited(&self) -> bool {
        let slot = Arc::clone(&self.lock_child());
        let mut guard = slot.lock().await;
        match guard.as_mut() {
            None => true,
            Some(child) => {
                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    return true;
                }
                // On Unix (notably macOS XNU), a child entering `SZOMB` / teardown can report
                // `!process_is_running(pid)` slightly before `waitpid(WNOHANG)` observes exit.
                // Because `child` has not been reaped yet, the kernel cannot reuse `pid`.
                #[cfg(unix)]
                {
                    let pid = self.pid();
                    if pid > 0 && !oms_confinement::process_is_running(pid) {
                        return true;
                    }
                }
                false
            }
        }
    }

    async fn reconnect_pipe(&self, pipe_guard: &mut StdioPipe) -> Result<(), McpError> {
        self.principal.check_active()?;
        let max_attempts = self.config.reconnect_policy.effective_max_attempts();
        if max_attempts == 0 {
            return Err(McpError::TransportClosed(
                "MCP stdio transport dropped and auto-reconnect is disabled".to_owned(),
            ));
        }

        let mut last_error = McpError::TransportClosed("MCP stdio reconnect failed".to_owned());
        for attempt in 1..=max_attempts {
            self.principal.check_active()?;
            let delay = self.config.reconnect_policy.delay_for_attempt(attempt);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.principal.check_active()?;
            self.check_not_killed()?;

            match self.respawn_locked(pipe_guard).await {
                Ok(()) => return Ok(()),
                Err(
                    err @ (McpError::Revoked { .. }
                    | McpError::InvalidPolicy { .. }
                    | McpError::AuthorityAmplification { .. }
                    | McpError::DelegationDenied { .. }),
                ) => return Err(err),
                Err(err) => {
                    self.check_not_killed()?;
                    last_error = err;
                }
            }
        }
        Err(last_error)
    }

    async fn respawn_locked(&self, pipe_guard: &mut StdioPipe) -> Result<(), McpError> {
        self.principal.check_active()?;
        let (new_child, new_pid, mut new_pipe) = spawn_child_and_pipe(
            &self.principal,
            &self.policy,
            &self.args,
            &self.config,
            Arc::clone(&self.notifications),
        )
        .await?;

        initialize_pipe(&self.principal, &self.config, &mut new_pipe).await?;

        let old_slot = self.install_child(new_child)?;
        *pipe_guard = new_pipe;
        self.pid.store(new_pid, Ordering::SeqCst);
        kill_child_slot(&old_slot).await;
        self.reconnect_count.fetch_add(1, Ordering::SeqCst);
        self.notifications.announce_new_session();
        Ok(())
    }

    async fn rpc_request(
        &self,
        method: &str,
        params: Value,
        progress: Option<ProgressReporter>,
        idempotent: bool,
    ) -> Result<Value, McpError> {
        let mut pipe = self.pipe.lock().await;
        self.principal.check_active()?;

        // Detect an already-dropped child BEFORE dispatching so non-execution is guaranteed.
        if !self.explicitly_killed.load(Ordering::SeqCst)
            && (self.disconnected.load(Ordering::SeqCst)
                || pipe.is_broken()
                || self.is_child_exited().await)
        {
            self.reconnect_pipe(&mut pipe).await?;
        }

        let first = run_pipe_request(
            &self.principal,
            &self.config,
            &mut pipe,
            method,
            params.clone(),
            progress.clone(),
        )
        .await;

        match first {
            Ok(value) => Ok(value),
            Err(PipeRequestError::NotSent(err)) => {
                self.disconnected.store(true, Ordering::SeqCst);
                if self.explicitly_killed.load(Ordering::SeqCst)
                    || self.config.reconnect_policy.effective_max_attempts() == 0
                {
                    return Err(err);
                }
                self.reconnect_pipe(&mut pipe).await?;
                run_pipe_request(
                    &self.principal,
                    &self.config,
                    &mut pipe,
                    method,
                    params,
                    progress,
                )
                .await
                .map_err(PipeRequestError::into_mcp_error)
            }
            Err(PipeRequestError::AfterSend(err)) => {
                let transport_dropped =
                    matches!(err, McpError::TransportClosed(_) | McpError::Io(_));
                if transport_dropped {
                    self.disconnected.store(true, Ordering::SeqCst);
                }
                // Only idempotent reads (like `tools/list`) retry after mid-flight disconnect;
                // non-idempotent `tools/call` preserves RFC-0001 `OutcomeUnknown` semantics!
                if idempotent
                    && transport_dropped
                    && !self.explicitly_killed.load(Ordering::SeqCst)
                    && self.config.reconnect_policy.effective_max_attempts() > 0
                {
                    self.reconnect_pipe(&mut pipe).await?;
                    return run_pipe_request(
                        &self.principal,
                        &self.config,
                        &mut pipe,
                        method,
                        params,
                        progress,
                    )
                    .await
                    .map_err(PipeRequestError::into_mcp_error);
                }
                Err(err)
            }
        }
    }
}

async fn spawn_child_and_pipe(
    principal: &Arc<McpServerPrincipal>,
    policy: &ConfinementPolicy,
    args: &[OsString],
    config: &McpClientConfig,
    notifications: Arc<McpNotificationHub>,
) -> Result<(StartingChild, u32, StdioPipe), McpError> {
    principal.check_active()?;
    validate_zero_ambient_confinement(principal, policy)?;

    let mut child = spawn_confined_with_stdio(policy, args, SERVER_STDIO)?;
    let pid = child.id().unwrap_or(0);
    let stdin = child.take_stdin().ok_or_else(|| {
        McpError::TransportClosed("confined MCP server missing piped stdin".to_owned())
    })?;
    let stdout = child.take_stdout().ok_or_else(|| {
        McpError::TransportClosed("confined MCP server missing piped stdout".to_owned())
    })?;

    let child = StartingChild {
        slot: Arc::new(Mutex::new(Some(child))),
        is_started: false,
    };
    principal.attach_child(Arc::clone(&child.slot)).await?;

    let pipe = JsonRpcPipe::with_options(
        stdin,
        stdout,
        config.max_line_bytes,
        config.authorized_roots.clone(),
        principal.granted_caps.flags.fs_read,
        notifications,
    );
    Ok((child, pid, pipe))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
)]
async fn initialize_pipe(
    principal: &McpServerPrincipal,
    config: &McpClientConfig,
    pipe: &mut StdioPipe,
) -> Result<(McpServerInfo, McpServerCapabilities), McpError> {
    let capabilities = client_initialize_capabilities(
        &config.authorized_roots,
        principal.granted_caps.flags.fs_read,
    );
    let params = serde_json::json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": capabilities,
        "clientInfo": {
            "name": config.client_name,
            "version": config.client_version,
        }
    });
    let result = run_pipe_request(principal, config, pipe, "initialize", params, None)
        .await
        .map_err(PipeRequestError::into_mcp_error)?;
    let info = parse_server_info(&result);
    let server_caps = parse_server_capabilities(&result);

    let timeout = config.request_timeout;
    principal.check_active()?;
    tokio::time::timeout(
        timeout,
        pipe.notify("notifications/initialized", serde_json::json!({})),
    )
    .await
    .unwrap_or_else(|_elapsed| {
        Err(McpError::Timeout {
            method: "notifications/initialized".to_owned(),
            timeout_ms: timeout.as_millis() as u64,
        })
    })?;
    Ok((info, server_caps))
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
)]
async fn run_pipe_request(
    principal: &McpServerPrincipal,
    config: &McpClientConfig,
    pipe: &mut StdioPipe,
    method: &str,
    params: Value,
    progress: Option<ProgressReporter>,
) -> Result<Value, PipeRequestError> {
    principal
        .check_active()
        .map_err(PipeRequestError::NotSent)?;
    let timeout = config.request_timeout;
    tokio::time::timeout(
        timeout,
        pipe.request_with_progress(method, params, progress, config.max_progress_updates),
    )
    .await
    .unwrap_or_else(|_elapsed| {
        Err(PipeRequestError::AfterSend(McpError::Timeout {
            method: method.to_owned(),
            timeout_ms: timeout.as_millis() as u64,
        }))
    })
}

async fn kill_child_slot(slot: &ChildSlot) {
    let mut guard = slot.lock().await;
    if let Some(child) = guard.as_mut() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup during error or reconnect teardown"
        )]
        let _ = child.kill_tree().await;
        *guard = None;
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        // The principal can outlive this client, so the child must leave the shared slot.
        end_child(&self.lock_child());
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

    fn server_capabilities(&self) -> McpServerCapabilities {
        self.server_capabilities.clone()
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        list_all_tools(|params| self.rpc_request("tools/list", params, None, true)).await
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
            .rpc_request(
                "tools/call",
                serde_json::json!({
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
        list_all_resources(|params| self.rpc_request("resources/list", params, None, true)).await
    }

    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        list_all_resource_templates(|params| {
            self.rpc_request("resources/templates/list", params, None, true)
        })
        .await
    }

    async fn read_resource(&self, uri: &str) -> Result<McpResourceReadResult, McpError> {
        read_resource_rpc(uri, self.config.max_resource_bytes, |params| {
            self.rpc_request("resources/read", params, None, true)
        })
        .await
    }

    async fn subscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        subscribe_resource_rpc(uri, |params| {
            self.rpc_request("resources/subscribe", params, None, true)
        })
        .await
    }

    async fn unsubscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        subscribe_resource_rpc(uri, |params| {
            self.rpc_request("resources/unsubscribe", params, None, true)
        })
        .await
    }

    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        list_all_prompts(|params| self.rpc_request("prompts/list", params, None, true)).await
    }

    async fn get_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        get_prompt_rpc(name, arguments, self.config.max_media_bytes, |params| {
            self.rpc_request("prompts/get", params, None, true)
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
        self.principal.check_active()?;
        let mut pipe = self.pipe.lock().await;
        // The caller wants the server back, also after `kill_child`.
        self.explicitly_killed.store(false, Ordering::SeqCst);
        self.respawn_locked(&mut pipe).await
    }
}
