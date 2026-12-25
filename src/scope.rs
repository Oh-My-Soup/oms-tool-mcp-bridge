//! Transitive authority attenuation, parent revocation propagation, and per-session
//! `McpToolScope` isolation for MCP servers (RFC-0001 §7.7).
//!
//! # Security Guarantees
//! - Every [`McpServerPrincipal`] is constructed via [`McpServerPrincipal::attenuate`],
//!   which delegates directly to [`oms_kernel::delegate_capabilities`] — guaranteeing
//!   `granted_caps ⊆ parent_caps` and denying any authority amplification BEFORE spawning.
//! - [`McpServerPrincipal::revoke_parent`] atomically marks the principal revoked AND
//!   immediately kills the process tree of any attached confined MCP server.
//! - [`McpToolScope`] binds dynamically discovered `mcp__<server>__<tool>` descriptors
//!   strictly to a single [`SessionId`], preventing cross-session grant leakage.

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::BTreeMap, process::ExitStatus, sync::Arc};

use oms_confinement::{ChildSlot, RevocableChildren, Revoked};
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, MountMode, ResourceHandleId,
    SchedulingClass, SessionId, SpeculationClass, ToolDescriptor,
};
use oms_kernel::{CapabilitySet, KernelError, delegate_capabilities};

use crate::{client::McpToolInfo, error::McpError};

/// Format and validate a scoped MCP tool identifier: `mcp__<server>__<tool>`.
pub fn scoped_tool_name(server_id: &str, tool_name: &str) -> Result<String, McpError> {
    validate_mcp_segment("server_id", server_id)?;
    validate_mcp_segment("tool_name", tool_name)?;
    Ok(format!("mcp__{server_id}__{tool_name}"))
}

pub(crate) fn validate_mcp_segment(field: &str, value: &str) -> Result<(), McpError> {
    if value.is_empty() || value.len() > 128 {
        return Err(McpError::InvalidDescriptor(format!(
            "{field} must be between 1 and 128 bytes"
        )));
    }
    if value.contains("__") {
        return Err(McpError::InvalidDescriptor(format!(
            "{field} `{value}` must not contain double underscore `__`"
        )));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(McpError::InvalidDescriptor(format!(
            "{field} `{value}` contains invalid characters (allowed: [A-Za-z0-9._-])"
        )));
    }
    Ok(())
}

/// Authority principal representing one MCP server instance bound to a parent session.
///
/// Enforces RFC-0001 §7.7 transitive attenuation (`granted_caps ⊆ parent_caps`) and
/// synchronous process-tree termination upon parent revocation.
#[derive(Debug)]
pub struct McpServerPrincipal {
    pub server_id: String,
    pub session_id: SessionId,
    pub parent_caps: CapabilitySet,
    pub granted_caps: CapabilitySet,
    pub auth_domain: AuthorizationDomain,
    children: RevocableChildren,
    #[cfg(test)]
    fail_revocation: AtomicBool,
}

impl McpServerPrincipal {
    /// Attenuate `parent_caps` to `requested_server_caps` by calling
    /// [`oms_kernel::delegate_capabilities`] directly.
    ///
    /// Fails closed with:
    /// - [`McpError::DelegationDenied`] if `parent_caps` lacks `delegate` permission,
    /// - [`McpError::AuthorityAmplification`] if `requested_server_caps ⊈ parent_caps`.
    pub fn attenuate(
        server_id: impl Into<String>,
        session_id: SessionId,
        auth_domain: AuthorizationDomain,
        parent_caps: CapabilitySet,
        requested_server_caps: CapabilitySet,
    ) -> Result<Self, McpError> {
        let server_id = server_id.into();
        validate_mcp_segment("server_id", &server_id)?;

        let granted_caps = delegate_capabilities(&parent_caps, &requested_server_caps).map_err(
            |err| match err {
                KernelError::DelegationDenied => McpError::DelegationDenied {
                    server_id: server_id.clone(),
                    reason: "parent capability set does not hold Delegate permission".to_owned(),
                },
                KernelError::AuthorityAmplification => McpError::AuthorityAmplification {
                    server_id: server_id.clone(),
                    reason: "requested MCP server capabilities exceed parent session authority"
                        .to_owned(),
                },
                other => McpError::AuthorityAmplification {
                    server_id: server_id.clone(),
                    reason: format!("kernel delegation rejected: {other:?}"),
                },
            },
        )?;

        Ok(Self {
            server_id,
            session_id,
            parent_caps,
            granted_caps,
            auth_domain,
            children: RevocableChildren::new(),
            #[cfg(test)]
            fail_revocation: AtomicBool::new(false),
        })
    }

    /// Returns `true` if parent revocation has been triggered.
    pub fn is_revoked(&self) -> bool {
        self.children.is_revoked()
    }

    /// Fails closed with [`McpError::Revoked`] if this principal has been revoked.
    pub fn check_active(&self) -> Result<(), McpError> {
        if self.is_revoked() {
            return Err(McpError::Revoked {
                server_id: self.server_id.clone(),
                session_id: self.session_id,
            });
        }
        Ok(())
    }

    /// Attach a confined child process handle so [`Self::revoke_parent`] kills it immediately.
    ///
    /// If the principal was already revoked concurrently, the child process tree is killed
    /// immediately and `Err(McpError::Revoked)` is returned.
    pub async fn attach_child(&self, child_slot: ChildSlot) -> Result<(), McpError> {
        self.children
            .attach(child_slot)
            .await
            .map_err(|Revoked| McpError::Revoked {
                server_id: self.server_id.clone(),
                session_id: self.session_id,
            })
    }

    /// Revoke parent authority for this MCP server: marks it revoked AND immediately kills the
    /// process tree of every attached confined child.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, McpError> {
        let killed = self.children.revoke().await;
        #[cfg(test)]
        if self.fail_revocation.load(Ordering::SeqCst) {
            return Err(McpError::Io(format!(
                "injected failure for {}",
                self.server_id
            )));
        }

        killed.map_err(|error| McpError::Io(format!("kill_tree failed during revocation: {error}")))
    }

    /// Translate this principal's attenuated [`CapabilitySet`] into static contract
    /// [`CapabilitySpec`] metadata for tool descriptors.
    pub fn descriptor_capabilities(&self) -> Vec<CapabilitySpec> {
        let mut caps = Vec::new();
        if let Ok(handle) = ResourceHandleId::new(format!("mcp-server-{}", self.server_id)) {
            caps.push(CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![handle],
                allow_network: self.granted_caps.flags.network_connect,
            });
        }
        caps
    }

    /// Build the scoped descriptor of the tool that this server calls `tool_name`.
    ///
    /// Scheduling and approval severity follow from the granted capabilities, not from anything
    /// the server says.
    pub(crate) fn tool_descriptor(
        &self,
        tool_name: &str,
        description: Option<String>,
        input_schema: serde_json::Value,
    ) -> Result<ToolDescriptor, McpError> {
        let flags = self.granted_caps.flags;
        let scheduling_class = if flags.fs_write || flags.process_spawn {
            SchedulingClass::Exec
        } else {
            SchedulingClass::Read
        };
        let approval_severity = if flags.fs_write || flags.network_connect || flags.process_spawn {
            ApprovalSeverity::High
        } else {
            ApprovalSeverity::Medium
        };
        Ok(ToolDescriptor {
            tool_id: scoped_tool_name(&self.server_id, tool_name)?,
            description: description.unwrap_or_else(|| {
                format!(
                    "Bridged MCP tool `{tool_name}` from server `{}`",
                    self.server_id
                )
            }),
            input_schema_json: input_schema,
            scheduling_class,
            conflict_footprint: None,
            approval_severity,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: self.descriptor_capabilities(),
        })
    }
}

/// One dynamically discovered MCP tool registered inside a session's [`McpToolScope`].
#[derive(Debug, Clone)]
pub struct ScopedMcpTool {
    pub qualified_name: String,
    pub server_id: String,
    pub remote_tool_name: String,
    pub descriptor: ToolDescriptor,
    pub principal: Arc<McpServerPrincipal>,
}

/// Per-session isolation boundary for dynamically discovered `mcp__<server>__<tool>` descriptors
/// (RFC-0001 §7.7).
///
/// Guarantees that grants and discovered tool descriptors in Session A can NEVER leak
/// into or be looked up by Session B.
#[derive(Debug)]
pub struct McpToolScope {
    session_id: SessionId,
    tools: BTreeMap<String, ScopedMcpTool>,
    /// Every principal that tools were registered for. A server that was started again has several.
    principals: Vec<Arc<McpServerPrincipal>>,
}

impl McpToolScope {
    /// Create a fresh, empty tool scope bound strictly to `session_id`.
    pub fn new(session_id: SessionId) -> Self {
        Self {
            session_id,
            tools: BTreeMap::new(),
            principals: Vec::new(),
        }
    }

    /// Return the owning [`SessionId`] of this scope.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Register dynamically discovered tools from `principal` under `mcp__<server>__<tool>`.
    ///
    /// Rejects cross-session principals ([`McpError::SessionMismatch`]) and already-revoked
    /// principals ([`McpError::Revoked`]). If any tool is invalid, none is registered.
    pub fn register_tools(
        &mut self,
        principal: Arc<McpServerPrincipal>,
        discovered: Vec<McpToolInfo>,
    ) -> Result<Vec<ToolDescriptor>, McpError> {
        if principal.session_id != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: principal.session_id,
            });
        }
        principal.check_active()?;

        let mut entries = Vec::with_capacity(discovered.len());
        for info in discovered {
            let descriptor =
                principal.tool_descriptor(&info.name, info.description, info.input_schema)?;
            entries.push(ScopedMcpTool {
                qualified_name: descriptor.tool_id.clone(),
                server_id: principal.server_id.clone(),
                remote_tool_name: info.name,
                descriptor,
                principal: Arc::clone(&principal),
            });
        }

        let registered = entries
            .iter()
            .map(|entry| entry.descriptor.clone())
            .collect();
        for entry in entries {
            self.tools.insert(entry.qualified_name.clone(), entry);
        }
        if !self
            .principals
            .iter()
            .any(|known| Arc::ptr_eq(known, &principal))
        {
            self.principals.push(principal);
        }
        Ok(registered)
    }

    /// Atomically replace all previously registered tools belonging to `principal.server_id`
    /// with `discovered` (used when `notifications/tools/list_changed` fires).
    ///
    /// Rejects cross-session or revoked principals fail-closed. If any discovered tool entry is
    /// invalid, the previous tool set for `principal.server_id` remains untouched.
    pub fn replace_server_tools(
        &mut self,
        principal: Arc<McpServerPrincipal>,
        discovered: Vec<McpToolInfo>,
    ) -> Result<Vec<ToolDescriptor>, McpError> {
        if principal.session_id != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: principal.session_id,
            });
        }
        principal.check_active()?;

        let mut entries = Vec::with_capacity(discovered.len());
        for info in discovered {
            let descriptor =
                principal.tool_descriptor(&info.name, info.description, info.input_schema)?;
            entries.push(ScopedMcpTool {
                qualified_name: descriptor.tool_id.clone(),
                server_id: principal.server_id.clone(),
                remote_tool_name: info.name,
                descriptor,
                principal: Arc::clone(&principal),
            });
        }

        let target_server = principal.server_id.as_str();
        self.tools
            .retain(|_, existing| existing.server_id != target_server);

        let registered = entries
            .iter()
            .map(|entry| entry.descriptor.clone())
            .collect();
        for entry in entries {
            self.tools.insert(entry.qualified_name.clone(), entry);
        }
        if !self
            .principals
            .iter()
            .any(|known| Arc::ptr_eq(known, &principal))
        {
            self.principals.push(principal);
        }
        Ok(registered)
    }

    /// Refresh tools for `client` by querying `client.list_tools()` and atomically replacing
    /// that server's entries in this session scope.
    pub async fn sync_server_tools(
        &mut self,
        client: &dyn crate::client::McpTransportClient,
    ) -> Result<Vec<ToolDescriptor>, McpError> {
        let principal = Arc::clone(client.principal());
        if principal.session_id != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: principal.session_id,
            });
        }
        principal.check_active()?;
        let discovered = client.list_tools().await?;
        self.replace_server_tools(principal, discovered)
    }

    /// Look up a scoped tool strictly on behalf of `caller_session`.
    ///
    /// Returns [`McpError::SessionMismatch`] if `caller_session != self.session_id`,
    /// or [`McpError::Revoked`] if the tool's server principal has been revoked.
    pub fn get(
        &self,
        caller_session: SessionId,
        qualified_name: &str,
    ) -> Result<Option<&ScopedMcpTool>, McpError> {
        if caller_session != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: caller_session,
            });
        }
        let Some(entry) = self.tools.get(qualified_name) else {
            return Ok(None);
        };
        entry.principal.check_active()?;
        Ok(Some(entry))
    }

    /// List all currently active (non-revoked) tool descriptors visible to `caller_session`.
    pub fn list_descriptors(
        &self,
        caller_session: SessionId,
    ) -> Result<Vec<ToolDescriptor>, McpError> {
        if caller_session != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: caller_session,
            });
        }
        Ok(self
            .tools
            .values()
            .filter(|entry| !entry.principal.is_revoked())
            .map(|entry| entry.descriptor.clone())
            .collect())
    }

    /// Revoke all MCP servers registered in this session and terminate their confined children.
    ///
    /// Every server is revoked and every tool is removed. If a child could not be killed, the
    /// first error is returned and its server is kept, so calling this again retries it.
    pub async fn revoke_all(&mut self) -> Result<(), McpError> {
        let mut failed = Vec::new();
        let mut first_error = None;
        for principal in &self.principals {
            if let Err(error) = principal.revoke_parent().await {
                failed.push(Arc::clone(principal));
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        self.tools.clear();
        self.principals = failed;
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Multi-session registry ensuring strict per-session isolation across concurrent [`McpToolScope`]s.
#[derive(Debug, Default)]
pub struct McpSessionRegistry {
    scopes: BTreeMap<SessionId, McpToolScope>,
}

impl McpSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Obtain or create the isolated [`McpToolScope`] for `session_id`.
    pub fn scope_mut(&mut self, session_id: SessionId) -> &mut McpToolScope {
        self.scopes
            .entry(session_id)
            .or_insert_with(|| McpToolScope::new(session_id))
    }

    /// Borrow the isolated [`McpToolScope`] for `session_id`, if present.
    pub fn scope(&self, session_id: SessionId) -> Option<&McpToolScope> {
        self.scopes.get(&session_id)
    }

    /// Look up `qualified_name` exclusively within `session_id`'s isolated scope.
    pub fn lookup(
        &self,
        session_id: SessionId,
        qualified_name: &str,
    ) -> Result<Option<&ScopedMcpTool>, McpError> {
        let Some(scope) = self.scopes.get(&session_id) else {
            return Ok(None);
        };
        scope.get(session_id, qualified_name)
    }

    /// List active descriptors visible exclusively to `session_id`.
    pub fn list_for_session(&self, session_id: SessionId) -> Result<Vec<ToolDescriptor>, McpError> {
        let Some(scope) = self.scopes.get(&session_id) else {
            return Ok(Vec::new());
        };
        scope.list_descriptors(session_id)
    }

    /// Revoke and tear down all MCP servers bound to `session_id`.
    ///
    /// On error the session keeps the servers that could not be killed, so calling this again
    /// retries them.
    pub async fn revoke_session(&mut self, session_id: SessionId) -> Result<(), McpError> {
        if let Some(scope) = self.scopes.get_mut(&session_id) {
            scope.revoke_all().await?;
            self.scopes.remove(&session_id);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use oms_kernel::{CapFlags, ResourceScope};

    use super::*;

    fn principal(server_id: &str, session_id: SessionId) -> Arc<McpServerPrincipal> {
        let mut flags = CapFlags::empty();
        flags.fs_read = true;
        let requested = CapabilitySet {
            flags,
            resource_scope: ResourceScope::Single(1),
            secret_scope: ResourceScope::Empty,
        };
        let mut parent = requested;
        parent.flags.delegate = true;
        Arc::new(
            McpServerPrincipal::attenuate(
                server_id,
                session_id,
                AuthorizationDomain::new("revoke-session").expect("valid domain"),
                parent,
                requested,
            )
            .expect("attenuation succeeds"),
        )
    }

    #[tokio::test]
    async fn failed_session_revocation_revokes_every_server_and_can_be_retried() {
        let session_id = SessionId::new(7);
        let failing = principal("a-failing", session_id);
        let healthy = principal("b-healthy", session_id);
        failing.fail_revocation.store(true, Ordering::SeqCst);

        let mut registry = McpSessionRegistry::new();
        for server in [&failing, &healthy] {
            registry
                .scope_mut(session_id)
                .register_tools(
                    Arc::clone(server),
                    vec![McpToolInfo {
                        name: "echo".to_owned(),
                        description: None,
                        input_schema: serde_json::json!({ "type": "object" }),
                    }],
                )
                .expect("register tools");
        }

        let error = registry
            .revoke_session(session_id)
            .await
            .expect_err("a failed revocation must be reported");
        assert!(matches!(&error, McpError::Io(reason) if reason.contains("a-failing")));
        assert!(failing.is_revoked());
        assert!(healthy.is_revoked(), "later servers must be revoked too");
        let scope = registry
            .scope(session_id)
            .expect("the session must be kept for a retry");
        assert!(scope.tools.is_empty());
        let kept: Vec<_> = scope
            .principals
            .iter()
            .map(|server| server.server_id.as_str())
            .collect();
        assert_eq!(kept, ["a-failing"]);

        failing.fail_revocation.store(false, Ordering::SeqCst);
        registry
            .revoke_session(session_id)
            .await
            .expect("the retry must succeed");
        assert!(registry.scope(session_id).is_none());
    }

    fn tool(name: &str) -> McpToolInfo {
        McpToolInfo {
            name: name.to_owned(),
            description: None,
            input_schema: serde_json::json!({ "type": "object" }),
        }
    }

    #[tokio::test]
    async fn revoking_a_session_reaches_every_start_of_a_server() {
        let session_id = SessionId::new(8);
        let mut scope = McpToolScope::new(session_id);
        let starts = [principal("docs", session_id), principal("docs", session_id)];
        for started in &starts {
            scope
                .register_tools(Arc::clone(started), vec![tool("search")])
                .expect("register tools");
        }

        scope.revoke_all().await.expect("revoke");
        assert!(starts.iter().all(|started| started.is_revoked()));
    }

    #[test]
    fn one_invalid_tool_registers_none() {
        let session_id = SessionId::new(9);
        let mut scope = McpToolScope::new(session_id);
        scope
            .register_tools(
                principal("docs", session_id),
                vec![tool("search"), tool("not valid")],
            )
            .expect_err("a name with a space is refused");
        assert_eq!(scope.list_descriptors(session_id).expect("list"), []);
    }
}
