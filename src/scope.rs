//! Transitive authority attenuation, parent revocation propagation, and per-session
//! `McpToolScope` isolation for MCP servers (RFC-0001 §7.7).
//!
//! # Security Guarantees
//! - Every [`McpServerPrincipal`] is constructed via [`McpServerPrincipal::attenuate`],
//!   which delegates directly to [`oms_kernel::delegate_capabilities`] — guaranteeing
//!   `granted_caps ⊆ parent_caps` and denying any authority amplification BEFORE spawning.
//! - [`McpServerPrincipal::revoke_parent`] atomically marks the principal revoked AND
//!   immediately calls [`ConfinedChild::kill_tree`] on any attached confined MCP server.
//! - [`McpToolScope`] binds dynamically discovered `mcp__<server>__<tool>` descriptors
//!   strictly to a single [`SessionId`], preventing cross-session grant leakage.

use std::{
    collections::BTreeMap,
    future::Future,
    io,
    process::ExitStatus,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use oms_confinement::ConfinedChild;
use oms_contracts::{
    ApprovalSeverity, AuthorizationDomain, CapabilitySpec, MountMode, ResourceHandleId,
    SchedulingClass, SessionId, SpeculationClass, ToolDescriptor,
};
use oms_kernel::{CapabilitySet, KernelError, delegate_capabilities};
use tokio::sync::Mutex;

use crate::{client::McpToolInfo, error::McpError};

/// Format and validate a scoped MCP tool identifier: `mcp__<server>__<tool>`.
pub fn scoped_tool_name(server_id: &str, tool_name: &str) -> Result<String, McpError> {
    validate_mcp_segment("server_id", server_id)?;
    validate_mcp_segment("tool_name", tool_name)?;
    Ok(format!("mcp__{server_id}__{tool_name}"))
}

fn validate_mcp_segment(field: &str, value: &str) -> Result<(), McpError> {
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

/// A child whose whole process tree can be killed. Tests implement it to make a kill fail.
trait KillChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send;
}

impl KillChild for ConfinedChild {
    fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
        self.kill_tree()
    }
}

/// Kill the child in every slot, even after one fails, and return the first error.
///
/// `slots` keeps the children that could not be killed, so another call retries them.
async fn kill_children<Child: KillChild>(
    slots: &mut Vec<Arc<Mutex<Option<Child>>>>,
) -> io::Result<Vec<ExitStatus>> {
    let mut statuses = Vec::with_capacity(slots.len());
    let mut failed = Vec::new();
    let mut first_error = None;
    for slot in &*slots {
        let mut guard = slot.lock().await;
        let Some(child) = guard.as_mut() else {
            continue;
        };
        let outcome = child.kill().await;
        match outcome {
            Ok(status) => {
                *guard = None;
                statuses.push(status);
            }
            Err(error) => {
                failed.push(Arc::clone(slot));
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    *slots = failed;
    match first_error {
        Some(error) => Err(error),
        None => Ok(statuses),
    }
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
    pub revoked: AtomicBool,
    attached_children: Mutex<Vec<Arc<Mutex<Option<ConfinedChild>>>>>,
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
            revoked: AtomicBool::new(false),
            attached_children: Mutex::new(Vec::new()),
            #[cfg(test)]
            fail_revocation: AtomicBool::new(false),
        })
    }

    /// Returns `true` if parent revocation has been triggered.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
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
    pub async fn attach_child(
        &self,
        child_slot: Arc<Mutex<Option<ConfinedChild>>>,
    ) -> Result<(), McpError> {
        let mut children = self.attached_children.lock().await;
        if self.is_revoked() {
            drop(children);
            if let Some(mut child) = child_slot.lock().await.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort kill: the caller gets Revoked either way and ConfinedChild::drop retries the kill"
                )]
                let _ = child.kill_tree().await;
            }
            return Err(McpError::Revoked {
                server_id: self.server_id.clone(),
                session_id: self.session_id,
            });
        }
        children.push(child_slot);
        Ok(())
    }

    /// Revoke parent authority for this MCP server: sets `revoked = true` AND immediately
    /// calls [`ConfinedChild::kill_tree`] terminating every attached confined child process.
    ///
    /// Every child is tried. If any kill fails, the first error is returned and the children
    /// that failed stay attached, so calling this again retries them.
    pub async fn revoke_parent(&self) -> Result<Vec<ExitStatus>, McpError> {
        self.revoked.store(true, Ordering::SeqCst);

        #[cfg(test)]
        if self.fail_revocation.load(Ordering::SeqCst) {
            return Err(McpError::Io(format!(
                "injected failure for {}",
                self.server_id
            )));
        }

        let mut slots = self.attached_children.lock().await;
        kill_children(&mut slots)
            .await
            .map_err(|error| McpError::Io(format!("kill_tree failed during revocation: {error}")))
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
    principals: BTreeMap<String, Arc<McpServerPrincipal>>,
}

impl McpToolScope {
    /// Create a fresh, empty tool scope bound strictly to `session_id`.
    pub fn new(session_id: SessionId) -> Self {
        Self {
            session_id,
            tools: BTreeMap::new(),
            principals: BTreeMap::new(),
        }
    }

    /// Return the owning [`SessionId`] of this scope.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Register dynamically discovered tools from `principal` under `mcp__<server>__<tool>`.
    ///
    /// Rejects cross-session principals ([`McpError::SessionMismatch`]) and already-revoked
    /// principals ([`McpError::Revoked`]).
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

        let mut registered = Vec::with_capacity(discovered.len());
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
        let required_capabilities = principal.descriptor_capabilities();

        for info in discovered {
            let qualified = scoped_tool_name(&principal.server_id, &info.name)?;
            let descriptor = ToolDescriptor {
                tool_id: qualified.clone(),
                description: info.description.unwrap_or_else(|| {
                    format!(
                        "MCP tool `{}` on server `{}`",
                        info.name, principal.server_id
                    )
                }),
                input_schema_json: info.input_schema,
                scheduling_class,
                conflict_footprint: None,
                approval_severity,
                speculation_class: SpeculationClass::None,
                mount_mode: MountMode::LazyXdev,
                required_capabilities: required_capabilities.clone(),
            };
            let entry = ScopedMcpTool {
                qualified_name: qualified.clone(),
                server_id: principal.server_id.clone(),
                remote_tool_name: info.name,
                descriptor: descriptor.clone(),
                principal: Arc::clone(&principal),
            };
            self.tools.insert(qualified, entry);
            registered.push(descriptor);
        }

        self.principals
            .insert(principal.server_id.clone(), principal);

        Ok(registered)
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
        let mut failed = BTreeMap::new();
        let mut first_error = None;
        for (server_id, principal) in &self.principals {
            if let Err(error) = principal.revoke_parent().await {
                failed.insert(server_id.clone(), Arc::clone(principal));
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
    use std::future::ready;

    use oms_kernel::{CapFlags, ResourceScope};

    use super::*;

    struct FakeChild {
        name: &'static str,
        failures_left: u32,
    }

    impl KillChild for FakeChild {
        fn kill(&mut self) -> impl Future<Output = io::Result<ExitStatus>> + Send {
            ready(match self.failures_left.checked_sub(1) {
                Some(left) => {
                    self.failures_left = left;
                    Err(io::Error::other(self.name))
                }
                None => Ok(ExitStatus::default()),
            })
        }
    }

    fn slot(name: &'static str, failures_left: u32) -> Arc<Mutex<Option<FakeChild>>> {
        Arc::new(Mutex::new(Some(FakeChild {
            name,
            failures_left,
        })))
    }

    #[tokio::test]
    async fn failed_kill_does_not_stop_the_others_and_is_retried() {
        let second = slot("second", 0);
        let mut slots = vec![slot("first", 1), Arc::clone(&second), slot("third", 1)];

        let error = kill_children(&mut slots)
            .await
            .expect_err("a failed kill must be reported");
        assert_eq!(error.to_string(), "first");
        assert!(second.lock().await.is_none(), "second child must be killed");
        assert_eq!(slots.len(), 2, "failed children must stay tracked");

        let statuses = kill_children(&mut slots)
            .await
            .expect("the retry must kill the remaining children");
        assert_eq!(statuses.len(), 2);
        assert!(slots.is_empty());
    }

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
        assert_eq!(scope.principals.keys().collect::<Vec<_>>(), ["a-failing"]);

        failing.fail_revocation.store(false, Ordering::SeqCst);
        registry
            .revoke_session(session_id)
            .await
            .expect("the retry must succeed");
        assert!(registry.scope(session_id).is_none());
    }
}
