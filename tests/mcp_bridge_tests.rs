//! Integration tests for `oms-tool-mcp-bridge` (RFC-0001 v5 §4.3, §4.4 Slot 3, §7.7).

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, probe_confinement_support, process_is_running};
use oms_contracts::{
    AuthorizationDomain, BranchId, CapabilitySpec, ContentBlock, ContractSlot, HttpBrokerRequest,
    HttpBrokerResponse, LogicalCallId, ModuleId, ModuleManifest, ModuleTransport, PublisherId,
    RedirectPolicy, SecretHandleId, SessionId, ToolInvocation, TrustClass, TurnId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, HttpCredentialBroker, ProgressReporter, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_mcp_bridge::{
    HttpBrokerEpochs, MODULE_ID, McpBridgedTool, McpClientConfig, McpError, McpServerPrincipal,
    McpSessionRegistry, McpToolInfo, McpToolScope, McpTransportClient, StdioMcpClient,
    StreamableHttpMcpClient, module_manifest_toml, scoped_tool_name,
};

fn mock_mcp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_mcp_server"))
}

fn make_ctx(call_id: u64) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in mcp-bridge test")),
        progress: ProgressReporter::noop(LogicalCallId::new(call_id)),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

fn make_invocation(
    session_id: SessionId,
    call_id: u64,
    tool_id: &str,
    args: serde_json::Value,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn parent_caps_read_and_delegate() -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    flags.delegate = true;
    CapabilitySet {
        flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    }
}

fn child_caps_read_only() -> CapabilitySet {
    let mut flags = CapFlags::empty();
    flags.fs_read = true;
    CapabilitySet {
        flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    }
}

async fn wait_until_pid_gone(pid: u32) -> bool {
    for _ in 0..80 {
        if !process_is_running(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    !process_is_running(pid)
}

/// Whether a test that starts a server has to end early, because Wine has no sandbox. The machines
/// that run CI must have one.
fn no_sandbox() -> bool {
    cfg!(windows) && std::env::var_os("CI").is_none() && probe_confinement_support().is_err()
}

// ============================================================================
// TEST 1: Live Confined Spawn -> initialize -> tools/list -> tools/call
// ============================================================================

#[tokio::test]
async fn test_1_live_confined_mcp_spawn_initialize_list_and_call() {
    if no_sandbox() {
        return;
    }
    let session_id = SessionId::new(1);
    let auth_domain = AuthorizationDomain::new("mcp-domain-test-1").unwrap();

    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "mock-srv",
            session_id,
            auth_domain.clone(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .expect("attenuated read-only child must succeed"),
    );

    // Zero ambient bridge permissions: empty read_only_paths, empty read_write_paths,
    // allow_network = false, allow_subprocess = false!
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), auth_domain.as_str());
    assert_eq!(policy.read_only_paths, [] as [PathBuf; 0]);
    assert_eq!(policy.read_write_paths, [] as [PathBuf; 0]);
    assert!(!policy.allow_network);
    assert!(!policy.allow_subprocess);

    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            policy,
            std::iter::empty::<&str>(),
            McpClientConfig::default(),
        )
        .await
        .expect("confined MCP spawn + initialize must succeed"),
    );

    assert_eq!(client.server_info().name, "oms-mock-mcp-server");
    assert_eq!(client.server_info().version, "0.1.0");

    // 1. Discover tools via `tools/list`
    let tools = client.list_tools().await.expect("tools/list must succeed");
    assert_eq!(tools.len(), 2);
    let echo_info = tools
        .iter()
        .find(|tool| tool.name == "echo")
        .cloned()
        .unwrap();
    let add_info = tools
        .iter()
        .find(|tool| tool.name == "add")
        .cloned()
        .unwrap();

    // 2. Register into per-session McpToolScope
    let mut scope = McpToolScope::new(session_id);
    let descriptors = scope
        .register_tools(Arc::clone(&principal), tools)
        .expect("register tools in scope");
    assert_eq!(descriptors.len(), 2);
    assert!(
        scope
            .get(session_id, "mcp__mock-srv__echo")
            .unwrap()
            .is_some()
    );

    // 3. Execute through `McpBridgedTool` (`oms_sdk::Tool`)
    let echo_tool =
        McpBridgedTool::new(client.clone(), echo_info).expect("construct bridged echo tool");
    assert_eq!(echo_tool.descriptor().tool_id, "mcp__mock-srv__echo");

    let echo_out = echo_tool
        .execute(
            make_invocation(
                session_id,
                1,
                "mcp__mock-srv__echo",
                serde_json::json!({ "message": "hello-confined-mcp" }),
            ),
            make_ctx(1),
        )
        .await
        .expect("bridged echo call must succeed");
    assert!(!echo_out.is_error);
    assert_eq!(
        echo_out.content_blocks,
        vec![ContentBlock::Text {
            text: "echo:hello-confined-mcp".to_owned()
        }]
    );

    let add_tool =
        McpBridgedTool::new(client.clone(), add_info).expect("construct bridged add tool");
    let add_out = add_tool
        .execute(
            make_invocation(
                session_id,
                2,
                "mcp__mock-srv__add",
                serde_json::json!({ "a": 19, "b": 23 }),
            ),
            make_ctx(2),
        )
        .await
        .expect("bridged add call must succeed");
    assert!(!add_out.is_error);
    assert_eq!(
        add_out.content_blocks,
        vec![ContentBlock::Text {
            text: "42".to_owned()
        }]
    );

    client.kill_child().await.expect("cleanup confined child");
}

// ============================================================================
// TEST 2: Transitive Attenuation (Non-Amplification via oms-kernel)
// ============================================================================

#[test]
fn test_2_transitive_attenuation_denies_authority_amplification_before_spawn() {
    let session_id = SessionId::new(10);
    let auth_domain = AuthorizationDomain::new("mcp-domain-test-2").unwrap();

    // Parent has ONLY FsRead + Delegate on Single(42).
    let parent = parent_caps_read_and_delegate();

    // Case A: Child requests FsWrite (broader than parent!) -> AuthorityAmplification!
    let mut requested_write = child_caps_read_only();
    requested_write.flags.fs_write = true;

    let err_write = McpServerPrincipal::attenuate(
        "escalating-srv",
        session_id,
        auth_domain.clone(),
        parent,
        requested_write,
    )
    .expect_err("MCP server requesting FsWrite when parent only has FsRead MUST be denied");
    assert!(
        matches!(err_write, McpError::AuthorityAmplification { .. }),
        "expected AuthorityAmplification, got {err_write:?}"
    );

    // Case B: Child requests broader ResourceScope (Any vs parent Single(42)) -> AuthorityAmplification!
    let mut requested_any_scope = child_caps_read_only();
    requested_any_scope.resource_scope = ResourceScope::Any;
    let err_scope = McpServerPrincipal::attenuate(
        "scope-escape-srv",
        session_id,
        auth_domain.clone(),
        parent,
        requested_any_scope,
    )
    .expect_err("MCP server requesting ResourceScope::Any must be denied");
    assert!(matches!(err_scope, McpError::AuthorityAmplification { .. }));

    // Case C: Parent lacks Delegate permission -> DelegationDenied!
    let mut parent_no_delegate = parent;
    parent_no_delegate.flags.delegate = false;
    let err_no_delegate = McpServerPrincipal::attenuate(
        "no-delegate-srv",
        session_id,
        auth_domain,
        parent_no_delegate,
        child_caps_read_only(),
    )
    .expect_err("parent without Delegate permission must be denied");
    assert!(matches!(err_no_delegate, McpError::DelegationDenied { .. }));
}

// ============================================================================
// TEST 3: Parent Revocation Kills Confined Child & Fails Closed
// ============================================================================

#[tokio::test]
async fn test_3_parent_revocation_kills_confined_child_and_fails_closed() {
    if no_sandbox() {
        return;
    }
    let session_id = SessionId::new(20);
    let auth_domain = AuthorizationDomain::new("mcp-domain-test-3").unwrap();

    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "revocable-srv",
            session_id,
            auth_domain.clone(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .expect("attenuation succeeds"),
    );

    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), auth_domain.as_str());
    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            policy,
            std::iter::empty::<&str>(),
            McpClientConfig::default(),
        )
        .await
        .expect("spawn confined MCP server"),
    );

    let pid = client.pid();
    assert!(pid > 0);
    assert!(
        process_is_running(pid),
        "confined MCP child PID {pid} must be alive before revocation"
    );

    let tools = client.list_tools().await.expect("list_tools before revoke");
    let echo_info = tools.into_iter().find(|tool| tool.name == "echo").unwrap();
    let bridged = McpBridgedTool::new(client.clone(), echo_info).expect("bridged tool");

    // Trigger parent revocation!
    let statuses = principal
        .revoke_parent()
        .await
        .expect("revoke_parent must terminate child cleanly");
    assert_eq!(statuses.len(), 1, "expected 1 confined child killed");
    assert!(principal.is_revoked());

    // Confirm confined OS child process is actually gone.
    assert!(
        wait_until_pid_gone(pid).await,
        "confined MCP child PID {pid} must be dead immediately after revoke_parent()"
    );

    // Subsequent direct client calls MUST fail closed with McpError::Revoked!
    let list_err = client
        .list_tools()
        .await
        .expect_err("list_tools after revocation must fail closed");
    assert!(
        matches!(list_err, McpError::Revoked { .. }),
        "expected McpError::Revoked, got {list_err:?}"
    );

    let call_err = client
        .call_tool("echo", serde_json::json!({ "message": "after-revoke" }))
        .await
        .expect_err("call_tool after revocation must fail closed");
    assert!(matches!(call_err, McpError::Revoked { .. }));

    // Subsequent bridged tool execution MUST fail closed with CapabilityDenied (Revoked)!
    let sdk_err = bridged
        .execute(
            make_invocation(
                session_id,
                99,
                "mcp__revocable-srv__echo",
                serde_json::json!({ "message": "should-fail" }),
            ),
            make_ctx(99),
        )
        .await
        .expect_err("McpBridgedTool after revocation must fail closed");
    assert!(
        matches!(sdk_err, SdkError::CapabilityDenied(ref msg) if msg.contains("revoked")),
        "expected CapabilityDenied(revoked), got {sdk_err:?}"
    );
}

// ============================================================================
// TEST 4: Per-Session Isolation (`McpToolScope` & `McpSessionRegistry`)
// ============================================================================

#[tokio::test]
async fn test_4_per_session_scope_isolates_grants_between_sessions() {
    if no_sandbox() {
        return;
    }
    let session_1 = SessionId::new(101);
    let session_2 = SessionId::new(202);

    let principal_s1 = Arc::new(
        McpServerPrincipal::attenuate(
            "docs",
            session_1,
            AuthorizationDomain::new("domain-s1").unwrap(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .unwrap(),
    );
    let principal_s2 = Arc::new(
        McpServerPrincipal::attenuate(
            "metrics",
            session_2,
            AuthorizationDomain::new("domain-s2").unwrap(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .unwrap(),
    );

    let mut registry = McpSessionRegistry::new();
    registry
        .scope_mut(session_1)
        .register_tools(
            Arc::clone(&principal_s1),
            vec![McpToolInfo {
                name: "search".to_owned(),
                description: Some("Search private docs".to_owned()),
                input_schema: serde_json::json!({ "type": "object" }),
            }],
        )
        .expect("register s1 tool");

    registry
        .scope_mut(session_2)
        .register_tools(
            Arc::clone(&principal_s2),
            vec![McpToolInfo {
                name: "query".to_owned(),
                description: Some("Query metrics".to_owned()),
                input_schema: serde_json::json!({ "type": "object" }),
            }],
        )
        .expect("register s2 tool");

    let s1_tool = scoped_tool_name("docs", "search").unwrap();
    let s2_tool = scoped_tool_name("metrics", "query").unwrap();
    assert_eq!(s1_tool, "mcp__docs__search");
    assert_eq!(s2_tool, "mcp__metrics__query");

    // Session 1 sees its own tool and CANNOT see Session 2's tool.
    assert!(registry.lookup(session_1, &s1_tool).unwrap().is_some());
    assert!(registry.lookup(session_1, &s2_tool).unwrap().is_none());
    assert_eq!(registry.list_for_session(session_1).unwrap().len(), 1);

    // Session 2 sees its own tool and CANNOT see Session 1's tool.
    assert!(registry.lookup(session_2, &s2_tool).unwrap().is_some());
    assert!(registry.lookup(session_2, &s1_tool).unwrap().is_none());
    assert_eq!(registry.list_for_session(session_2).unwrap().len(), 1);

    // Cross-session access directly on Session 1's McpToolScope fails closed with SessionMismatch!
    let s1_scope = registry.scope(session_1).unwrap();
    let err_cross_get = s1_scope
        .get(session_2, &s1_tool)
        .expect_err("session 2 accessing session 1 scope must fail");
    assert!(matches!(err_cross_get, McpError::SessionMismatch { .. }));

    // Cross-session registration also fails closed with SessionMismatch!
    let err_cross_reg = registry
        .scope_mut(session_1)
        .register_tools(Arc::clone(&principal_s2), vec![])
        .expect_err("registering session 2 principal into session 1 scope must fail");
    assert!(matches!(err_cross_reg, McpError::SessionMismatch { .. }));

    // Also test McpBridgedTool rejects an invocation from Session 2 on a Session 1 server!
    let policy_s1 = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-s1");
    let client_s1 = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal_s1),
            policy_s1,
            std::iter::empty::<&str>(),
            McpClientConfig::default(),
        )
        .await
        .unwrap(),
    );
    let echo_info = client_s1
        .list_tools()
        .await
        .unwrap()
        .into_iter()
        .find(|tool| tool.name == "echo")
        .unwrap();
    let bridged_s1 = McpBridgedTool::new(client_s1.clone(), echo_info).unwrap();

    let err_wrong_sess = bridged_s1
        .execute(
            make_invocation(
                session_2,
                5,
                "mcp__docs__echo",
                serde_json::json!({ "message": "leak" }),
            ),
            make_ctx(5),
        )
        .await
        .expect_err("session 2 invoking session 1 bridged tool must fail");
    assert!(matches!(err_wrong_sess, SdkError::CapabilityDenied(_)));

    client_s1.kill_child().await.unwrap();
}

// ============================================================================
// TEST 5: Streamable HTTP MCP via HttpCredentialBroker (RedirectPolicy::DenyAll)
// ============================================================================

struct RecordingHttpBroker {
    seen_requests: Mutex<Vec<HttpBrokerRequest>>,
}

impl RecordingHttpBroker {
    fn new() -> Self {
        Self {
            seen_requests: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingHttpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        assert_eq!(
            req.redirect_policy,
            RedirectPolicy::DenyAll,
            "MCP HTTP transport MUST enforce RedirectPolicy::DenyAll"
        );
        self.seen_requests.lock().unwrap().push(req.clone());

        let parsed: serde_json::Value = serde_json::from_slice(&req.body)
            .map_err(|error| SdkError::InvalidArgument(error.to_string()))?;
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        let body_json = match method {
            "initialize" => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "http-mcp-mock", "version": "1.0.0" }
                }
            }),
            "notifications/initialized" => serde_json::json!({}),
            "tools/list" => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "ping",
                        "description": "Ping remote MCP",
                        "inputSchema": { "type": "object" }
                    }]
                }
            }),
            "tools/call" => serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": "pong" }],
                    "isError": false
                }
            }),
            other => {
                return Err(SdkError::InvalidArgument(format!(
                    "unexpected method {other}"
                )));
            }
        };

        let mut headers = BTreeMap::new();
        headers.insert("mcp-session-id".to_owned(), "http-sess-77".to_owned());

        Ok(HttpBrokerResponse {
            status: 200,
            headers,
            body: serde_json::to_vec(&body_json).unwrap(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[tokio::test]
async fn test_5_streamable_http_mcp_uses_broker_with_deny_all_redirects() {
    let mut parent_flags = CapFlags::empty();
    parent_flags.network_connect = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(9),
        secret_scope: ResourceScope::Single(3),
    };
    let mut child_flags = CapFlags::empty();
    child_flags.network_connect = true;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(9),
        secret_scope: ResourceScope::Single(3),
    };

    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "remote-http",
            SessionId::new(50),
            AuthorizationDomain::new("domain-http").unwrap(),
            parent,
            child,
        )
        .unwrap(),
    );

    let broker = Arc::new(RecordingHttpBroker::new());
    let client = StreamableHttpMcpClient::connect(
        Arc::clone(&principal),
        "https://mcp.example.test/rpc",
        broker.clone(),
        Some(SecretHandleId::new("mcp-bearer-token").unwrap()),
        Some("authorization".to_owned()),
        Some("Bearer ".to_owned()),
        HttpBrokerEpochs::default(),
        McpClientConfig::default(),
    )
    .await
    .expect("HTTP MCP connect must succeed via broker");

    assert_eq!(client.server_info().name, "http-mcp-mock");
    let tools = client.list_tools().await.expect("HTTP tools/list");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "ping");

    let call = client
        .call_tool("ping", serde_json::json!({}))
        .await
        .expect("HTTP tools/call");
    assert_eq!(
        call.content,
        vec![ContentBlock::Text {
            text: "pong".to_owned()
        }]
    );

    let recorded = broker.seen_requests.lock().unwrap();
    assert_eq!(recorded.len(), 4);
    for req in recorded.iter() {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(
            req.secret_handle.as_ref().map(SecretHandleId::as_str),
            Some("mcp-bearer-token")
        );
    }
    // Verify Mcp-Session-Id propagated after initialize!
    assert_eq!(
        recorded[3]
            .headers
            .get("mcp-session-id")
            .map(String::as_str),
        Some("http-sess-77")
    );
}

// ============================================================================
// TEST 6: Manifest Validation & Zero-Ambient Confinement Guard
// ============================================================================

#[tokio::test]
async fn test_6_manifest_validates_and_ambient_confinement_escalation_is_rejected() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml())
        .expect("oms-module.toml must parse and validate");
    assert_eq!(manifest.module_id, ModuleId::new(MODULE_ID).unwrap());
    assert_eq!(manifest.publisher_id, PublisherId::new("oms-dev").unwrap());
    assert_eq!(
        manifest.module_package_version,
        semver::Version::new(0, 1, 0)
    );
    assert_eq!(manifest.trust_class, TrustClass::ConfinedNative);
    assert_eq!(manifest.transport, ModuleTransport::NativeRpcStdio);
    assert_eq!(manifest.interfaces.len(), 1);
    assert_eq!(manifest.interfaces[0].slot, ContractSlot::Tool);
    assert!(
        manifest.interfaces[0]
            .capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::ProcessSpawn { .. }))
    );
    assert!(
        manifest.interfaces[0]
            .capabilities
            .iter()
            .any(|capability| matches!(capability, CapabilitySpec::Delegate { .. }))
    );

    // Attempting to spawn with allow_network = true when principal lacks network_connect MUST fail closed!
    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "net-escalation",
            SessionId::new(77),
            AuthorizationDomain::new("domain-77").unwrap(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .unwrap(),
    );
    let escalated_policy =
        ConfinementPolicy::new(mock_mcp_server_bin(), "domain-77").with_allow_network(true);
    let err = StdioMcpClient::spawn_confined(
        principal,
        escalated_policy,
        std::iter::empty::<&str>(),
        McpClientConfig::default(),
    )
    .await
    .err()
    .expect("spawning with allow_network when principal lacks network_connect must fail");
    assert!(matches!(err, McpError::InvalidPolicy { .. }));
}

#[tokio::test]
async fn executable_paths_need_the_read_capability() {
    let mut principal = McpServerPrincipal::attenuate(
        "exec-without-read",
        SessionId::new(78),
        AuthorizationDomain::new("domain-78").unwrap(),
        parent_caps_read_and_delegate(),
        child_caps_read_only(),
    )
    .unwrap();
    principal.granted_caps.flags.fs_read = false;
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-78")
        .with_executable_paths([PathBuf::from("/usr/bin")]);
    let err = StdioMcpClient::spawn_confined(
        Arc::new(principal),
        policy,
        std::iter::empty::<&str>(),
        McpClientConfig::default(),
    )
    .await
    .err()
    .expect("executable paths can be read, so they need fs_read");
    assert!(
        matches!(&err, McpError::InvalidPolicy { reason, .. } if reason.contains("fs_read")),
        "got {err:?}"
    );
}

/// Answers `tools/call` in a way that leaves open whether the tool ran.
struct LosesCalls {
    inner: RecordingHttpBroker,
    times_out: bool,
}

#[async_trait]
impl HttpCredentialBroker for LosesCalls {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let is_call = String::from_utf8_lossy(&req.body).contains("tools/call");
        if is_call && self.times_out {
            return Err(SdkError::TimedOut("no response".to_owned()));
        }
        let mut response = self.inner.execute_http(req).await?;
        if is_call {
            response.body.truncate(10);
        }
        Ok(response)
    }
}

#[tokio::test]
async fn a_call_without_a_usable_answer_leaves_the_outcome_unknown() {
    let session_id = SessionId::new(51);
    for times_out in [true, false] {
        let mut parent_flags = CapFlags::empty();
        parent_flags.network_connect = true;
        parent_flags.delegate = true;
        let mut child_flags = CapFlags::empty();
        child_flags.network_connect = true;
        let capabilities = |flags| CapabilitySet {
            flags,
            resource_scope: ResourceScope::Single(9),
            secret_scope: ResourceScope::Empty,
        };
        let principal = McpServerPrincipal::attenuate(
            "lost-http",
            session_id,
            AuthorizationDomain::new("domain-lost").unwrap(),
            capabilities(parent_flags),
            capabilities(child_flags),
        )
        .unwrap();
        let client = StreamableHttpMcpClient::connect(
            Arc::new(principal),
            "https://mcp.example.test/rpc",
            Arc::new(LosesCalls {
                inner: RecordingHttpBroker::new(),
                times_out,
            }),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .expect("connect");
        let ping = client.list_tools().await.expect("tools").remove(0);
        let error = McpBridgedTool::new(Arc::new(client), ping)
            .expect("bridged tool")
            .execute(
                make_invocation(session_id, 1, "mcp__lost-http__ping", serde_json::json!({})),
                make_ctx(1),
            )
            .await
            .expect_err("there is no usable answer");
        if times_out {
            assert!(matches!(&error, SdkError::TimedOut(_)), "{error:?}");
        } else {
            assert!(matches!(&error, SdkError::ConnectionLost(_)), "{error:?}");
        }
    }
}

#[tokio::test]
async fn a_server_that_logs_a_lot_does_not_block() {
    if no_sandbox() {
        return;
    }
    let principal = McpServerPrincipal::attenuate(
        "noisy",
        SessionId::new(60),
        AuthorizationDomain::new("domain-60").unwrap(),
        parent_caps_read_and_delegate(),
        child_caps_read_only(),
    )
    .unwrap();
    let client = StdioMcpClient::spawn_confined(
        Arc::new(principal),
        ConfinementPolicy::new(mock_mcp_server_bin(), "domain-60"),
        ["--fill-stderr"],
        McpClientConfig::default(),
    )
    .await
    .expect("the server must get past its log output");
    client.kill_child().await.expect("kill");
}

#[tokio::test]
async fn dropping_a_client_ends_its_server() {
    if no_sandbox() {
        return;
    }
    let principal = Arc::new(
        McpServerPrincipal::attenuate(
            "dropped",
            SessionId::new(61),
            AuthorizationDomain::new("domain-61").unwrap(),
            parent_caps_read_and_delegate(),
            child_caps_read_only(),
        )
        .unwrap(),
    );
    let client = StdioMcpClient::spawn_confined(
        Arc::clone(&principal),
        ConfinementPolicy::new(mock_mcp_server_bin(), "domain-61"),
        ["--ignore-end-of-input"],
        McpClientConfig::default(),
    )
    .await
    .expect("spawn");
    let pid = client.pid();
    drop(client);
    assert!(wait_until_pid_gone(pid).await, "the server still runs");
    assert!(!principal.is_revoked());
}
