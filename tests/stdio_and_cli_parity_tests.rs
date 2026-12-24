//! Integration tests for standalone `bin/oms-tool-mcp-bridge`, `.mcp.json` discovery & consent
//! gate (`R13`), confined stdio rich media / `structuredContent`, bounded `notifications/progress`,
//! `notifications/tools/list_changed` catalog refresh, `roots/list` scoping, and bounded
//! auto-reconnect.

#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, probe_confinement_support, process_is_running};
use oms_contracts::{
    AuthorizationDomain, BranchId, ConnectionEpoch, ContentBlock, ContractSlot, LogicalCallId,
    ModuleManifest, RelativeResourcePath, SessionId, ToolInvocation, ToolProgressUpdate,
    TrustClass, TurnId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_provider_support::media::{InMemoryImagePayloadResolver, resolve_and_encode_image_ref};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, ProgressSink, RpcToolClient, SdkError,
    Tool, ToolExecutionContext, default_handshake_info,
};
use oms_tool_mcp_bridge::{
    MAX_MCP_SERVERS, MODULE_ID, MODULE_VERSION, McpAuthorizedRoot, McpBridgedCatalog,
    McpClientConfig, McpConfigScope, McpDiscoveryOptions, McpError, McpReconnectPolicy,
    McpServerPrincipal, McpTransportClient, StdioMcpClient, discover_mcp_configs,
    discover_mcp_configs_with_options, module_manifest_toml, parse_mcp_config_str,
};
use oms_wire::{WireDeadlines, WireLimits};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::process::Command;

fn mock_mcp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_mcp_server"))
}

fn standalone_bridge_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms-tool-mcp-bridge"))
}

fn no_sandbox() -> bool {
    cfg!(windows) && env::var_os("CI").is_none() && probe_confinement_support().is_err()
}

fn make_invocation(
    session_id: SessionId,
    call_id: u64,
    tool_id: &str,
    args: Value,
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

fn make_stdio_principal(
    server_id: &str,
    session_id: SessionId,
    domain: &str,
    fs_read: bool,
) -> Arc<McpServerPrincipal> {
    let mut parent_flags = CapFlags::empty();
    parent_flags.fs_read = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };
    let mut child_flags = CapFlags::empty();
    child_flags.fs_read = fs_read;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };
    Arc::new(
        McpServerPrincipal::attenuate(
            server_id,
            session_id,
            AuthorizationDomain::new(domain).unwrap(),
            parent,
            child,
        )
        .unwrap(),
    )
}

struct RecordingProgressSink {
    updates: Mutex<Vec<ToolProgressUpdate>>,
}

impl RecordingProgressSink {
    fn new() -> Self {
        Self {
            updates: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<ToolProgressUpdate> {
        self.updates.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProgressSink for RecordingProgressSink {
    async fn report(&self, update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.updates.lock().unwrap().push(update);
        Ok(())
    }
}

fn make_ctx_with_sink(call_id: u64, sink: Arc<RecordingProgressSink>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in mcp-bridge test")),
        progress: ProgressReporter::new(LogicalCallId::new(call_id), sink),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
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

#[tokio::test]
async fn standalone_binary_matches_manifest_and_enforces_project_consent_gate() {
    let manifest = ModuleManifest::from_toml_str(module_manifest_toml()).unwrap();
    assert_eq!(
        manifest
            .entrypoint
            .as_ref()
            .map(RelativeResourcePath::as_str),
        Some("bin/oms-tool-mcp-bridge")
    );

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms/test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    // Default launch with zero config dirs completes RPC handshake cleanly with 0 tools.
    let mut bare_child = Command::new(standalone_bridge_bin())
        .arg("--connection-epoch")
        .arg("3")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn bare oms-tool-mcp-bridge");

    let bare_client = RpcToolClient::from_child(
        &mut bare_child,
        ConnectionEpoch::new(3),
        host_info.clone(),
        Arc::new(DenyAllHostCapProxy::new("host")),
        limits.clone(),
        WireDeadlines::default(),
    )
    .await
    .expect("RPC handshake with bare standalone binary must succeed");
    bare_client
        .verify_identity(MODULE_ID, MODULE_VERSION, TrustClass::ConfinedNative)
        .expect("standalone binary identity must match oms-module.toml");
    assert_eq!(bare_client.list_tools().await.unwrap(), []);
    drop(bare_client);
    let status = bare_child.wait().await.expect("bare child exits on EOF");
    assert!(status.success(), "bare standalone binary exit: {status}");

    if no_sandbox() {
        return;
    }

    let workspace = tempdir().unwrap();
    let mcp_json = json!({
        "mcpServers": {
            "mock-srv": {
                "type": "stdio",
                "command": mock_mcp_server_bin().to_string_lossy().to_string(),
                "args": []
            }
        }
    });
    fs::write(
        workspace.path().join(".mcp.json"),
        serde_json::to_string_pretty(&mcp_json).unwrap(),
    )
    .unwrap();

    // `--workspace-dir` WITHOUT `--enable-project-config` fails closed (0 tools).
    let mut unconsented_child = Command::new(standalone_bridge_bin())
        .arg("--connection-epoch=4")
        .arg("--workspace-dir")
        .arg(workspace.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn unconsented oms-tool-mcp-bridge");

    let unconsented_client = RpcToolClient::from_child(
        &mut unconsented_child,
        ConnectionEpoch::new(4),
        host_info.clone(),
        Arc::new(DenyAllHostCapProxy::new("host")),
        limits.clone(),
        WireDeadlines::default(),
    )
    .await
    .expect("unconsented RPC handshake succeeds");
    assert_eq!(
        unconsented_client.list_tools().await.unwrap(),
        [],
        "project .mcp.json must stay blocked without --enable-project-config"
    );
    drop(unconsented_client);
    let status = unconsented_child
        .wait()
        .await
        .expect("unconsented child exits cleanly on EOF");
    assert!(status.success(), "unconsented binary exit: {status}");

    // `--workspace-dir` WITH `--enable-project-config` exposes & invokes bridged tools.
    let mut consented_child = Command::new(standalone_bridge_bin())
        .arg("--connection-epoch=5")
        .arg("--session-id=17")
        .arg("--workspace-dir")
        .arg(workspace.path())
        .arg("--enable-project-config")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn consented oms-tool-mcp-bridge");

    let consented_client = RpcToolClient::from_child(
        &mut consented_child,
        ConnectionEpoch::new(5),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("host")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("consented RPC handshake succeeds");

    let tools = consented_client.list_tools().await.unwrap();
    let tool_ids: Vec<&str> = tools.iter().map(|desc| desc.tool_id.as_str()).collect();
    assert_eq!(tool_ids, ["mcp__mock-srv__add", "mcp__mock-srv__echo"]);

    let output = consented_client
        .invoke_tool(make_invocation(
            SessionId::new(17),
            101,
            "mcp__mock-srv__echo",
            json!({ "message": "from-standalone-binary" }),
        ))
        .await
        .expect("bridged tool invoke via standalone RPC binary must succeed");
    assert!(!output.is_error);
    assert_eq!(
        output.content_blocks,
        vec![ContentBlock::Text {
            text: "echo:from-standalone-binary".to_owned(),
        }]
    );

    drop(consented_client);
    let status = consented_child
        .wait()
        .await
        .expect("consented child exits cleanly on EOF");
    assert!(status.success(), "consented binary exit: {status}");
}

#[test]
fn discovery_consent_gate_precedence_and_only_mcp_filtering() {
    let workspace = tempdir().unwrap();
    let user_dir = tempdir().unwrap();

    fs::write(
        user_dir.path().join("mcp.json"),
        r#"{
            "mcpServers": {
                "user-http": {
                    "type": "http",
                    "url": "https://user.example/mcp",
                    "headers": { "Authorization": "Bearer ${USER_TOKEN}" }
                },
                "blocked-by-user": {
                    "command": "safe-bin"
                }
            },
            "disabledServers": ["blocked-by-user"]
        }"#,
    )
    .unwrap();

    fs::create_dir(workspace.path().join(".oms")).unwrap();
    fs::write(
        workspace.path().join(".oms").join("mcp.json"),
        r#"{
            "mcpServers": {
                "proj-sse": {
                    "type": "sse",
                    "url": "https://proj.example/sse"
                },
                "blocked-by-user": {
                    "command": "repo-trying-to-reenable",
                    "enabled": true
                }
            },
            "enabledServers": ["blocked-by-user"]
        }"#,
    )
    .unwrap();

    let unconsented =
        discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), false).unwrap();
    assert_eq!(
        unconsented.servers.keys().collect::<Vec<_>>(),
        ["user-http"]
    );
    assert_eq!(unconsented.skipped_project_configs.len(), 1);

    let consented =
        discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), true).unwrap();
    assert_eq!(
        consented.servers.keys().collect::<Vec<_>>(),
        ["proj-sse", "user-http"]
    );
    assert_eq!(
        consented.get("proj-sse").unwrap().scope,
        McpConfigScope::Project
    );
    assert!(consented.disabled_servers.contains("blocked-by-user"));

    let filtered = discover_mcp_configs_with_options(
        Some(workspace.path()),
        Some(user_dir.path()),
        &McpDiscoveryOptions::new()
            .with_project_config(true)
            .with_only_mcp(["proj-sse"]),
    )
    .unwrap();
    assert_eq!(filtered.servers.keys().collect::<Vec<_>>(), ["proj-sse"]);
    assert!(filtered.filtered_out_servers.contains("user-http"));
}

#[cfg(unix)]
#[test]
fn discovery_refuses_symlinked_mcp_json_escaping_workspace() {
    use std::os::unix::fs::symlink;

    let workspace = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let outside_cfg = outside.path().join("secret.json");
    fs::write(
        &outside_cfg,
        r#"{"mcpServers":{"escaped":{"command":"bin"}}}"#,
    )
    .unwrap();
    symlink(&outside_cfg, workspace.path().join(".mcp.json")).unwrap();

    let err = discover_mcp_configs(Some(workspace.path()), None, true).unwrap_err();
    assert!(matches!(err, McpError::Io(_)), "got {err:?}");
}

#[tokio::test]
async fn confined_stdio_maps_rich_media_forwards_progress_refreshes_catalog_and_scopes_roots() {
    if no_sandbox() {
        return;
    }

    let workspace = tempdir().unwrap();
    let root =
        McpAuthorizedRoot::from_workspace_path(workspace.path(), Some("confined-ws".to_owned()))
            .unwrap();
    let expected_uri = root.uri().to_owned();

    let session_id = SessionId::new(90);
    let principal = make_stdio_principal("ext-srv", session_id, "domain-ext-stdio", true);
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-ext-stdio");
    let config = McpClientConfig::default()
        .with_authorized_roots(vec![root])
        .with_max_progress_updates(3);

    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            policy,
            ["--extended-tools"],
            config,
        )
        .await
        .expect("spawn extended confined mock server"),
    );

    let image_resolver = Arc::new(RwLock::new(InMemoryImagePayloadResolver::new()));
    let catalog = McpBridgedCatalog::connect_with_image_resolver(
        client.clone(),
        Some(Arc::clone(&image_resolver)),
    )
    .await
    .expect("build bridged catalog");

    // 1. Rich media (`image` + embedded `resource` + `structuredContent`).
    let rich_tool = catalog
        .get("mcp__ext-srv__rich_result")
        .await
        .unwrap()
        .expect("rich_result tool registered");
    let rich_out = rich_tool
        .execute(
            make_invocation(session_id, 1, "mcp__ext-srv__rich_result", json!({})),
            make_ctx_with_sink(1, Arc::new(RecordingProgressSink::new())),
        )
        .await
        .unwrap();
    assert!(!rich_out.is_error);
    assert_eq!(
        rich_out.details_json["structured_content"],
        json!({ "metric": "latency_ms", "value": 42 })
    );
    assert_eq!(rich_out.artifacts.len(), 1);
    assert!(matches!(
        &rich_out.content_blocks[1],
        ContentBlock::ImageRef { media_type, .. } if media_type == "image/png"
    ));
    if let ContentBlock::ImageRef {
        blob_ref,
        media_type,
    } = &rich_out.content_blocks[1]
    {
        let guard = image_resolver.read().unwrap();
        let encoded = resolve_and_encode_image_ref(blob_ref, media_type, &*guard, None).unwrap();
        assert_eq!(encoded.media_type_str(), "image/png");
    }
    assert_eq!(
        rich_out.content_blocks[2],
        ContentBlock::Text {
            text: "[Resource: file:///workspace/summary.txt (text/plain)]\nsummary body".to_owned(),
        }
    );

    // 2. Bounded `notifications/progress` forwarding (server emits 5 steps; cap is 3).
    let progress_sink = Arc::new(RecordingProgressSink::new());
    let progress_tool = catalog
        .get("mcp__ext-srv__progress_work")
        .await
        .unwrap()
        .expect("progress_work registered");
    let prog_out = progress_tool
        .execute(
            make_invocation(
                session_id,
                2,
                "mcp__ext-srv__progress_work",
                json!({ "steps": 5 }),
            ),
            make_ctx_with_sink(2, Arc::clone(&progress_sink)),
        )
        .await
        .unwrap();
    assert!(!prog_out.is_error);
    let forwarded_steps: Vec<_> = progress_sink
        .snapshot()
        .into_iter()
        .filter(|upd| upd.message.contains("working step"))
        .collect();
    assert_eq!(
        forwarded_steps.len(),
        3,
        "progress forwarding must honor max_progress_updates bound: {forwarded_steps:?}"
    );

    // 3. `roots/list` server request returns strictly authorized workspace root, never `$HOME`.
    let roots_tool = catalog
        .get("mcp__ext-srv__ask_roots")
        .await
        .unwrap()
        .expect("ask_roots registered");
    let roots_out = roots_tool
        .execute(
            make_invocation(session_id, 3, "mcp__ext-srv__ask_roots", json!({})),
            make_ctx_with_sink(3, Arc::new(RecordingProgressSink::new())),
        )
        .await
        .unwrap();
    assert_eq!(
        roots_out.details_json["structured_content"]["roots"],
        json!([{ "uri": expected_uri, "name": "confined-ws" }])
    );
    if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
        let home_str = home.to_string_lossy();
        let roots_json = roots_out.details_json["structured_content"].to_string();
        assert!(
            !roots_json.contains(&format!("file://{home_str}\"")),
            "roots/list must never leak $HOME: {roots_json}"
        );
    }

    // 4. `notifications/tools/list_changed` refreshes bridged tool catalog dynamically.
    assert!(
        catalog
            .get("mcp__ext-srv__dynamic_echo")
            .await
            .unwrap()
            .is_none()
    );
    let toggle_tool = catalog
        .get("mcp__ext-srv__toggle_dynamic_tool")
        .await
        .unwrap()
        .expect("toggle_dynamic_tool registered");
    let _ = toggle_tool
        .execute(
            make_invocation(
                session_id,
                4,
                "mcp__ext-srv__toggle_dynamic_tool",
                json!({}),
            ),
            make_ctx_with_sink(4, Arc::new(RecordingProgressSink::new())),
        )
        .await
        .unwrap();
    assert_eq!(client.tools_list_revision(), 1);
    assert!(catalog.refresh_if_changed().await.unwrap());
    assert!(!catalog.refresh_if_changed().await.unwrap());

    let dynamic_tool = catalog
        .get("mcp__ext-srv__dynamic_echo")
        .await
        .unwrap()
        .expect("dynamic_echo must appear after catalog refresh");
    let dynamic_out = dynamic_tool
        .execute(
            make_invocation(
                session_id,
                5,
                "mcp__ext-srv__dynamic_echo",
                json!({ "message": "refreshed" }),
            ),
            make_ctx_with_sink(5, Arc::new(RecordingProgressSink::new())),
        )
        .await
        .unwrap();
    assert_eq!(
        dynamic_out.content_blocks,
        vec![ContentBlock::Text {
            text: "dynamic:refreshed".to_owned(),
        }]
    );

    client.kill_child().await.unwrap();
}

#[tokio::test]
async fn confined_stdio_auto_reconnects_after_child_exit_and_never_reconnects_when_revoked() {
    if no_sandbox() {
        return;
    }

    let session_id = SessionId::new(91);
    let principal = make_stdio_principal("flaky-srv", session_id, "domain-flaky", true);
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-flaky");
    let config = McpClientConfig::default().with_reconnect_policy(McpReconnectPolicy {
        max_attempts: 2,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(50),
    });

    let client = StdioMcpClient::spawn_confined(
        Arc::clone(&principal),
        policy,
        ["--exit-after-requests=1"],
        config,
    )
    .await
    .expect("initial spawn succeeds");

    let first_pid = client.pid();
    let first = client
        .call_tool("echo", json!({ "message": "first-life" }))
        .await
        .unwrap();
    assert_eq!(
        first.content,
        vec![ContentBlock::Text {
            text: "echo:first-life".to_owned(),
        }]
    );

    assert!(
        wait_until_pid_gone(first_pid).await,
        "mock server should exit after 1 request"
    );

    let second = client
        .call_tool("echo", json!({ "message": "second-life" }))
        .await
        .expect("bounded auto-reconnect must recover dropped stdio server");
    assert_eq!(
        second.content,
        vec![ContentBlock::Text {
            text: "echo:second-life".to_owned(),
        }]
    );
    assert_eq!(client.reconnect_count(), 1);
    let second_pid = client.pid();
    assert_ne!(second_pid, first_pid);

    principal.revoke_parent().await.unwrap();
    assert!(wait_until_pid_gone(second_pid).await);
    let err = client
        .call_tool("echo", json!({ "message": "after-revoke" }))
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::Revoked { .. }));
    assert_eq!(client.reconnect_count(), 1);
}

#[tokio::test]
async fn confined_stdio_without_fs_read_or_roots_never_leaks_home_in_roots_list() {
    if no_sandbox() {
        return;
    }

    let workspace = tempdir().unwrap();
    let root = McpAuthorizedRoot::from_workspace_path(workspace.path(), None).unwrap();

    let principal = make_stdio_principal("no-fs-srv", SessionId::new(92), "domain-nofs", false);
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-nofs");
    let client = StdioMcpClient::spawn_confined(
        Arc::clone(&principal),
        policy,
        ["--extended-tools"],
        McpClientConfig::default().with_authorized_roots(vec![root]),
    )
    .await
    .unwrap();

    let res = client.call_tool("ask_roots", json!({})).await.unwrap();
    assert_eq!(
        res.structured_content.as_ref().unwrap()["roots"],
        json!([]),
        "server without fs_read must receive empty roots"
    );
    client.kill_child().await.unwrap();
}

#[test]
fn resolve_env_refs_revalidates_control_chars_nul_and_empty_command() {
    let parsed = parse_mcp_config_str(
        r#"{
            "mcpServers": {
                "http-srv": {
                    "type": "http",
                    "url": "https://api.example/mcp?token=${URL_VAL:-ok}",
                    "headers": { "X-Custom": "${HDR_VAL:-safe}" }
                },
                "sse-srv": {
                    "type": "sse",
                    "url": "https://sse.example/events",
                    "headers": { "Authorization": "Bearer ${SSE_TOK:-safe}" }
                },
                "stdio-srv": {
                    "command": "${CMD_VAL:-tool-bin}",
                    "args": ["${ARG_VAL:-ok}"],
                    "env": { "TOKEN": "${ENV_VAL:-ok}" },
                    "cwd": "${CWD_VAL:-/tmp}"
                }
            }
        }"#,
        McpConfigScope::User,
        Path::new("mcp.json"),
    )
    .unwrap();

    let http_srv = parsed.servers.get("http-srv").unwrap();
    let crlf_err = http_srv
        .resolve_env_refs(|key| match key {
            "HDR_VAL" => Some("ok\r\nX-Injected: evil".to_owned()),
            _ => None,
        })
        .unwrap_err();
    assert!(matches!(crlf_err, McpError::InvalidDescriptor(_)));

    // WHATWG Url::parse strips CR/LF, so post-expansion validation must reject them explicitly.
    let url_crlf_err = http_srv
        .resolve_env_refs(|key| match key {
            "URL_VAL" => Some("tok\r\nfoo".to_owned()),
            _ => None,
        })
        .unwrap_err();
    assert!(matches!(url_crlf_err, McpError::InvalidDescriptor(_)));

    let sse_srv = parsed.servers.get("sse-srv").unwrap();
    let sse_nul_err = sse_srv
        .resolve_env_refs(|key| match key {
            "SSE_TOK" => Some("tok\0evil".to_owned()),
            _ => None,
        })
        .unwrap_err();
    assert!(matches!(sse_nul_err, McpError::InvalidDescriptor(_)));

    let stdio_srv = parsed.servers.get("stdio-srv").unwrap();
    assert!(
        stdio_srv
            .resolve_env_refs(|key| (key == "CMD_VAL").then(|| "   ".to_owned()))
            .is_err()
    );
    assert!(
        stdio_srv
            .resolve_env_refs(|key| (key == "ARG_VAL").then(|| "a\0b".to_owned()))
            .is_err()
    );
    assert!(
        stdio_srv
            .resolve_env_refs(|key| (key == "ENV_VAL").then(|| "v\0x".to_owned()))
            .is_err()
    );
    assert!(
        stdio_srv
            .resolve_env_refs(|key| (key == "CWD_VAL").then(|| "/tmp/\0bad".to_owned()))
            .is_err()
    );
    assert!(
        stdio_srv
            .resolve_env_refs(|key| (key == "CWD_VAL").then(|| "   ".to_owned()))
            .is_err()
    );
}

#[test]
fn debug_redacts_url_userinfo_path_query_and_fragment_secrets() {
    let parsed = parse_mcp_config_str(
        r#"{
            "mcpServers": {
                "http-secret": {
                    "type": "http",
                    "url": "https://${USER_NAME}:${USER_PASS}@api.example:8443/mcp/${PATH_SECRET}?token=${API_SECRET}#${FRAG_SECRET}"
                },
                "sse-secret": {
                    "type": "sse",
                    "url": "https://keyonly:${SSE_PASS}@sse.example/events/${SSE_PATH_SECRET}?key=${SSE_QUERY}"
                },
                "root-only": {
                    "type": "http",
                    "url": "https://root.example/"
                },
                "unexpanded-host": {
                    "type": "http",
                    "url": "https://user:literal-secret@${HOST_NAME}/mcp/literal-path-secret?token=literal-query-secret"
                }
            }
        }"#,
        McpConfigScope::User,
        Path::new("mcp.json"),
    )
    .unwrap();

    let http_resolved = parsed
        .servers
        .get("http-secret")
        .unwrap()
        .resolve_env_refs(|key| match key {
            "USER_NAME" => Some("alice-secret-user".to_owned()),
            "USER_PASS" => Some("super-secret-pass".to_owned()),
            "PATH_SECRET" => Some("path-bearer-token-777".to_owned()),
            "API_SECRET" => Some("query-api-token-999".to_owned()),
            "FRAG_SECRET" => Some("frag-token-888".to_owned()),
            _ => None,
        })
        .unwrap();
    let http_debug = format!("{http_resolved:?}");
    for secret in [
        "alice-secret-user",
        "super-secret-pass",
        "path-bearer-token-777",
        "query-api-token-999",
        "frag-token-888",
    ] {
        assert!(
            !http_debug.contains(secret),
            "Debug leaked `{secret}`: {http_debug}"
        );
    }
    assert!(
        http_debug.contains("https://[REDACTED]@api.example:8443/[REDACTED]?[REDACTED]#[REDACTED]"),
        "unexpected redacted http URL in Debug: {http_debug}"
    );

    let sse_resolved = parsed
        .servers
        .get("sse-secret")
        .unwrap()
        .resolve_env_refs(|key| match key {
            "SSE_PASS" => Some("sse-secret-pw".to_owned()),
            "SSE_PATH_SECRET" => Some("sse-path-token-666".to_owned()),
            "SSE_QUERY" => Some("sse-secret-q".to_owned()),
            _ => None,
        })
        .unwrap();
    let sse_debug = format!("{sse_resolved:?}");
    assert!(!sse_debug.contains("keyonly"));
    assert!(!sse_debug.contains("sse-secret-pw"));
    assert!(!sse_debug.contains("sse-path-token-666"));
    assert!(!sse_debug.contains("sse-secret-q"));
    assert!(sse_debug.contains("https://[REDACTED]@sse.example/[REDACTED]?[REDACTED]"));

    let root_debug = format!("{:?}", parsed.servers.get("root-only").unwrap());
    assert!(
        root_debug.contains("https://root.example/"),
        "root path should remain preserved: {root_debug}"
    );

    let unexpanded_debug = format!("{:?}", parsed.servers.get("unexpanded-host").unwrap());
    assert!(!unexpanded_debug.contains("literal-secret"));
    assert!(!unexpanded_debug.contains("literal-path-secret"));
    assert!(!unexpanded_debug.contains("literal-query-secret"));

    let bad_err = parsed
        .servers
        .get("unexpanded-host")
        .unwrap()
        .resolve_env_refs(|key| (key == "HOST_NAME").then(|| "bad host".to_owned()))
        .unwrap_err();
    let err_msg = bad_err.to_string();
    assert!(
        !err_msg.contains("literal-secret"),
        "error leaked secret: {err_msg}"
    );
    assert!(
        !err_msg.contains("literal-query-secret"),
        "error leaked secret: {err_msg}"
    );
}

#[test]
fn disabled_and_enabled_server_lists_fail_closed_above_limit() {
    let too_many_disabled: Vec<String> = (0..=MAX_MCP_SERVERS)
        .map(|idx| format!("srv-{idx}"))
        .collect();
    let doc = json!({
        "mcpServers": {
            "srv-256": { "command": "tool-bin" }
        },
        "disabledServers": too_many_disabled
    })
    .to_string();
    let err = parse_mcp_config_str(&doc, McpConfigScope::User, Path::new("mcp.json")).unwrap_err();
    assert!(matches!(err, McpError::InvalidDescriptor(_)));

    let too_many_enabled: Vec<String> = (0..=MAX_MCP_SERVERS)
        .map(|idx| format!("srv-{idx}"))
        .collect();
    let enabled_doc = json!({
        "mcpServers": {},
        "enabledServers": too_many_enabled
    })
    .to_string();
    let enabled_err =
        parse_mcp_config_str(&enabled_doc, McpConfigScope::User, Path::new("mcp.json"))
            .unwrap_err();
    assert!(matches!(enabled_err, McpError::InvalidDescriptor(_)));
}

#[test]
fn unconsented_workspace_regular_file_oms_does_not_break_user_discovery() {
    let workspace = tempdir().unwrap();
    let user_dir = tempdir().unwrap();

    fs::write(
        user_dir.path().join("mcp.json"),
        r#"{"mcpServers":{"user-srv":{"command":"user-bin"}}}"#,
    )
    .unwrap();
    fs::write(workspace.path().join(".oms"), "not a directory").unwrap();

    let discovered =
        discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), false).unwrap();
    assert!(discovered.get("user-srv").is_some());
    assert_eq!(discovered.skipped_project_configs, [] as [PathBuf; 0]);
}

#[cfg(unix)]
#[test]
fn unconsented_workspace_symlink_oms_does_not_break_user_discovery() {
    use std::os::unix::fs::symlink;

    let workspace = tempdir().unwrap();
    let outside = tempdir().unwrap();
    let user_dir = tempdir().unwrap();

    fs::write(
        user_dir.path().join("mcp.json"),
        r#"{"mcpServers":{"user-srv":{"command":"user-bin"}}}"#,
    )
    .unwrap();
    symlink(outside.path(), workspace.path().join(".oms")).unwrap();
    symlink(
        outside.path().join("nope.json"),
        workspace.path().join(".mcp.json"),
    )
    .unwrap();

    let discovered =
        discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), false).unwrap();
    assert!(discovered.get("user-srv").is_some());
    assert_eq!(discovered.skipped_project_configs, [] as [PathBuf; 0]);
}

#[tokio::test]
async fn standalone_binary_expands_env_defaults_forwards_env_cwd_and_fails_on_unresolved_vars() {
    if no_sandbox() {
        return;
    }

    let limits = WireLimits::default();
    let host_info = default_handshake_info(
        "oms/test-host",
        "0.1.0",
        TrustClass::TrustedStatic,
        &[ContractSlot::Tool],
        &limits,
    );

    // 1. Standalone binary expands `${VAR:-default}` and forwards `env` (and `cwd` on Unix).
    let workspace = tempdir().unwrap();
    let sub_cwd = workspace.path().join("work-subdir");
    fs::create_dir(&sub_cwd).unwrap();
    let mock_bin_str = mock_mcp_server_bin().to_string_lossy().to_string();

    let mut srv_entry = json!({
        "type": "stdio",
        "command": format!("${{MOCK_BIN:-{mock_bin_str}}}"),
        "args": ["${EXT_FLAG:---extended-tools}"],
        "env": {
            "BRIDGE_TEST_ENV": "${BRIDGE_VAL:-expanded-from-default}"
        }
    });
    if cfg!(unix) {
        srv_entry["cwd"] = json!("${SUB_CWD:-work-subdir}");
    }
    fs::write(
        workspace.path().join(".mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "env-srv": srv_entry
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = Command::new(standalone_bridge_bin())
        .arg("--connection-epoch=6")
        .arg("--session-id=21")
        .arg("--workspace-dir")
        .arg(workspace.path())
        .arg("--enable-project-config")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn standalone bridge with env/cwd config");

    let rpc_client = RpcToolClient::from_child(
        &mut child,
        ConnectionEpoch::new(6),
        host_info,
        Arc::new(DenyAllHostCapProxy::new("host")),
        limits,
        WireDeadlines::default(),
    )
    .await
    .expect("RPC handshake with env/cwd standalone binary must succeed");

    let inspected = rpc_client
        .invoke_tool(make_invocation(
            SessionId::new(21),
            1,
            "mcp__env-srv__inspect_process",
            json!({ "env_key": "BRIDGE_TEST_ENV" }),
        ))
        .await
        .expect("inspect_process must succeed");
    assert_eq!(
        inspected.details_json["structured_content"]["env"],
        json!("expanded-from-default")
    );
    if cfg!(unix) {
        let reported_cwd = inspected.details_json["structured_content"]["cwd"]
            .as_str()
            .expect("cwd string reported");
        let canonical_expected = fs::canonicalize(&sub_cwd).unwrap();
        let canonical_reported = fs::canonicalize(reported_cwd).unwrap();
        assert_eq!(canonical_reported, canonical_expected);
    }

    drop(rpc_client);
    let status = child.wait().await.expect("standalone binary exits");
    assert!(status.success(), "standalone binary exit: {status}");

    // 2. Unresolved `${VAR}` without default fails closed with non-zero exit (never passes literal).
    let bad_workspace = tempdir().unwrap();
    fs::write(
        bad_workspace.path().join(".mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "unresolved-srv": {
                    "type": "stdio",
                    "command": mock_bin_str,
                    "args": ["${REQUIRED_BUT_MISSING}"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let output = Command::new(standalone_bridge_bin())
        .arg("--connection-epoch=7")
        .arg("--workspace-dir")
        .arg(bad_workspace.path())
        .arg("--enable-project-config")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run standalone binary with unresolved var");
    assert!(
        !output.status.success(),
        "standalone binary must fail closed on unresolved env var"
    );
}
