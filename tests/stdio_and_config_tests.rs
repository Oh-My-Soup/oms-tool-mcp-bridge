//! Integration tests for `.mcp.json` discovery & consent gate, confined stdio rich media /
//! `structuredContent`, bounded `notifications/progress`, `notifications/tools/list_changed`
//! catalog refresh, `roots/list` scoping, and bounded auto-reconnect.

#![forbid(unsafe_code)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, probe_confinement_support, process_is_running};
use oms_contracts::{
    AuthorizationDomain, BranchId, ContentBlock, LogicalCallId, SessionId, ToolInvocation,
    ToolProgressUpdate, TurnId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_provider_support::media::{InMemoryImagePayloadResolver, resolve_and_encode_image_ref};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, ProgressReporter, ProgressSink, SdkError, Tool,
    ToolExecutionContext,
};
use oms_tool_mcp_bridge::{
    MAX_MCP_SERVERS, McpAuthorizedRoot, McpBridgedCatalog, McpClientConfig, McpConfigScope,
    McpDiscoveryOptions, McpError, McpReconnectPolicy, McpServerPrincipal, McpTransportClient,
    McpTransportConfig, StdioMcpClient, discover_mcp_configs, discover_mcp_configs_with_options,
    parse_mcp_config_str,
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn mock_mcp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_mcp_server"))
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

#[test]
fn stdio_debug_redacts_command_args_env_and_cwd_secrets() {
    let parsed = parse_mcp_config_str(
        r#"{
            "mcpServers": {
                "secret-stdio": {
                    "type": "stdio",
                    "command": "/opt/${CMD_SECRET}/mcp-server",
                    "args": ["--token", "${ARG_SECRET}"],
                    "env": { "API_KEY": "${ENV_SECRET}" },
                    "cwd": "/srv/${CWD_SECRET}/work"
                }
            }
        }"#,
        McpConfigScope::User,
        Path::new("mcp.json"),
    )
    .unwrap();

    let resolved = parsed
        .servers
        .get("secret-stdio")
        .unwrap()
        .resolve_env_refs(|key| match key {
            "CMD_SECRET" => Some("cmd-tok-111".to_owned()),
            "ARG_SECRET" => Some("arg-tok-222".to_owned()),
            "ENV_SECRET" => Some("env-tok-333".to_owned()),
            "CWD_SECRET" => Some("cwd-tok-444".to_owned()),
            _ => None,
        })
        .unwrap();

    let rendered = format!("{resolved:?}");
    for leaked in [
        "cmd-tok-111",
        "arg-tok-222",
        "env-tok-333",
        "cwd-tok-444",
        "--token",
    ] {
        assert!(
            !rendered.contains(leaked),
            "Stdio Debug leaked `{leaked}`: {rendered}"
        );
    }
    assert!(
        rendered.contains("arg_count: 2"),
        "Stdio Debug should expose arg_count: {rendered}"
    );
    assert!(
        rendered.contains("command: \"[REDACTED]\""),
        "Stdio Debug should redact command: {rendered}"
    );
    assert!(
        rendered.contains("cwd: Some(\"[REDACTED]\")"),
        "Stdio Debug should redact cwd: {rendered}"
    );
}

#[tokio::test]
async fn bridged_tool_omits_image_refs_without_resolver_and_strips_raw_base64() {
    if no_sandbox() {
        return;
    }

    let session_id = SessionId::new(93);
    let principal = make_stdio_principal("no-res-srv", session_id, "domain-no-res", true);
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-no-res");
    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            policy,
            ["--extended-tools"],
            McpClientConfig::default(),
        )
        .await
        .expect("spawn extended mock server"),
    );

    // Without an attached `SharedImageResolver`, no dangling `ImageRef`/`ArtifactRef` or
    // `ToolArtifact` is emitted and raw base64 is stripped from `details_json.raw`.
    let catalog = McpBridgedCatalog::connect(client.clone())
        .await
        .expect("connect catalog without image resolver");
    let rich_tool = catalog
        .get("mcp__no-res-srv__rich_result")
        .await
        .unwrap()
        .expect("rich_result tool registered");
    let out = rich_tool
        .execute(
            make_invocation(session_id, 1, "mcp__no-res-srv__rich_result", json!({})),
            make_ctx_with_sink(1, Arc::new(RecordingProgressSink::new())),
        )
        .await
        .unwrap();

    assert!(
        out.artifacts.is_empty(),
        "must not emit unstored artifacts when no blob store is attached: {:?}",
        out.artifacts
    );
    assert!(
        !out.content_blocks.iter().any(|block| matches!(
            block,
            ContentBlock::ImageRef { .. } | ContentBlock::ArtifactRef { .. }
        )),
        "must not emit dangling ImageRef/ArtifactRef without a resolver: {:?}",
        out.content_blocks
    );
    assert!(
        out.content_blocks.iter().any(
            |block| matches!(block, ContentBlock::Text { text } if text.contains("image/png") && text.contains("omitted"))
        ),
        "expected text omission notice for image/png: {:?}",
        out.content_blocks
    );
    let raw_str = out.details_json["raw"].to_string();
    assert!(
        raw_str.contains("\"data_omitted\":true"),
        "expected raw base64 data to be stripped from details_json.raw: {raw_str}"
    );
    assert!(
        !raw_str.contains("iVBORw0KGgo"),
        "raw base64 image bytes must not be stored in details_json.raw: {raw_str}"
    );

    client.kill_child().await.unwrap();
}

#[test]
fn config_parser_rejects_zero_timeout_in_milliseconds() {
    let err = parse_mcp_config_str(
        r#"{
            "mcpServers": {
                "zero-timeout": {
                    "type": "stdio",
                    "command": "safe-bin",
                    "timeout": 0
                }
            }
        }"#,
        McpConfigScope::User,
        Path::new("mcp.json"),
    )
    .unwrap_err();
    match err {
        McpError::InvalidDescriptor(msg) => {
            assert!(
                msg.contains("milliseconds") && msg.contains(">= 1"),
                "expected clear millisecond timeout error, got: {msg}"
            );
        }
        other => panic!("expected InvalidDescriptor, got {other:?}"),
    }
}

#[tokio::test]
async fn cancelling_a_start_ends_the_server() {
    if no_sandbox() {
        return;
    }
    let principal = make_stdio_principal("mute", SessionId::new(101), "domain-mute", true);
    let start = StdioMcpClient::spawn_confined(
        Arc::clone(&principal),
        ConfinementPolicy::new(mock_mcp_server_bin(), "domain-mute"),
        ["--no-answers"],
        McpClientConfig::default(),
    );
    let started = tokio::time::timeout(Duration::from_millis(300), start).await;
    assert!(started.is_err(), "the server never answers `initialize`");

    let still_running = principal.revoke_parent().await.unwrap();
    assert!(still_running.is_empty(), "{still_running:?}");
}

#[tokio::test]
async fn an_automatic_reconnect_does_not_undo_kill_child() {
    if no_sandbox() {
        return;
    }
    let client = StdioMcpClient::spawn_confined(
        make_stdio_principal("stopped", SessionId::new(102), "domain-stopped", true),
        ConfinementPolicy::new(mock_mcp_server_bin(), "domain-stopped"),
        ["--exit-after-requests=1"],
        McpClientConfig::default().with_reconnect_policy(McpReconnectPolicy {
            max_attempts: 1,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_millis(500),
        }),
    )
    .await
    .expect("spawn");
    client.list_tools().await.expect("first request");
    assert!(wait_until_pid_gone(client.pid()).await);

    // The call finds the server gone and waits before the reconnect. It is stopped meanwhile.
    let (call, killed) = tokio::join!(client.list_tools(), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.kill_child().await
    });
    killed.expect("kill");
    assert!(
        matches!(call, Err(McpError::TransportClosed(_))),
        "{call:?}"
    );
    assert_eq!(client.reconnect_count(), 0);

    client.reconnect().await.expect("an explicit reconnect");
    client.list_tools().await.expect("the server is back");
}

#[tokio::test]
async fn a_reconnect_makes_the_catalog_ask_for_the_tools_again() {
    if no_sandbox() {
        return;
    }
    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            make_stdio_principal("renewed", SessionId::new(103), "domain-renewed", true),
            ConfinementPolicy::new(mock_mcp_server_bin(), "domain-renewed"),
            ["--extended-tools"],
            McpClientConfig::default(),
        )
        .await
        .expect("spawn"),
    );
    client
        .call_tool("toggle_dynamic_tool", json!({}))
        .await
        .expect("add a tool");
    let catalog = McpBridgedCatalog::connect(client.clone())
        .await
        .expect("catalog");
    let name = "mcp__renewed__dynamic_echo";
    assert!(catalog.get(name).await.unwrap().is_some());

    // The new process does not have the tool that the old one added.
    client.reconnect().await.expect("reconnect");
    assert!(catalog.refresh_if_changed().await.unwrap());
    assert!(catalog.get(name).await.unwrap().is_none());
    client.kill_child().await.unwrap();
}

#[test]
fn schema_errors_do_not_repeat_the_config() {
    for config in [
        json!({ "mcpServers": { "api": { "url": "https://a.test", "headers": "Bearer SECRET" } } }),
        json!({ "mcpServers": "SECRET" }),
        json!({ "mcpServers": {}, "disabledServers": "SECRET" }),
    ] {
        let error = parse_mcp_config_str(
            &config.to_string(),
            McpConfigScope::User,
            Path::new("mcp.json"),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("mcp.json"), "{error}");
        assert!(!error.contains("SECRET"), "{error}");
    }
}

#[test]
fn a_secret_in_place_of_a_url_or_type_is_not_repeated() {
    let parse = |server: Value| {
        parse_mcp_config_str(
            &json!({ "mcpServers": { "api": server } }).to_string(),
            McpConfigScope::User,
            Path::new("mcp.json"),
        )
    };
    let config = parse(json!({ "type": "sse", "url": "${TOKEN}" })).unwrap();
    let unresolved = &config.servers["api"];
    for error in [
        parse(json!({ "type": "secret-key", "url": "https://a.test" })).unwrap_err(),
        unresolved
            .resolve_env_refs(|_| Some("secret-key:tail".to_owned()))
            .unwrap_err(),
    ] {
        assert!(!error.to_string().contains("secret-key"), "{error}");
    }

    for url in ["secret-key:tail", "secret-key://tail"] {
        let transport = McpTransportConfig::LegacySse {
            url: url.to_owned(),
            headers: std::collections::BTreeMap::new(),
        };
        let shown = format!("{transport:?}");
        assert!(!shown.contains("secret-key"), "{shown}");
    }
}

#[test]
fn the_maximum_reconnect_delay_also_limits_the_first_attempt() {
    let policy = McpReconnectPolicy {
        max_attempts: 2,
        base_delay: Duration::from_secs(1),
        max_delay: Duration::from_millis(10),
    };
    assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(10));
}
