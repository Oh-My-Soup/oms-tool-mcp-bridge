//! `oms-tool-mcp-bridge` — Standalone confined Protobuf stdio RPC server binary matching
//! `oms-module.toml` (`entrypoint = "bin/oms-tool-mcp-bridge"`, RFC-0001 v5 §4.4 Slot 3, §7.7).
//!
//! # Security Guarantees
//! - `#![forbid(unsafe_code)]`
//! - Zero ambient config discovery: unless `--workspace-dir` or `--user-config-dir` is
//!   explicitly provided, starts cleanly with an empty bridged tool surface without touching
//!   `$HOME` or the current working directory.
//! - Project-scoped `.mcp.json` / `mcp.json` configs are strictly skipped fail-closed unless
//!   `--enable-project-config` is explicitly supplied (`R13`).
//! - Any configured stdio MCP server is spawned strictly through `oms-confinement` under an
//!   attenuated `McpServerPrincipal` and revoked cleanly on server shutdown.

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stderr,
    reason = "startup and exit diagnostics go to stderr; stdout carries only RPC frames"
)]

use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use oms_confinement::ConfinementPolicy;
use oms_contracts::{AuthorizationDomain, ConnectionEpoch, SessionId};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{SdkError, Tool, parse_connection_epoch, run_stdio_server};
use oms_tool_mcp_bridge::{
    McpAuthorizedRoot, McpBridgedTool, McpClientConfig, McpConfigScope, McpDiscoveryOptions,
    McpError, McpServerConfig, McpServerPrincipal, McpTransportClient, McpTransportConfig,
    StdioMcpClient, build_rpc_server, discover_mcp_configs_with_options, parse_only_mcp_list,
};

#[derive(Debug, PartialEq, Eq)]
struct CliOptions {
    connection_epoch: ConnectionEpoch,
    session_id: SessionId,
    workspace_dir: Option<PathBuf>,
    user_config_dir: Option<PathBuf>,
    enable_project_config: bool,
    only_mcp: Option<BTreeSet<String>>,
}

fn parse_session_id(raw: &str) -> Result<SessionId, String> {
    let val: u64 = raw
        .parse()
        .map_err(|err| format!("invalid --session-id `{raw}`: {err}"))?;
    if val == 0 {
        return Err("--session-id must be >= 1".to_owned());
    }
    Ok(SessionId::new(val))
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().skip(1);
    let mut connection_epoch = ConnectionEpoch::initial();
    let mut session_id = SessionId::initial();
    let mut workspace_dir: Option<PathBuf> = None;
    let mut user_config_dir: Option<PathBuf> = None;
    let mut enable_project_config = false;
    let mut only_mcp: Option<BTreeSet<String>> = None;

    while let Some(arg) = iter.next() {
        if arg == "--connection-epoch" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --connection-epoch".to_owned())?;
            connection_epoch = parse_connection_epoch(&val)?;
        } else if let Some(val) = arg.strip_prefix("--connection-epoch=") {
            connection_epoch = parse_connection_epoch(val)?;
        } else if arg == "--session-id" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --session-id".to_owned())?;
            session_id = parse_session_id(&val)?;
        } else if let Some(val) = arg.strip_prefix("--session-id=") {
            session_id = parse_session_id(val)?;
        } else if arg == "--workspace-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --workspace-dir".to_owned())?;
            workspace_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--workspace-dir=") {
            workspace_dir = Some(PathBuf::from(val));
        } else if arg == "--user-config-dir" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --user-config-dir".to_owned())?;
            user_config_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--user-config-dir=") {
            user_config_dir = Some(PathBuf::from(val));
        } else if arg == "--enable-project-config" {
            enable_project_config = true;
        } else if arg == "--only-mcp" {
            let val = iter
                .next()
                .ok_or_else(|| "missing value for --only-mcp".to_owned())?;
            only_mcp
                .get_or_insert_with(BTreeSet::new)
                .extend(parse_only_mcp_list(&val));
        } else if let Some(val) = arg.strip_prefix("--only-mcp=") {
            only_mcp
                .get_or_insert_with(BTreeSet::new)
                .extend(parse_only_mcp_list(val));
        } else {
            return Err(format!("unknown argument `{arg}`"));
        }
    }

    Ok(CliOptions {
        connection_epoch,
        session_id,
        workspace_dir,
        user_config_dir,
        enable_project_config,
        only_mcp,
    })
}

struct PreparedStdioLaunch {
    policy: ConfinementPolicy,
    args: Vec<String>,
    client_cfg: McpClientConfig,
}

fn resolve_stdio_working_dir(
    cwd: PathBuf,
    scope: McpConfigScope,
    source_path: &Path,
    workspace_dir: Option<&Path>,
    user_config_dir: Option<&Path>,
) -> PathBuf {
    if cwd.is_absolute() {
        return cwd;
    }
    let base = match scope {
        McpConfigScope::Project => workspace_dir.or_else(|| source_path.parent()),
        McpConfigScope::User => user_config_dir.or_else(|| source_path.parent()),
    };
    match base {
        Some(root) => root.join(cwd),
        None => cwd,
    }
}

fn prepare_stdio_launch(
    server_cfg: &McpServerConfig,
    auth_domain: &AuthorizationDomain,
    authorized_roots: &[McpAuthorizedRoot],
    workspace_dir: Option<&Path>,
    user_config_dir: Option<&Path>,
) -> Result<Option<PreparedStdioLaunch>, McpError> {
    if !matches!(server_cfg.transport, McpTransportConfig::Stdio { .. }) {
        // Brokered HTTP/SSE transports require an in-process Host HttpCredentialBroker.
        return Ok(None);
    }

    // Resolve `${VAR:-default}` placeholders and fail closed on any unresolved `${VAR}` without
    // reading ambient process environment (`CS-34`, `R13`).
    let resolved_cfg = server_cfg.resolve_env_refs(|_| None)?;
    let McpTransportConfig::Stdio {
        command,
        args,
        env,
        cwd,
    } = resolved_cfg.transport
    else {
        return Ok(None);
    };

    let mut policy =
        ConfinementPolicy::new(PathBuf::from(command), auth_domain.as_str()).with_allowed_env(env);
    if let Some(dir) = cwd {
        let resolved_dir = resolve_stdio_working_dir(
            dir,
            resolved_cfg.scope,
            &resolved_cfg.source_path,
            workspace_dir,
            user_config_dir,
        );
        // Grant read-only access to the working directory when it lies inside the authorized
        // workspace root so macOS Seatbelt allows `getcwd()` (`open(".", O_RDONLY)` + `F_GETPATH`)
        // without granting access outside the workspace.
        if let Some(ws) = workspace_dir {
            if let (Ok(canon_ws), Ok(canon_dir)) = (
                std::fs::canonicalize(ws),
                std::fs::canonicalize(&resolved_dir),
            ) {
                if canon_dir.starts_with(&canon_ws) {
                    policy = policy.with_read_only_path(canon_dir);
                }
            }
        }
        policy = policy.with_working_dir(resolved_dir);
    }

    let mut client_cfg =
        McpClientConfig::default().with_authorized_roots(authorized_roots.to_vec());
    if let Some(timeout_ms) = resolved_cfg.timeout_ms {
        if timeout_ms > 0 {
            client_cfg = client_cfg.with_request_timeout(Duration::from_millis(timeout_ms));
        }
    }

    Ok(Some(PreparedStdioLaunch {
        policy,
        args,
        client_cfg,
    }))
}

async fn revoke_all_principals(principals: Vec<Arc<McpServerPrincipal>>) {
    for principal in principals {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort shutdown cleanup of confined child MCP servers"
        )]
        let _ = principal.revoke_parent().await;
    }
}

async fn setup_bridged_tools(
    opts: &CliOptions,
    principals: &mut Vec<Arc<McpServerPrincipal>>,
) -> Result<Vec<Arc<dyn Tool>>, SdkError> {
    let mut bridged_tools: Vec<Arc<dyn Tool>> = Vec::new();

    if opts.workspace_dir.is_none() && opts.user_config_dir.is_none() {
        return Ok(bridged_tools);
    }

    let mut discovery_opts =
        McpDiscoveryOptions::new().with_project_config(opts.enable_project_config);
    discovery_opts.only_mcp = opts.only_mcp.clone();

    let discovered = discover_mcp_configs_with_options(
        opts.workspace_dir.as_deref(),
        opts.user_config_dir.as_deref(),
        &discovery_opts,
    )
    .map_err(SdkError::from)?;

    let authorized_roots = match &opts.workspace_dir {
        Some(ws_path) => match McpAuthorizedRoot::from_workspace_path(ws_path, None) {
            Ok(root) => vec![root],
            Err(err) => {
                eprintln!("oms-tool-mcp-bridge: skipping invalid workspace root: {err}");
                Vec::new()
            }
        },
        None => Vec::new(),
    };

    for (server_name, server_cfg) in discovered.servers {
        let auth_domain = AuthorizationDomain::new(format!(
            "mcp-bin-{}-{}",
            opts.session_id.as_u64(),
            server_name
        ))?;

        let Some(launch) = prepare_stdio_launch(
            &server_cfg,
            &auth_domain,
            &authorized_roots,
            opts.workspace_dir.as_deref(),
            opts.user_config_dir.as_deref(),
        )
        .map_err(SdkError::from)?
        else {
            continue;
        };

        let mut parent_flags = CapFlags::empty();
        parent_flags.fs_read = true;
        parent_flags.delegate = true;
        let parent_caps = CapabilitySet {
            flags: parent_flags,
            resource_scope: ResourceScope::Single(1),
            secret_scope: ResourceScope::Empty,
        };
        let mut child_flags = CapFlags::empty();
        child_flags.fs_read = true;
        let child_caps = CapabilitySet {
            flags: child_flags,
            resource_scope: ResourceScope::Single(1),
            secret_scope: ResourceScope::Empty,
        };

        let principal = Arc::new(
            McpServerPrincipal::attenuate(
                &server_name,
                opts.session_id,
                auth_domain,
                parent_caps,
                child_caps,
            )
            .map_err(SdkError::from)?,
        );

        let client = Arc::new(
            StdioMcpClient::spawn_confined(
                Arc::clone(&principal),
                launch.policy,
                launch.args,
                launch.client_cfg,
            )
            .await
            .map_err(SdkError::from)?,
        );
        principals.push(principal);

        let tool_infos = client.list_tools().await.map_err(SdkError::from)?;
        for info in tool_infos {
            let bridged = McpBridgedTool::new(client.clone(), info).map_err(SdkError::from)?;
            bridged_tools.push(Arc::new(bridged));
        }
    }

    Ok(bridged_tools)
}

async fn run_bridge_server(opts: CliOptions) -> Result<(), SdkError> {
    let mut principals: Vec<Arc<McpServerPrincipal>> = Vec::new();

    let bridged_tools = match setup_bridged_tools(&opts, &mut principals).await {
        Ok(tools) => tools,
        Err(err) => {
            revoke_all_principals(principals).await;
            return Err(err);
        }
    };

    let serve_result = build_rpc_server(bridged_tools)
        .serve_stdio(opts.connection_epoch)
        .await;

    revoke_all_principals(principals).await;

    serve_result
}

fn main() -> ExitCode {
    let opts = match parse_cli_args(env::args()) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("oms-tool-mcp-bridge: {msg}");
            return ExitCode::from(2);
        }
    };

    run_stdio_server("oms-tool-mcp-bridge", run_bridge_server(opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn cli_arg_parsing_defaults_fail_closed_and_parses_all_flags() {
        let defaults = parse_cli_args(args(&["oms-tool-mcp-bridge"])).unwrap();
        assert_eq!(defaults.connection_epoch, ConnectionEpoch::initial());
        assert_eq!(defaults.session_id, SessionId::initial());
        assert!(defaults.workspace_dir.is_none());
        assert!(defaults.user_config_dir.is_none());
        assert!(!defaults.enable_project_config);
        assert!(defaults.only_mcp.is_none());

        let full = parse_cli_args(args(&[
            "oms-tool-mcp-bridge",
            "--connection-epoch",
            "7",
            "--session-id=42",
            "--workspace-dir",
            "/tmp/ws",
            "--user-config-dir=/tmp/user",
            "--enable-project-config",
            "--only-mcp",
            "alpha,beta",
            "--only-mcp=gamma",
        ]))
        .unwrap();
        assert_eq!(full.connection_epoch, ConnectionEpoch::new(7));
        assert_eq!(full.session_id, SessionId::new(42));
        assert_eq!(full.workspace_dir, Some(PathBuf::from("/tmp/ws")));
        assert_eq!(full.user_config_dir, Some(PathBuf::from("/tmp/user")));
        assert!(full.enable_project_config);
        assert_eq!(
            full.only_mcp,
            Some(BTreeSet::from([
                "alpha".to_owned(),
                "beta".to_owned(),
                "gamma".to_owned()
            ]))
        );

        assert!(parse_cli_args(args(&["oms-tool-mcp-bridge", "--connection-epoch", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-mcp-bridge", "--session-id", "0"])).is_err());
        assert!(parse_cli_args(args(&["oms-tool-mcp-bridge", "--unknown"])).is_err());
    }

    #[test]
    fn stdio_launch_expands_defaults_applies_env_cwd_and_fails_closed_on_unresolved_vars() {
        use oms_tool_mcp_bridge::parse_mcp_config_str;

        let parsed = parse_mcp_config_str(
            r#"{
                "mcpServers": {
                    "resolved": {
                        "type": "stdio",
                        "command": "${BIN:-/usr/local/bin/mock-mcp}",
                        "args": ["--mode=${MODE:-fast}"],
                        "env": {
                            "GREETING": "${GREET:-hello-default}"
                        },
                        "cwd": "${SUBDIR:-sub/work}"
                    },
                    "unresolved": {
                        "type": "stdio",
                        "command": "/usr/local/bin/mock-mcp",
                        "args": ["${MUST_BE_PROVIDED}"]
                    },
                    "remote-http": {
                        "type": "http",
                        "url": "https://api.example/mcp",
                        "headers": { "Authorization": "Bearer ${HOST_ONLY_SECRET}" }
                    }
                }
            }"#,
            McpConfigScope::Project,
            Path::new("/ws/.mcp.json"),
        )
        .unwrap();

        let domain = AuthorizationDomain::new("test-domain").unwrap();

        // 1. Defaults expand, env and relative cwd are forwarded onto ConfinementPolicy.
        let launch = prepare_stdio_launch(
            parsed.servers.get("resolved").unwrap(),
            &domain,
            &[],
            Some(Path::new("/ws")),
            None,
        )
        .unwrap()
        .expect("stdio server produces a launch plan");
        assert_eq!(
            launch.policy.exec_path,
            PathBuf::from("/usr/local/bin/mock-mcp")
        );
        assert_eq!(launch.args, vec!["--mode=fast".to_owned()]);
        assert_eq!(
            launch.policy.allowed_env,
            vec![("GREETING".to_owned(), "hello-default".to_owned())]
        );
        assert_eq!(
            launch.policy.working_dir,
            Some(PathBuf::from("/ws/sub/work"))
        );

        // 2. Unresolved `${VAR}` without default fails closed (never passes literal `${...}`).
        let err = prepare_stdio_launch(
            parsed.servers.get("unresolved").unwrap(),
            &domain,
            &[],
            Some(Path::new("/ws")),
            None,
        )
        .err()
        .expect("unresolved env var must fail closed");
        assert!(matches!(err, McpError::InvalidDescriptor(_)));

        // 3. Non-stdio HTTP/SSE transports are skipped without triggering unresolved-env errors.
        let skipped = prepare_stdio_launch(
            parsed.servers.get("remote-http").unwrap(),
            &domain,
            &[],
            Some(Path::new("/ws")),
            None,
        )
        .unwrap();
        assert!(skipped.is_none());
    }
}
