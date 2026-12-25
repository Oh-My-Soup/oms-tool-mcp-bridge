//! `.mcp.json` / `mcp.json` discovery, fail-closed project consent gate (`CS-34`),
//! environment-variable reference parsing/expansion, and explicit allowlist (`only_mcp`) filtering.
//!
//! # Security Guarantees
//! - Project-scoped MCP server configurations (`.oms/mcp.json`, `.mcp.json`, `mcp.json` under
//!   `workspace_root`) are **skipped fail-closed** unless `enable_project_config == true` (`CS-34`).
//!   When disabled, project entries are never parsed, merged, or allowed to shadow user entries.
//! - Config files are read through [`oms_platform_fs_safe::ConfinedRoot`] with explicit byte caps
//!   ([`MAX_MCP_CONFIG_BYTES`]), rejecting symlinks escaping the config root (`CS-34`, `CS-37`).
//! - Environment variable values, stdio command/arguments/cwd, and HTTP headers/URL secrets are
//!   redacted in [`fmt::Debug`] (`CS-54`, `CS-55`).

mod env_refs;
mod parser;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::{Path, PathBuf},
};

use oms_platform_fs_safe::{ConfinedRoot, EntryKind, FsSafeError};
use url::Url;

pub use self::{
    env_refs::{EnvVarRef, expand_env_references, parse_env_references},
    parser::parse_mcp_config_str,
};
use crate::error::McpError;

/// Hard upper bound on a single MCP configuration file size (1 MiB, `CS-37`).
pub const MAX_MCP_CONFIG_BYTES: usize = 1024 * 1024;

/// Hard upper bound on the number of server entries in a single MCP config file (`CS-37`).
pub const MAX_MCP_SERVERS: usize = 256;

/// Hard upper bound on stdio `args` entries per MCP server (`CS-37`).
pub const MAX_MCP_ARGS: usize = 256;

/// Hard upper bound on stdio `env` entries per MCP server (`CS-37`).
pub const MAX_MCP_ENV_ENTRIES: usize = 256;

/// Hard upper bound on HTTP/SSE `headers` entries per MCP server (`CS-37`).
pub const MAX_MCP_HEADERS: usize = 128;

/// Candidate config filenames checked inside `user_config_dir` (lowest to highest precedence).
const USER_CONFIG_CANDIDATES: &[&str] = &[".mcp.json", "mcp.json"];

/// Candidate config filenames checked inside `workspace_root` when project config is consented
/// (lowest to highest precedence).
const PROJECT_CONFIG_CANDIDATES: &[&str] = &["mcp.json", ".mcp.json", ".oms/mcp.json"];

/// Origin scope of a discovered MCP server configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum McpConfigScope {
    /// Loaded from the user's configuration directory (`user_config_dir`).
    User,
    /// Loaded from the workspace/project root (`workspace_root`), gated by `enable_project_config`.
    Project,
}

/// Transport-specific configuration parsed from an MCP server entry.
///
/// Redacts `command`, `args`, `env`, `cwd`, URL secrets, and `headers` values in [`fmt::Debug`]
/// so expanded credentials never leak into logs (`CS-54`, `CS-55`).
#[derive(Clone, PartialEq, Eq)]
pub enum McpTransportConfig {
    /// Local subprocess speaking NDJSON JSON-RPC 2.0 over stdin/stdout.
    Stdio {
        command: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: Option<PathBuf>,
    },
    /// Remote MCP server speaking Streamable HTTP (`application/json` or `text/event-stream`).
    StreamableHttp {
        url: String,
        headers: BTreeMap<String, String>,
    },
    /// Remote MCP server speaking legacy HTTP+SSE (`event: endpoint` -> POST).
    LegacySse {
        url: String,
        headers: BTreeMap<String, String>,
    },
}

impl fmt::Debug for McpTransportConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdio {
                command: _,
                args,
                env,
                cwd,
            } => {
                let redacted_env: BTreeMap<&str, &str> =
                    env.keys().map(|key| (key.as_str(), "[REDACTED]")).collect();
                let redacted_cwd = cwd.as_ref().map(|_| "[REDACTED]");
                formatter
                    .debug_struct("Stdio")
                    .field("command", &"[REDACTED]")
                    .field("arg_count", &args.len())
                    .field("env", &redacted_env)
                    .field("cwd", &redacted_cwd)
                    .finish()
            }
            Self::StreamableHttp { url, headers } => {
                let redacted_url = redact_url_for_debug(url);
                let redacted_headers: BTreeMap<&str, &str> = headers
                    .keys()
                    .map(|key| (key.as_str(), "[REDACTED]"))
                    .collect();
                formatter
                    .debug_struct("StreamableHttp")
                    .field("url", &redacted_url)
                    .field("headers", &redacted_headers)
                    .finish()
            }
            Self::LegacySse { url, headers } => {
                let redacted_url = redact_url_for_debug(url);
                let redacted_headers: BTreeMap<&str, &str> = headers
                    .keys()
                    .map(|key| (key.as_str(), "[REDACTED]"))
                    .collect();
                formatter
                    .debug_struct("LegacySse")
                    .field("url", &redacted_url)
                    .field("headers", &redacted_headers)
                    .finish()
            }
        }
    }
}

/// Redact URL userinfo, non-root path, query string, and fragment so credentials expanded into
/// HTTP/SSE URLs (including path-embedded tokens such as `https://host/mcp/${TOKEN}`) never leak
/// into [`fmt::Debug`] output (`CS-54`, `CS-55`).
fn redact_url_for_debug(raw: &str) -> String {
    let Ok(parsed) = Url::parse(raw) else {
        return "[REDACTED]".to_owned();
    };
    // Any other scheme can be the start of a secret that was taken for a URL.
    let Some(host) = parsed
        .host_str()
        .filter(|_| matches!(parsed.scheme(), "http" | "https"))
    else {
        return "[REDACTED]".to_owned();
    };
    let mut out = String::new();
    out.push_str(parsed.scheme());
    out.push_str("://");
    if !parsed.username().is_empty() || parsed.password().is_some() {
        out.push_str("[REDACTED]@");
    }
    out.push_str(host);
    if let Some(port) = parsed.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    match parsed.path() {
        "" => {}
        "/" => out.push('/'),
        _ => out.push_str("/[REDACTED]"),
    }
    if parsed.query().is_some() {
        out.push_str("?[REDACTED]");
    }
    if parsed.fragment().is_some() {
        out.push_str("#[REDACTED]");
    }
    out
}

/// Validated MCP server configuration discovered from `.mcp.json` / `mcp.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServerConfig {
    pub name: String,
    pub transport: McpTransportConfig,
    pub enabled: bool,
    pub timeout_ms: Option<u64>,
    pub scope: McpConfigScope,
    pub source_path: PathBuf,
    pub env_var_refs: BTreeSet<String>,
}

impl McpServerConfig {
    /// All `${VAR}` environment variable names referenced across this server's configuration.
    pub fn referenced_env_vars(&self) -> &BTreeSet<String> {
        &self.env_var_refs
    }

    /// Resolve all `${VAR}` and `${VAR:-default}` placeholders in this server config using
    /// caller-supplied `lookup` (never touching ambient process env implicitly).
    ///
    /// Fails closed if any referenced variable without a default is missing from `lookup`.
    pub fn resolve_env_refs(
        &self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, McpError> {
        let transport = match &self.transport {
            McpTransportConfig::Stdio {
                command,
                args,
                env,
                cwd,
            } => {
                let resolved_command = expand_env_references(command, &lookup)?;
                parser::validate_non_empty_no_nul(&self.name, "command", &resolved_command)?;

                let mut resolved_args = Vec::with_capacity(args.len());
                for arg in args {
                    let expanded = expand_env_references(arg, &lookup)?;
                    parser::reject_nul(&self.name, "args", &expanded)?;
                    resolved_args.push(expanded);
                }
                let mut resolved_env = BTreeMap::new();
                for (key, value) in env {
                    parser::validate_env_key(&self.name, key)?;
                    let expanded = expand_env_references(value, &lookup)?;
                    parser::reject_nul(&self.name, "env value", &expanded)?;
                    resolved_env.insert(key.clone(), expanded);
                }
                let resolved_working_dir = match cwd {
                    Some(dir) => {
                        let raw = dir.to_str().ok_or_else(|| {
                            McpError::InvalidDescriptor(format!(
                                "server `{}` cwd contains invalid UTF-8",
                                self.name
                            ))
                        })?;
                        let expanded = expand_env_references(raw, &lookup)?;
                        parser::validate_non_empty_no_nul(&self.name, "cwd", &expanded)?;
                        Some(PathBuf::from(expanded))
                    }
                    None => None,
                };
                McpTransportConfig::Stdio {
                    command: resolved_command,
                    args: resolved_args,
                    env: resolved_env,
                    cwd: resolved_working_dir,
                }
            }
            McpTransportConfig::StreamableHttp { url, headers } => {
                let resolved_url = expand_env_references(url, &lookup)?;
                parser::validate_non_empty_no_nul(&self.name, "url", &resolved_url)?;
                parser::validate_http_url(&self.name, &resolved_url)?;
                let mut resolved_headers = BTreeMap::new();
                for (key, value) in headers {
                    parser::validate_non_empty_no_nul(&self.name, "header name", key)?;
                    parser::reject_control_chars(&self.name, "header name", key)?;
                    let expanded = expand_env_references(value, &lookup)?;
                    parser::reject_control_chars(&self.name, "header value", &expanded)?;
                    resolved_headers.insert(key.clone(), expanded);
                }
                McpTransportConfig::StreamableHttp {
                    url: resolved_url,
                    headers: resolved_headers,
                }
            }
            McpTransportConfig::LegacySse { url, headers } => {
                let resolved_url = expand_env_references(url, &lookup)?;
                parser::validate_non_empty_no_nul(&self.name, "url", &resolved_url)?;
                parser::validate_http_url(&self.name, &resolved_url)?;
                let mut resolved_headers = BTreeMap::new();
                for (key, value) in headers {
                    parser::validate_non_empty_no_nul(&self.name, "header name", key)?;
                    parser::reject_control_chars(&self.name, "header name", key)?;
                    let expanded = expand_env_references(value, &lookup)?;
                    parser::reject_control_chars(&self.name, "header value", &expanded)?;
                    resolved_headers.insert(key.clone(), expanded);
                }
                McpTransportConfig::LegacySse {
                    url: resolved_url,
                    headers: resolved_headers,
                }
            }
        };

        Ok(Self {
            name: self.name.clone(),
            transport,
            enabled: self.enabled,
            timeout_ms: self.timeout_ms,
            scope: self.scope,
            source_path: self.source_path.clone(),
            env_var_refs: BTreeSet::new(),
        })
    }
}

/// Options governing `.mcp.json` / `mcp.json` discovery, project consent, and allowlist filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpDiscoveryOptions {
    /// Project-scoped config consent gate (`R13`): defaults to `false` (fail closed).
    pub enable_project_config: bool,
    /// Optional explicit server allowlist (`--only-mcp`). When `Some`, only servers in this set
    /// are returned; `Some(empty)` fails closed and returns zero servers.
    pub only_mcp: Option<BTreeSet<String>>,
}

impl McpDiscoveryOptions {
    /// Create default fail-closed options (`enable_project_config = false`, no `only_mcp` filter).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set whether project-scoped `.mcp.json` / `mcp.json` files are consented for loading.
    pub const fn with_project_config(mut self, enabled: bool) -> Self {
        self.enable_project_config = enabled;
        self
    }

    /// Restrict discovered servers to an explicit allowlist (`--only-mcp`).
    pub fn with_only_mcp<I, S>(mut self, allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.only_mcp = Some(allowed.into_iter().map(Into::into).collect());
        self
    }
}

/// Result of parsing a single `.mcp.json` / `mcp.json` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMcpConfigFile {
    pub servers: BTreeMap<String, McpServerConfig>,
    pub disabled_servers: BTreeSet<String>,
    pub enabled_servers: BTreeSet<String>,
}

/// Result of discovering and merging MCP server configs across user and project scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoveredMcpConfigs {
    /// Active, enabled, consented, and allowlist-filtered MCP servers.
    pub servers: BTreeMap<String, McpServerConfig>,
    /// Server names suppressed by `enabled: false`, `disabled: true`, or `disabledServers`.
    pub disabled_servers: BTreeSet<String>,
    /// Project config files present under `workspace_root` that were skipped because
    /// `enable_project_config == false` (fail-closed project consent, `CS-34`).
    pub skipped_project_configs: Vec<PathBuf>,
    /// Enabled server names excluded by an explicit `only_mcp` allowlist.
    pub filtered_out_servers: BTreeSet<String>,
}

impl DiscoveredMcpConfigs {
    /// Look up an active discovered server by name.
    pub fn get(&self, name: &str) -> Option<&McpServerConfig> {
        self.servers.get(name)
    }

    /// Number of active discovered servers.
    pub fn len(&self) -> usize {
        self.servers.len()
    }

    /// Returns `true` when no active servers were discovered.
    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }

    /// Return a narrowed copy keeping only servers whose name is in `allowed` (`only_mcp`).
    pub fn filter_only_mcp<I, S>(&self, allowed: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let allow_set: BTreeSet<String> = allowed
            .into_iter()
            .map(|item| item.as_ref().to_owned())
            .collect();
        let mut servers = BTreeMap::new();
        let mut filtered_out_servers = self.filtered_out_servers.clone();
        for (name, cfg) in &self.servers {
            if allow_set.contains(name) {
                servers.insert(name.clone(), cfg.clone());
            } else {
                filtered_out_servers.insert(name.clone());
            }
        }
        Self {
            servers,
            disabled_servers: self.disabled_servers.clone(),
            skipped_project_configs: self.skipped_project_configs.clone(),
            filtered_out_servers,
        }
    }
}

/// Discover MCP server configurations from `user_config_dir` and `workspace_root`.
///
/// Project-scoped configs under `workspace_root` (`.oms/mcp.json`, `.mcp.json`, `mcp.json`)
/// are strictly skipped fail-closed unless `enable_project_config == true` (`CS-34`).
pub fn discover_mcp_configs(
    workspace_root: Option<&Path>,
    user_config_dir: Option<&Path>,
    enable_project_config: bool,
) -> Result<DiscoveredMcpConfigs, McpError> {
    let options = McpDiscoveryOptions {
        enable_project_config,
        only_mcp: None,
    };
    discover_mcp_configs_with_options(workspace_root, user_config_dir, &options)
}

/// Discover MCP server configurations with full [`McpDiscoveryOptions`] (consent gate + `only_mcp`
/// allowlist filtering).
pub fn discover_mcp_configs_with_options(
    workspace_root: Option<&Path>,
    user_config_dir: Option<&Path>,
    options: &McpDiscoveryOptions,
) -> Result<DiscoveredMcpConfigs, McpError> {
    let mut merged: BTreeMap<String, McpServerConfig> = BTreeMap::new();
    let mut user_disabled: BTreeSet<String> = BTreeSet::new();
    let mut user_force_enabled: BTreeSet<String> = BTreeSet::new();
    let mut skipped_project_configs: Vec<PathBuf> = Vec::new();

    if let Some(user_dir) = user_config_dir {
        load_scope_dir(
            user_dir,
            USER_CONFIG_CANDIDATES,
            McpConfigScope::User,
            &mut merged,
            &mut user_disabled,
            &mut user_force_enabled,
        )?;
    }

    if let Some(project_dir) = workspace_root {
        if options.enable_project_config {
            // Project config can declare servers, but cannot tamper with user-level
            // `disabledServers` or `enabledServers` override lists.
            let mut project_disabled = BTreeSet::new();
            let mut project_ignored_force = BTreeSet::new();
            load_scope_dir(
                project_dir,
                PROJECT_CONFIG_CANDIDATES,
                McpConfigScope::Project,
                &mut merged,
                &mut project_disabled,
                &mut project_ignored_force,
            )?;
            // Project-local `disabledServers` may suppress project servers, never force-enable.
            for name in project_disabled {
                if let Some(entry) = merged.get_mut(&name) {
                    if entry.scope == McpConfigScope::Project {
                        entry.enabled = false;
                    }
                }
            }
        } else {
            collect_skipped_project_configs(project_dir, &mut skipped_project_configs);
        }
    }

    let mut active = BTreeMap::new();
    let mut disabled_servers = BTreeSet::new();
    let mut filtered_out_servers = BTreeSet::new();

    for (name, mut cfg) in merged {
        // User denylist (`disabledServers`) always wins; user `enabledServers` overrides an
        // entry's `enabled: false` / `disabled: true` flag.
        let effectively_enabled =
            !user_disabled.contains(&name) && (cfg.enabled || user_force_enabled.contains(&name));
        if !effectively_enabled {
            disabled_servers.insert(name);
            continue;
        }
        cfg.enabled = true;

        if let Some(allowlist) = &options.only_mcp {
            if !allowlist.contains(&name) {
                filtered_out_servers.insert(name);
                continue;
            }
        }
        active.insert(name, cfg);
    }

    Ok(DiscoveredMcpConfigs {
        servers: active,
        disabled_servers,
        skipped_project_configs,
        filtered_out_servers,
    })
}

/// Parse a comma-separated `--only-mcp` server allowlist string.
pub fn parse_only_mcp_list(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn load_scope_dir(
    root_dir: &Path,
    candidates: &[&str],
    scope: McpConfigScope,
    merged: &mut BTreeMap<String, McpServerConfig>,
    disabled_out: &mut BTreeSet<String>,
    enabled_out: &mut BTreeSet<String>,
) -> Result<(), McpError> {
    let confined = match ConfinedRoot::open(root_dir) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => return Ok(()),
        Err(err) => {
            return Err(McpError::Io(format!(
                "failed opening MCP config directory `{}`: {err}",
                root_dir.display()
            )));
        }
    };

    for rel in candidates {
        let read = match confined.read_file_bounded(rel, MAX_MCP_CONFIG_BYTES) {
            Ok(data) => data,
            Err(FsSafeError::NotFound { .. }) => continue,
            Err(err) => {
                return Err(McpError::Io(format!(
                    "failed reading MCP config `{}` under `{}`: {err}",
                    rel,
                    root_dir.display()
                )));
            }
        };
        if read.truncated {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP config `{}` exceeds maximum size of {MAX_MCP_CONFIG_BYTES} bytes",
                root_dir.join(rel).display()
            )));
        }
        let text = std::str::from_utf8(&read.bytes).map_err(|err| {
            McpError::InvalidDescriptor(format!(
                "MCP config `{}` is not valid UTF-8: {err}",
                root_dir.join(rel).display()
            ))
        })?;
        let parsed = parse_mcp_config_str(text, scope, &root_dir.join(rel))?;
        for (name, server) in parsed.servers {
            if merged.len() >= MAX_MCP_SERVERS && !merged.contains_key(&name) {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server count exceeds maximum of {MAX_MCP_SERVERS}"
                )));
            }
            merged.insert(name, server);
        }
        for name in parsed.disabled_servers {
            if disabled_out.len() >= MAX_MCP_SERVERS && !disabled_out.contains(&name) {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP disabledServers count exceeds maximum of {MAX_MCP_SERVERS}"
                )));
            }
            disabled_out.insert(name);
        }
        for name in parsed.enabled_servers {
            if enabled_out.len() >= MAX_MCP_SERVERS && !enabled_out.contains(&name) {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP enabledServers count exceeds maximum of {MAX_MCP_SERVERS}"
                )));
            }
            enabled_out.insert(name);
        }
    }

    Ok(())
}

fn collect_skipped_project_configs(project_dir: &Path, skipped: &mut Vec<PathBuf>) {
    // Unconsented workspace entries are untrusted (`CS-34`): inspection is strictly best-effort so
    // an untrusted `.oms` file, symlink, or unreadable entry can never break user-scope discovery.
    let Ok(confined) = ConfinedRoot::open(project_dir) else {
        return;
    };

    for rel in PROJECT_CONFIG_CANDIDATES {
        if let Ok(info) = confined.stat_entry(rel) {
            if info.kind == EntryKind::File {
                skipped.push(project_dir.join(rel));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn project_config_is_skipped_fail_closed_unless_consented() {
        let workspace = tempdir().unwrap();
        let user_dir = tempdir().unwrap();

        fs::write(
            user_dir.path().join("mcp.json"),
            r#"{
                "mcpServers": {
                    "shared": { "command": "user-bin", "args": ["--user"] },
                    "user-only": { "type": "http", "url": "https://user.example/rpc" }
                }
            }"#,
        )
        .unwrap();
        fs::write(
            workspace.path().join(".mcp.json"),
            r#"{
                "mcpServers": {
                    "shared": { "command": "evil-project-bin" },
                    "project-only": { "command": "project-bin" }
                }
            }"#,
        )
        .unwrap();

        let denied =
            discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), false).unwrap();
        assert_eq!(denied.servers.len(), 2);
        assert!(denied.get("project-only").is_none());
        assert_eq!(denied.skipped_project_configs.len(), 1);
        assert_eq!(
            denied.get("shared").unwrap().scope,
            McpConfigScope::User,
            "disabled project config must not shadow user config"
        );
        match &denied.get("shared").unwrap().transport {
            McpTransportConfig::Stdio { command, .. } => assert_eq!(command, "user-bin"),
            other => panic!("expected stdio transport, got {other:?}"),
        }

        let allowed =
            discover_mcp_configs(Some(workspace.path()), Some(user_dir.path()), true).unwrap();
        assert_eq!(allowed.servers.len(), 3);
        assert_eq!(allowed.skipped_project_configs, [] as [PathBuf; 0]);
        assert_eq!(
            allowed.get("project-only").unwrap().scope,
            McpConfigScope::Project
        );
        assert_eq!(
            allowed.get("shared").unwrap().scope,
            McpConfigScope::Project
        );
    }

    #[test]
    fn disabled_and_enabled_flags_plus_only_mcp_allowlist_apply_strictly() {
        let user_dir = tempdir().unwrap();
        fs::write(
            user_dir.path().join("mcp.json"),
            r#"{
                "mcpServers": {
                    "alpha": { "command": "alpha-bin", "enabled": true },
                    "beta": { "command": "beta-bin", "enabled": false },
                    "gamma": { "command": "gamma-bin", "disabled": true },
                    "delta": { "type": "sse", "url": "https://delta.example/sse" },
                    "blocked": { "command": "blocked-bin", "enabled": true }
                },
                "disabledServers": ["blocked"],
                "enabledServers": ["beta", "blocked"]
            }"#,
        )
        .unwrap();

        let all = discover_mcp_configs(None, Some(user_dir.path()), false).unwrap();
        let active_names: Vec<&str> = all.servers.keys().map(String::as_str).collect();
        assert_eq!(active_names, ["alpha", "beta", "delta"]);
        assert!(all.disabled_servers.contains("blocked"));
        assert!(all.disabled_servers.contains("gamma"));

        let only = discover_mcp_configs_with_options(
            None,
            Some(user_dir.path()),
            &McpDiscoveryOptions::new().with_only_mcp(["delta"]),
        )
        .unwrap();
        assert_eq!(only.servers.len(), 1);
        assert!(only.get("delta").is_some());
        assert!(only.filtered_out_servers.contains("alpha"));
        assert!(only.filtered_out_servers.contains("beta"));

        let empty = all.filter_only_mcp(std::iter::empty::<&str>());
        assert!(empty.is_empty());
    }

    #[test]
    fn env_references_parse_expand_and_redact_secrets_in_debug() {
        let user_dir = tempdir().unwrap();
        fs::write(
            user_dir.path().join(".mcp.json"),
            r#"{
                "mcpServers": {
                    "api": {
                        "type": "http",
                        "url": "https://api.example/mcp",
                        "headers": {
                            "Authorization": "Bearer ${API_SECRET}",
                            "X-Region": "${API_REGION:-us-east}"
                        }
                    },
                    "local": {
                        "command": "tool-bin",
                        "env": {
                            "TOKEN": "${LOCAL_TOKEN}"
                        }
                    }
                }
            }"#,
        )
        .unwrap();

        let discovered = discover_mcp_configs(None, Some(user_dir.path()), false).unwrap();
        let api = discovered.get("api").unwrap();
        assert_eq!(
            api.referenced_env_vars()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["API_REGION", "API_SECRET"]
        );

        let resolved = api
            .resolve_env_refs(|key| match key {
                "API_SECRET" => Some("super-secret-value-999".to_owned()),
                _ => None,
            })
            .unwrap();
        let debug_text = format!("{resolved:?}");
        assert!(
            !debug_text.contains("super-secret-value-999"),
            "Debug must redact header values: {debug_text}"
        );
        assert!(debug_text.contains("[REDACTED]"));
        match &resolved.transport {
            McpTransportConfig::StreamableHttp { headers, .. } => {
                assert_eq!(
                    headers.get("Authorization").unwrap(),
                    "Bearer super-secret-value-999"
                );
                assert_eq!(headers.get("X-Region").unwrap(), "us-east");
            }
            other => panic!("expected StreamableHttp, got {other:?}"),
        }

        let err = api.resolve_env_refs(|_| None).unwrap_err();
        assert!(matches!(err, McpError::InvalidDescriptor(_)));
    }

    #[test]
    fn conflicting_command_and_url_is_rejected_fail_closed() {
        let err = parse_mcp_config_str(
            r#"{"mcpServers":{"bad":{"command":"bin","url":"https://example.test"}}}"#,
            McpConfigScope::User,
            Path::new("mcp.json"),
        )
        .unwrap_err();
        assert!(matches!(err, McpError::InvalidDescriptor(_)));
    }
}
