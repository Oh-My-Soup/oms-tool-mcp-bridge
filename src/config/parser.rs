//! Strict JSON schema parser and validator for `.mcp.json` / `mcp.json` files (`CS-34`, `CS-37`).

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use url::Url;

use super::{
    MAX_MCP_ARGS, MAX_MCP_CONFIG_BYTES, MAX_MCP_ENV_ENTRIES, MAX_MCP_HEADERS, MAX_MCP_SERVERS,
    McpConfigScope, McpServerConfig, McpTransportConfig, ParsedMcpConfigFile,
    env_refs::{collect_env_refs, parse_env_references},
};
use crate::{error::McpError, scope::validate_mcp_segment};

#[derive(Deserialize)]
struct RawMcpConfigFile {
    #[serde(rename = "mcpServers", default)]
    entries: BTreeMap<String, serde_json::Value>,
    #[serde(rename = "disabledServers", default)]
    disabled: Vec<String>,
    #[serde(rename = "enabledServers", default)]
    enabled: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawMcpServerEntry {
    #[serde(rename = "type", alias = "transport", default)]
    transport_type: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    timeout: Option<u64>,
}

/// Parse and validate a single `.mcp.json` / `mcp.json` JSON document.
pub fn parse_mcp_config_str(
    json: &str,
    scope: McpConfigScope,
    source_path: &Path,
) -> Result<ParsedMcpConfigFile, McpError> {
    if json.len() > MAX_MCP_CONFIG_BYTES {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP config exceeds maximum size of {MAX_MCP_CONFIG_BYTES} bytes"
        )));
    }

    let root_value: serde_json::Value = serde_json::from_str(json).map_err(|err| {
        McpError::InvalidDescriptor(format!(
            "invalid JSON in MCP config `{}`: {err}",
            source_path.display()
        ))
    })?;
    if !root_value.is_object() {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP config `{}` root must be a JSON object",
            source_path.display()
        )));
    }

    // The errors of serde repeat the rejected value, which can be a secret in the wrong place.
    let raw: RawMcpConfigFile = serde_json::from_value(root_value).map_err(|_| {
        McpError::InvalidDescriptor(format!(
            "invalid MCP config schema in `{}`: `mcpServers` must be an object, `disabledServers` and `enabledServers` must be lists of names",
            source_path.display()
        ))
    })?;

    if raw.entries.len() > MAX_MCP_SERVERS {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP config `{}` defines {} servers, exceeding max {MAX_MCP_SERVERS}",
            source_path.display(),
            raw.entries.len()
        )));
    }

    let mut servers = BTreeMap::new();
    for (name, entry) in raw.entries {
        let server = validate_raw_server(&name, entry, scope, source_path)?;
        servers.insert(name, server);
    }

    if raw.disabled.len() > MAX_MCP_SERVERS {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP config `{}` lists {} disabledServers entries, exceeding max {MAX_MCP_SERVERS}",
            source_path.display(),
            raw.disabled.len()
        )));
    }
    if raw.enabled.len() > MAX_MCP_SERVERS {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP config `{}` lists {} enabledServers entries, exceeding max {MAX_MCP_SERVERS}",
            source_path.display(),
            raw.enabled.len()
        )));
    }

    let disabled_servers = raw.disabled.into_iter().collect();
    let enabled_servers = raw.enabled.into_iter().collect();

    Ok(ParsedMcpConfigFile {
        servers,
        disabled_servers,
        enabled_servers,
    })
}

fn validate_raw_server(
    name: &str,
    entry: serde_json::Value,
    scope: McpConfigScope,
    source_path: &Path,
) -> Result<McpServerConfig, McpError> {
    validate_mcp_segment("server_id", name)?;
    let entry: RawMcpServerEntry = serde_json::from_value(entry).map_err(|_| {
        McpError::InvalidDescriptor(format!(
            "MCP server `{name}` in `{}` has a field of the wrong type",
            source_path.display()
        ))
    })?;

    // Fail closed if either `enabled: false` OR `disabled: true` is set.
    let enabled = entry.enabled.unwrap_or(true) && !entry.disabled.unwrap_or(false);

    let has_command = entry
        .command
        .as_deref()
        .is_some_and(|cmd| !cmd.trim().is_empty());
    let has_url = entry
        .url
        .as_deref()
        .is_some_and(|addr| !addr.trim().is_empty());
    if has_command && has_url {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{name}` cannot set both `command` and `url`"
        )));
    }

    let transport_kind = match entry.transport_type.as_deref() {
        Some(raw_kind) => match raw_kind.to_ascii_lowercase().as_str() {
            "stdio" => "stdio",
            "http" | "streamable-http" | "streamable_http" => "http",
            "sse" => "sse",
            // The value is not repeated: a secret can stand in the wrong field.
            _ => {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{name}` has an unsupported transport type, use `stdio`, `http` or `sse`"
                )));
            }
        },
        None => {
            if has_command {
                "stdio"
            } else if has_url {
                "http"
            } else {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{name}` must specify either `command` (stdio) or `url` (http/sse)"
                )));
            }
        }
    };

    let mut env_var_refs = BTreeSet::new();
    let transport = match transport_kind {
        "stdio" => {
            let command = entry.command.unwrap_or_default();
            validate_non_empty_no_nul(name, "command", &command)?;
            collect_env_refs(&command, &mut env_var_refs);

            let args = entry.args.unwrap_or_default();
            if args.len() > MAX_MCP_ARGS {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{name}` has {} args, exceeding max {MAX_MCP_ARGS}",
                    args.len()
                )));
            }
            for arg in &args {
                reject_nul(name, "args", arg)?;
                collect_env_refs(arg, &mut env_var_refs);
            }

            let env = entry.env.unwrap_or_default();
            if env.len() > MAX_MCP_ENV_ENTRIES {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{name}` has {} env entries, exceeding max {MAX_MCP_ENV_ENTRIES}",
                    env.len()
                )));
            }
            for (key, value) in &env {
                validate_env_key(name, key)?;
                reject_nul(name, "env value", value)?;
                collect_env_refs(value, &mut env_var_refs);
            }

            let cwd = match entry.cwd {
                Some(dir) if !dir.is_empty() => {
                    reject_nul(name, "cwd", &dir)?;
                    collect_env_refs(&dir, &mut env_var_refs);
                    Some(PathBuf::from(dir))
                }
                _ => None,
            };

            McpTransportConfig::Stdio {
                command,
                args,
                env,
                cwd,
            }
        }
        "http" | "sse" => {
            let url = entry.url.unwrap_or_default();
            validate_non_empty_no_nul(name, "url", &url)?;
            reject_control_chars(name, "url", &url)?;
            collect_env_refs(&url, &mut env_var_refs);
            // Only validate URL syntax immediately when it does not contain unexpanded `${VAR}`
            // placeholders; URLs with placeholders are re-validated in `resolve_env_refs`.
            if parse_env_references(&url).is_empty() {
                validate_http_url(name, &url)?;
            }

            let headers = entry.headers.unwrap_or_default();
            if headers.len() > MAX_MCP_HEADERS {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{name}` has {} headers, exceeding max {MAX_MCP_HEADERS}",
                    headers.len()
                )));
            }
            for (key, value) in &headers {
                validate_non_empty_no_nul(name, "header name", key)?;
                reject_control_chars(name, "header name", key)?;
                reject_control_chars(name, "header value", value)?;
                collect_env_refs(value, &mut env_var_refs);
            }

            if transport_kind == "sse" {
                McpTransportConfig::LegacySse { url, headers }
            } else {
                McpTransportConfig::StreamableHttp { url, headers }
            }
        }
        _ => {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP server `{name}` has unsupported transport type"
            )));
        }
    };

    if entry.timeout == Some(0) {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{name}` has invalid timeout `0`: timeout is in milliseconds and must be >= 1"
        )));
    }

    Ok(McpServerConfig {
        name: name.to_owned(),
        transport,
        enabled,
        timeout_ms: entry.timeout,
        scope,
        source_path: source_path.to_path_buf(),
        env_var_refs,
    })
}

pub(super) fn validate_non_empty_no_nul(
    server: &str,
    field: &str,
    value: &str,
) -> Result<(), McpError> {
    if value.trim().is_empty() {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` requires non-empty `{field}`"
        )));
    }
    reject_nul(server, field, value)
}

pub(super) fn validate_env_key(server: &str, key: &str) -> Result<(), McpError> {
    validate_non_empty_no_nul(server, "env key", key)?;
    if key.contains('=') {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` field `env key` must not contain `=`"
        )));
    }
    Ok(())
}

pub(super) fn reject_nul(server: &str, field: &str, value: &str) -> Result<(), McpError> {
    if value.bytes().any(|byte| byte == 0) {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` field `{field}` must not contain NUL bytes"
        )));
    }
    Ok(())
}

pub(super) fn reject_control_chars(server: &str, field: &str, value: &str) -> Result<(), McpError> {
    if value.bytes().any(|byte| {
        byte == 0
            || byte == b'\r'
            || byte == b'\n'
            || (byte < 0x20 && byte != b'\t')
            || byte == 0x7F
    }) {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` field `{field}` contains forbidden control characters"
        )));
    }
    Ok(())
}

pub(super) fn validate_http_url(server: &str, raw_url: &str) -> Result<(), McpError> {
    if raw_url.bytes().any(|byte| byte < 0x20 || byte == 0x7F) {
        return Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` field `url` contains forbidden control characters"
        )));
    }
    let parsed = Url::parse(raw_url).map_err(|err| {
        McpError::InvalidDescriptor(format!("MCP server `{server}` has invalid URL: {err}"))
    })?;
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        // The scheme is not repeated: a secret like `key:tail` parses as a URL with the scheme `key`.
        _ => Err(McpError::InvalidDescriptor(format!(
            "MCP server `{server}` URL must use http or https scheme"
        ))),
    }
}
