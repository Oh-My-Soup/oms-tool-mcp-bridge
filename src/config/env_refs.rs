//! Parsing and bounded expansion of `${VAR}` and `${VAR:-default}` references inside
//! `.mcp.json` / `mcp.json` server configs (`CS-34`, `CS-37`).

use std::collections::BTreeSet;

use crate::error::McpError;

/// Hard upper bound on total env var references expanded in a single string (`CS-37`).
const MAX_ENV_REFS_PER_STRING: usize = 64;

/// Parsed `${VAR}` or `${VAR:-default}` environment variable reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVarRef {
    pub name: String,
    pub default_value: Option<String>,
}

/// Parse `${VAR}` and `${VAR:-default}` references out of `input`.
pub fn parse_env_references(input: &str) -> Vec<EnvVarRef> {
    let mut refs = Vec::new();
    let mut rest = input;
    while refs.len() < MAX_ENV_REFS_PER_STRING {
        let Some(start) = rest.find("${") else {
            break;
        };
        let after_open = rest.get(start.saturating_add(2)..).unwrap_or_default();
        let Some(end) = after_open.find('}') else {
            break;
        };
        let expr = after_open.get(..end).unwrap_or_default();
        if let Some(parsed) = parse_env_expr(expr) {
            refs.push(parsed);
        }
        rest = after_open.get(end.saturating_add(1)..).unwrap_or_default();
    }
    refs
}

/// Expand `${VAR}` and `${VAR:-default}` references in `input` using `lookup`.
///
/// Fails closed with [`McpError::InvalidDescriptor`] when a referenced variable has no default
/// and `lookup` returns `None`, or when a single string contains more than
/// `MAX_ENV_REFS_PER_STRING` placeholders.
pub fn expand_env_references(
    input: &str,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<String, McpError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut expanded_count: usize = 0;

    while let Some(start) = rest.find("${") {
        let prefix = rest.get(..start).unwrap_or_default();
        out.push_str(prefix);

        let after_open = rest.get(start.saturating_add(2)..).unwrap_or_default();
        let Some(end) = after_open.find('}') else {
            out.push_str("${");
            out.push_str(after_open);
            return Ok(out);
        };

        let expr = after_open.get(..end).unwrap_or_default();
        let Some(parsed) = parse_env_expr(expr) else {
            // Preserve non-env-var braces verbatim.
            out.push_str("${");
            out.push_str(expr);
            out.push('}');
            rest = after_open.get(end.saturating_add(1)..).unwrap_or_default();
            continue;
        };

        expanded_count = expanded_count.saturating_add(1);
        if expanded_count > MAX_ENV_REFS_PER_STRING {
            return Err(McpError::InvalidDescriptor(format!(
                "MCP config string exceeds maximum of {MAX_ENV_REFS_PER_STRING} env references"
            )));
        }

        match lookup(&parsed.name) {
            Some(value) if !value.is_empty() || parsed.default_value.is_none() => {
                out.push_str(&value);
            }
            _ => {
                if let Some(default_val) = parsed.default_value {
                    out.push_str(&default_val);
                } else {
                    return Err(McpError::InvalidDescriptor(format!(
                        "unresolved environment variable reference `${{{}}}`",
                        parsed.name
                    )));
                }
            }
        }
        rest = after_open.get(end.saturating_add(1)..).unwrap_or_default();
    }

    out.push_str(rest);
    Ok(out)
}

pub(super) fn collect_env_refs(text: &str, out: &mut BTreeSet<String>) {
    for env_ref in parse_env_references(text) {
        out.insert(env_ref.name);
    }
}

fn parse_env_expr(expr: &str) -> Option<EnvVarRef> {
    let (name, default_value) = match expr.split_once(":-") {
        Some((var_name, fallback)) => (var_name, Some(fallback.to_owned())),
        None => (expr, None),
    };
    if !is_valid_env_var_name(name) {
        return None;
    }
    Some(EnvVarRef {
        name: name.to_owned(),
        default_value,
    })
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
