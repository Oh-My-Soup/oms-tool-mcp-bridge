//! Shared transport-neutral MCP RPC method helpers for resources (`resources/*`), prompts
//! (`prompts/*`), and HTTP 401/403 `WWW-Authenticate` challenge extraction (`CS-34`, `CS-37`).

use std::{collections::BTreeMap, future::Future};

use serde_json::{Value, json};

use super::{
    prompts::{
        MAX_PROMPTS_PER_SERVER, McpPromptInfo, McpPromptResult, parse_prompt_list,
        parse_prompt_result, validate_raw_prompt_argument_bounds,
    },
    resources::{
        MAX_RESOURCE_TEMPLATES_PER_SERVER, MAX_RESOURCES_PER_SERVER, McpResourceInfo,
        McpResourceReadResult, McpResourceTemplateInfo, parse_resource_list,
        parse_resource_read_result, parse_resource_template_list,
    },
    response::list_all_pages,
    roots::METHOD_NOT_FOUND,
    sse_framing::find_header_case_insensitive,
};
use crate::{
    error::McpError, oauth::extract_insufficient_scope, resource_uri::normalize_resource_uri,
};

pub(super) async fn list_all_resources<Answer>(
    request: impl FnMut(Value) -> Answer,
) -> Result<Vec<McpResourceInfo>, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    list_all_pages(
        "resources/list",
        MAX_RESOURCES_PER_SERVER,
        parse_resource_list,
        request,
    )
    .await
}

pub(super) async fn list_all_resource_templates<Answer>(
    request: impl FnMut(Value) -> Answer,
) -> Result<Vec<McpResourceTemplateInfo>, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    match list_all_pages(
        "resources/templates/list",
        MAX_RESOURCE_TEMPLATES_PER_SERVER,
        parse_resource_template_list,
        request,
    )
    .await
    {
        Ok(templates) => Ok(templates),
        // Optional per MCP spec: servers advertising `resources` may omit templates.
        Err(McpError::JsonRpc {
            code: METHOD_NOT_FOUND,
            ..
        }) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

pub(super) async fn read_resource_rpc<Answer>(
    uri: &str,
    max_resource_bytes: usize,
    request: impl FnOnce(Value) -> Answer,
) -> Result<McpResourceReadResult, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    let normalized = normalize_resource_uri(uri)?;
    let raw = request(json!({ "uri": normalized })).await?;
    parse_resource_read_result(&raw, max_resource_bytes)
}

pub(super) async fn subscribe_resource_rpc<Answer>(
    uri: &str,
    request: impl FnOnce(Value) -> Answer,
) -> Result<(), McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    let normalized = normalize_resource_uri(uri)?;
    let _ = request(json!({ "uri": normalized })).await?;
    Ok(())
}

pub(super) async fn list_all_prompts<Answer>(
    request: impl FnMut(Value) -> Answer,
) -> Result<Vec<McpPromptInfo>, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    list_all_pages(
        "prompts/list",
        MAX_PROMPTS_PER_SERVER,
        parse_prompt_list,
        request,
    )
    .await
}

pub(super) async fn get_prompt_rpc<Answer>(
    name: &str,
    arguments: &BTreeMap<String, String>,
    max_media_bytes: usize,
    request: impl FnOnce(Value) -> Answer,
) -> Result<McpPromptResult, McpError>
where
    Answer: Future<Output = Result<Value, McpError>>,
{
    if name.trim().is_empty()
        || name.len() > 256
        || name.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
    {
        return Err(McpError::InvalidDescriptor(
            "MCP prompt name must be a non-empty printable string (<= 256 bytes)".to_owned(),
        ));
    }
    validate_raw_prompt_argument_bounds(arguments)?;
    let params = if arguments.is_empty() {
        json!({ "name": name })
    } else {
        json!({ "name": name, "arguments": arguments })
    };
    let raw = request(params).await?;
    parse_prompt_result(raw, max_media_bytes)
}

/// Build an [`McpError::AuthChallenge`] when an HTTP transport receives status `401` or an
/// RFC 6750 §3.1 HTTP `403` carrying `WWW-Authenticate: Bearer error="insufficient_scope"`.
///
/// Plain HTTP `403 Forbidden` responses without `insufficient_scope` are surfaced as regular
/// [`McpError::HttpBroker`] denials rather than reauthorizable OAuth challenges.
pub(super) fn http_status_error(
    status: u16,
    headers: &BTreeMap<String, String>,
    detail: String,
) -> McpError {
    if matches!(status, 401 | 403) {
        let mut www_authenticate = Vec::new();
        if let Some(raw_header) = find_header_case_insensitive(headers, "www-authenticate") {
            for line in raw_header.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    www_authenticate.push(trimmed.to_owned());
                }
            }
        }
        if status == 401 || extract_insufficient_scope(&www_authenticate).is_some() {
            return McpError::AuthChallenge {
                status,
                www_authenticate,
                detail,
            };
        }
    }
    McpError::HttpBroker(detail)
}
