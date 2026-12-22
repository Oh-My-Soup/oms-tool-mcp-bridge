//! Parsers for JSON-RPC 2.0 responses and MCP results.

use oms_contracts::ContentBlock;

use super::protocol::{MCP_PROTOCOL_VERSION, McpCallResult, McpServerInfo, McpToolInfo};
use crate::error::McpError;

pub(super) fn extract_jsonrpc_result(
    msg: &serde_json::Value,
) -> Result<serde_json::Value, McpError> {
    if msg.get("jsonrpc").and_then(serde_json::Value::as_str) != Some("2.0") {
        return Err(McpError::Protocol(
            "missing or invalid jsonrpc=\"2.0\" header".to_owned(),
        ));
    }
    if let Some(err) = msg.get("error") {
        let code = err
            .get("code")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(-32603);
        let message = err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown JSON-RPC error")
            .to_owned();
        let data = err.get("data").cloned();
        return Err(McpError::JsonRpc {
            code,
            message,
            data,
        });
    }
    msg.get("result")
        .cloned()
        .ok_or_else(|| McpError::Protocol("JSON-RPC response missing `result` field".to_owned()))
}

pub(super) fn parse_server_info(result: &serde_json::Value) -> McpServerInfo {
    let protocol_version = result
        .get("protocolVersion")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(MCP_PROTOCOL_VERSION)
        .to_owned();
    let info_obj = result.get("serverInfo");
    let name = info_obj
        .and_then(|object| object.get("name"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown-mcp-server")
        .to_owned();
    let version = info_obj
        .and_then(|object| object.get("version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("0.0.0")
        .to_owned();
    McpServerInfo {
        name,
        version,
        protocol_version,
    }
}

pub(super) fn parse_tool_list(result: &serde_json::Value) -> Result<Vec<McpToolInfo>, McpError> {
    let tools_val = result.get("tools").ok_or_else(|| {
        McpError::Protocol("MCP tools/list result missing `tools` array".to_owned())
    })?;
    serde_json::from_value(tools_val.clone())
        .map_err(|error| McpError::Protocol(format!("invalid MCP tools/list entry: {error}")))
}

pub(super) fn parse_call_result(result: serde_json::Value) -> McpCallResult {
    let is_error = result
        .get("isError")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut content = Vec::new();
    if let Some(items) = result.get("content").and_then(serde_json::Value::as_array) {
        for item in items {
            let kind = item.get("type").and_then(serde_json::Value::as_str);
            match kind {
                Some("text") => {
                    let text = item
                        .get("text")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    content.push(ContentBlock::Text { text });
                }
                _ => {
                    content.push(ContentBlock::Text {
                        text: item.to_string(),
                    });
                }
            }
        }
    }
    McpCallResult {
        content,
        is_error,
        raw_json: result,
    }
}
