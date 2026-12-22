//! MCP protocol types and the client interface that both transports implement.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::ContentBlock;
use serde::{Deserialize, Serialize};

use crate::{error::McpError, scope::McpServerPrincipal};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Default per-request MCP JSON-RPC timeout (10 seconds).
pub const DEFAULT_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default hard cap on a single NDJSON line received from an MCP server (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Configuration for [`StdioMcpClient`](super::StdioMcpClient) and
/// [`StreamableHttpMcpClient`](super::StreamableHttpMcpClient).
#[derive(Debug, Clone)]
pub struct McpClientConfig {
    pub request_timeout: Duration,
    pub max_line_bytes: usize,
    pub client_name: String,
    pub client_version: String,
}

impl Default for McpClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            client_name: "oms-tool-mcp-bridge".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Discovered MCP server metadata from `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

/// Metadata for a single tool discovered via MCP `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpToolInfo {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "inputSchema", default = "default_object_schema")]
    pub input_schema: serde_json::Value,
}

fn default_object_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object" })
}

/// Structured result of an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallResult {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub raw_json: serde_json::Value,
}

/// Transport-neutral MCP client interface implemented by
/// [`StdioMcpClient`](super::StdioMcpClient) and
/// [`StreamableHttpMcpClient`](super::StreamableHttpMcpClient).
#[async_trait]
pub trait McpTransportClient: Send + Sync {
    /// Bound authority principal for this MCP server connection.
    fn principal(&self) -> &Arc<McpServerPrincipal>;

    /// Server metadata negotiated during `initialize`.
    fn server_info(&self) -> &McpServerInfo;

    /// Call MCP `tools/list`.
    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError>;

    /// Call MCP `tools/call`.
    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError>;
}
