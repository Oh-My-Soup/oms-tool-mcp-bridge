//! `oms-tool-mcp-bridge` — Confined MCP JSON-RPC 2.0 tool bridge with transitive capability
//! attenuation (`oms_kernel::delegate_capabilities`), OS confinement (`oms-confinement`),
//! immediate parent revocation process-tree termination, and per-session `McpToolScope`
//! isolation for OMS v2 (RFC-0001 v5 §4.3, §4.4 Slot 3, §7.7).

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod scope;

pub use client::{
    HttpBrokerEpochs, McpBridgedTool, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
    McpTransportClient, StdioMcpClient, StreamableHttpMcpClient, DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MCP_REQUEST_TIMEOUT, MCP_PROTOCOL_VERSION,
};
pub use error::McpError;
pub use scope::{
    scoped_tool_name, McpServerPrincipal, McpSessionRegistry, McpToolScope, ScopedMcpTool,
};

/// Canonical OMS module identifier advertised in `oms-module.toml`.
pub const MODULE_ID: &str = "oms/tool-mcp-bridge";

/// Canonical OMS publisher identifier advertised in `oms-module.toml`.
pub const PUBLISHER_ID: &str = "oms-dev";

/// Semantic package version of `oms-tool-mcp-bridge`.
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded `oms-module.toml` manifest for this module.
pub fn module_manifest_toml() -> &'static str {
    include_str!("../oms-module.toml")
}
