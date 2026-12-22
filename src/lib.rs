//! `oms-tool-mcp-bridge` — Confined MCP JSON-RPC 2.0 tool bridge with transitive capability
//! attenuation (`oms_kernel::delegate_capabilities`), OS confinement (`oms-confinement`),
//! immediate parent revocation process-tree termination, and per-session `McpToolScope`
//! isolation for OMS v2 (RFC-0001 v5 §4.3, §4.4 Slot 3, §7.7).

#![forbid(unsafe_code)]

mod bridged_tool;
pub mod client;
pub mod error;
pub mod scope;

pub use bridged_tool::McpBridgedTool;
pub use client::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MCP_REQUEST_TIMEOUT, HttpBrokerEpochs, MCP_PROTOCOL_VERSION,
    McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo, McpTransportClient, StdioMcpClient,
    StreamableHttpMcpClient,
};
pub use error::McpError;
pub use scope::{
    McpServerPrincipal, McpSessionRegistry, McpToolScope, ScopedMcpTool, scoped_tool_name,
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
