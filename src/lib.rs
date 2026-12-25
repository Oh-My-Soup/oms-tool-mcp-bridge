//! `oms-tool-mcp-bridge` — Confined MCP JSON-RPC 2.0 tool bridge with transitive capability
//! attenuation (`oms_kernel::delegate_capabilities`), OS confinement (`oms-confinement`),
//! immediate parent revocation process-tree termination, `.mcp.json` discovery & consent gating,
//! Streamable HTTP + Legacy SSE transports, rich media & `structuredContent` mapping, bounded
//! auto-reconnect, lifecycle notifications, and per-session `McpToolScope` isolation for OMS v2
//! (RFC-0001 v5 §4.3, §4.4 Slot 3).

#![forbid(unsafe_code)]

mod bridged_tool;
pub mod client;
pub mod config;
pub mod error;
pub mod scope;

pub use bridged_tool::{McpBridgedCatalog, McpBridgedTool, SharedImageResolver};
pub use client::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL, DEFAULT_MCP_REQUEST_TIMEOUT,
    DEFAULT_RECONNECT_BASE_DELAY, DEFAULT_RECONNECT_MAX_ATTEMPTS, DEFAULT_RECONNECT_MAX_DELAY,
    DEFAULT_SSE_STREAM_IDLE_TIMEOUT, HARD_MAX_PROGRESS_UPDATES_PER_CALL,
    HARD_MAX_RECONNECT_ATTEMPTS, HARD_MAX_RECONNECT_DELAY, HttpBrokerEpochs, LegacySseMcpClient,
    MAX_AUTHORIZED_ROOTS, MAX_NOTIFICATION_QUEUE, MAX_PROGRESS_MESSAGE_BYTES, MCP_PROTOCOL_VERSION,
    McpAuthorizedRoot, McpCallResult, McpClientConfig, McpMediaPayload, McpProgressNotification,
    McpProgressToken, McpReconnectPolicy, McpServerInfo, McpServerNotification, McpToolInfo,
    McpTransportClient, StdioMcpClient, StreamableHttpMcpClient, parse_progress_notification,
};
pub use config::{
    DiscoveredMcpConfigs, EnvVarRef, MAX_MCP_ARGS, MAX_MCP_CONFIG_BYTES, MAX_MCP_ENV_ENTRIES,
    MAX_MCP_HEADERS, MAX_MCP_SERVERS, McpConfigScope, McpDiscoveryOptions, McpServerConfig,
    McpTransportConfig, ParsedMcpConfigFile, discover_mcp_configs,
    discover_mcp_configs_with_options, expand_env_references, parse_env_references,
    parse_mcp_config_str, parse_only_mcp_list,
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
