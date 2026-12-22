//! MCP JSON-RPC 2.0 Stdio (confined via `oms-confinement`) & Streamable HTTP (brokered via
//! `HttpCredentialBroker` with `RedirectPolicy::DenyAll`) clients (RFC-0001 §4.3, §4.4 Slot 3,
//! §7.7).

mod json_rpc_pipe;
mod protocol;
mod response;
mod stdio;
mod streamable_http;

pub use self::{
    protocol::{
        DEFAULT_MAX_LINE_BYTES, DEFAULT_MCP_REQUEST_TIMEOUT, MCP_PROTOCOL_VERSION, McpCallResult,
        McpClientConfig, McpServerInfo, McpToolInfo, McpTransportClient,
    },
    stdio::StdioMcpClient,
    streamable_http::{HttpBrokerEpochs, StreamableHttpMcpClient},
};
