//! MCP JSON-RPC 2.0 Stdio (confined via `oms-confinement`), Streamable HTTP (JSON + SSE
//! chunks), and Legacy SSE (`endpoint` event -> POST) clients routed strictly through
//! `HttpCredentialBroker` with `RedirectPolicy::DenyAll` (RFC-0001 §4.3, §4.4 Slot 3).

mod json_rpc_pipe;
mod legacy_sse;
mod methods;
mod notifications;
mod prompts;
mod protocol;
mod resources;
mod response;
mod roots;
mod sse_framing;
mod stdio;
mod streamable_http;

pub use self::{
    legacy_sse::LegacySseMcpClient,
    notifications::{
        DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL, HARD_MAX_PROGRESS_UPDATES_PER_CALL,
        MAX_NOTIFICATION_QUEUE, MAX_PROGRESS_MESSAGE_BYTES, McpProgressNotification,
        McpProgressToken, McpServerNotification, parse_progress_notification,
    },
    prompts::{
        MAX_PROMPT_ARGUMENT_NAME_BYTES, MAX_PROMPT_ARGUMENT_VALUE_BYTES, MAX_PROMPT_ARGUMENTS,
        MAX_PROMPT_MESSAGES, MAX_PROMPTS_PER_SERVER, McpPromptArgValue, McpPromptArgument,
        McpPromptInfo, McpPromptMessage, McpPromptResult, McpPromptRole, map_prompt_arguments,
        validate_prompt_arguments, validate_typed_prompt_arguments,
    },
    protocol::{
        DEFAULT_MAX_LINE_BYTES, DEFAULT_MCP_REQUEST_TIMEOUT, DEFAULT_RECONNECT_BASE_DELAY,
        DEFAULT_RECONNECT_MAX_ATTEMPTS, DEFAULT_RECONNECT_MAX_DELAY,
        DEFAULT_SSE_STREAM_IDLE_TIMEOUT, HARD_MAX_RECONNECT_ATTEMPTS, HARD_MAX_RECONNECT_DELAY,
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpMediaPayload, McpReconnectPolicy,
        McpServerInfo, McpToolInfo, McpTransportClient,
    },
    resources::{
        DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES, HARD_MAX_RESOURCE_PAYLOAD_BYTES,
        MAX_RESOURCE_CONTENT_ITEMS, MAX_RESOURCE_TEMPLATES_PER_SERVER, MAX_RESOURCES_PER_SERVER,
        MAX_SUBSCRIBED_RESOURCES_PER_SERVER, McpPromptsCapability, McpResourceAnnotations,
        McpResourceContent, McpResourceInfo, McpResourcePayload, McpResourceReadResult,
        McpResourceTemplateInfo, McpResourcesCapability, McpServerCapabilities, McpToolsCapability,
    },
    roots::{MAX_AUTHORIZED_ROOTS, McpAuthorizedRoot},
    stdio::StdioMcpClient,
    streamable_http::{HttpBrokerEpochs, StreamableHttpMcpClient},
};
