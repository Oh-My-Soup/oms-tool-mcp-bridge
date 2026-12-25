//! MCP protocol types, reconnect policy, validated media payloads, and the client interface
//! implemented by Stdio, Streamable HTTP, and Legacy SSE transports.

use std::{collections::BTreeMap, fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use oms_contracts::{BlobRef, ContentBlock, ContentDigest, ToolArtifact};
use oms_provider_support::media::{
    EncodedImageBlock, ImageEncodeError, InMemoryImagePayloadResolver, MAX_INLINE_IMAGE_BYTES,
};
use oms_sdk::ProgressReporter;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use super::{
    notifications::{DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL, McpServerNotification},
    prompts::{McpPromptInfo, McpPromptResult},
    resources::{
        DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES, HARD_MAX_RESOURCE_PAYLOAD_BYTES, McpResourceInfo,
        McpResourceReadResult, McpResourceTemplateInfo, McpServerCapabilities,
    },
    roots::McpAuthorizedRoot,
};
use crate::{error::McpError, scope::McpServerPrincipal};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Default per-request MCP JSON-RPC timeout (10 seconds).
pub const DEFAULT_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Default idle timeout between chunks on a long-lived legacy SSE GET stream (5 minutes).
///
/// Kept much longer than [`DEFAULT_MCP_REQUEST_TIMEOUT`] so periodic keepalives (e.g., every 15s)
/// do not tear down an active legacy SSE session while remaining finite (`CS-37`).
pub const DEFAULT_SSE_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default hard cap on a single NDJSON line or SSE frame received from an MCP server (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;

/// Default maximum bounded auto-reconnect attempts on a dropped transport (`CS-37`).
pub const DEFAULT_RECONNECT_MAX_ATTEMPTS: u32 = 2;

/// Hard upper ceiling on bounded auto-reconnect attempts (`CS-37`).
pub const HARD_MAX_RECONNECT_ATTEMPTS: u32 = 5;

/// Default initial backoff delay before the first reconnect attempt.
pub const DEFAULT_RECONNECT_BASE_DELAY: Duration = Duration::from_millis(50);

/// Default maximum backoff delay between reconnect attempts.
pub const DEFAULT_RECONNECT_MAX_DELAY: Duration = Duration::from_secs(1);

/// Hard upper ceiling on per-attempt reconnect backoff delay (`CS-37`).
pub const HARD_MAX_RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// Bounded reconnect policy applied when an MCP transport drops unexpectedly (`CS-36`, `CS-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpReconnectPolicy {
    /// Maximum reconnect attempts per failure (`0` disables auto-reconnect; clamped to
    /// [`HARD_MAX_RECONNECT_ATTEMPTS`]).
    pub max_attempts: u32,
    /// Initial backoff delay before attempt 1 (clamped to [`HARD_MAX_RECONNECT_DELAY`]).
    pub base_delay: Duration,
    /// Maximum backoff delay for exponential growth (clamped to [`HARD_MAX_RECONNECT_DELAY`]).
    pub max_delay: Duration,
}

impl Default for McpReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_RECONNECT_MAX_ATTEMPTS,
            base_delay: DEFAULT_RECONNECT_BASE_DELAY,
            max_delay: DEFAULT_RECONNECT_MAX_DELAY,
        }
    }
}

impl McpReconnectPolicy {
    /// Policy that disables automatic reconnection (`max_attempts = 0`).
    pub const fn disabled() -> Self {
        Self {
            max_attempts: 0,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        }
    }

    /// Effective attempt count clamped to [`HARD_MAX_RECONNECT_ATTEMPTS`].
    pub const fn effective_max_attempts(&self) -> u32 {
        if self.max_attempts > HARD_MAX_RECONNECT_ATTEMPTS {
            HARD_MAX_RECONNECT_ATTEMPTS
        } else {
            self.max_attempts
        }
    }

    /// Compute bounded exponential backoff delay for 1-indexed `attempt` using checked arithmetic.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let base_ms = u64::try_from(self.base_delay.min(HARD_MAX_RECONNECT_DELAY).as_millis())
            .unwrap_or(u64::MAX);
        let max_ms = u64::try_from(self.max_delay.min(HARD_MAX_RECONNECT_DELAY).as_millis())
            .unwrap_or(u64::MAX)
            .max(base_ms);
        let shift = attempt.saturating_sub(1).min(16);
        let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
        let delay_ms = base_ms.saturating_mul(factor).min(max_ms);
        Duration::from_millis(delay_ms)
    }
}

/// Configuration for [`StdioMcpClient`](super::StdioMcpClient),
/// [`StreamableHttpMcpClient`](super::StreamableHttpMcpClient), and
/// [`LegacySseMcpClient`](super::LegacySseMcpClient).
#[derive(Debug, Clone)]
pub struct McpClientConfig {
    pub request_timeout: Duration,
    /// Maximum idle time between chunks on a legacy SSE GET stream (clamped to `>= 1ms` so `0`
    /// never falls back to the HTTP broker's default 30-second timeout).
    pub sse_stream_idle_timeout: Duration,
    pub max_line_bytes: usize,
    pub client_name: String,
    pub client_version: String,
    /// Explicitly authorized workspace roots exposed on `roots/list` (defaults to empty; never
    /// falls back to `$HOME`).
    pub authorized_roots: Vec<McpAuthorizedRoot>,
    /// Bounded auto-reconnect policy for dropped transports.
    pub reconnect_policy: McpReconnectPolicy,
    /// Maximum decoded byte size accepted for inline MCP media payloads (clamped to
    /// [`MAX_INLINE_IMAGE_BYTES`]).
    pub max_media_bytes: usize,
    /// Maximum decoded byte size accepted for `resources/read` payloads (clamped to
    /// [`HARD_MAX_RESOURCE_PAYLOAD_BYTES`]).
    pub max_resource_bytes: usize,
    /// Maximum `notifications/progress` updates forwarded per tool call.
    pub max_progress_updates: usize,
}

impl Default for McpClientConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
            sse_stream_idle_timeout: DEFAULT_SSE_STREAM_IDLE_TIMEOUT,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            client_name: "oms-tool-mcp-bridge".to_owned(),
            client_version: env!("CARGO_PKG_VERSION").to_owned(),
            authorized_roots: Vec::new(),
            reconnect_policy: McpReconnectPolicy::default(),
            max_media_bytes: MAX_INLINE_IMAGE_BYTES,
            max_resource_bytes: DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES,
            max_progress_updates: DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL,
        }
    }
}

impl McpClientConfig {
    /// Override per-request timeout.
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Override the idle timeout between chunks on a long-lived legacy SSE GET stream.
    pub const fn with_sse_stream_idle_timeout(mut self, timeout: Duration) -> Self {
        self.sse_stream_idle_timeout = timeout;
        self
    }

    /// Override maximum NDJSON line / SSE frame byte limit.
    pub const fn with_max_line_bytes(mut self, max_bytes: usize) -> Self {
        self.max_line_bytes = max_bytes;
        self
    }

    /// Configure the strictly scoped workspace roots advertised to `roots/list`.
    pub fn with_authorized_roots(mut self, roots: Vec<McpAuthorizedRoot>) -> Self {
        self.authorized_roots = roots;
        self
    }

    /// Configure the bounded auto-reconnect policy.
    pub const fn with_reconnect_policy(mut self, policy: McpReconnectPolicy) -> Self {
        self.reconnect_policy = policy;
        self
    }

    /// Configure maximum decoded byte size for inline MCP media payloads (clamped to
    /// [`MAX_INLINE_IMAGE_BYTES`]).
    pub fn with_max_media_bytes(mut self, max_bytes: usize) -> Self {
        self.max_media_bytes = max_bytes.min(MAX_INLINE_IMAGE_BYTES);
        self
    }

    /// Configure maximum decoded byte size for `resources/read` payloads (clamped to
    /// [`HARD_MAX_RESOURCE_PAYLOAD_BYTES`]).
    pub fn with_max_resource_bytes(mut self, max_bytes: usize) -> Self {
        self.max_resource_bytes = max_bytes.clamp(1, HARD_MAX_RESOURCE_PAYLOAD_BYTES);
        self
    }

    /// Configure maximum `notifications/progress` updates forwarded per tool call.
    pub const fn with_max_progress_updates(mut self, max_updates: usize) -> Self {
        self.max_progress_updates = max_updates;
        self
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

/// Decoded and SHA-256 content-addressed binary media payload returned by an MCP tool call.
///
/// Redacts raw binary payload bytes in [`fmt::Debug`] (`CS-54`, `CS-55`).
#[derive(Clone, PartialEq, Eq)]
pub struct McpMediaPayload {
    pub blob_ref: BlobRef,
    pub digest: ContentDigest,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

impl fmt::Debug for McpMediaPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("McpMediaPayload")
            .field("blob_ref", &self.blob_ref)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

impl McpMediaPayload {
    /// Validate and convert this media payload into a provider-ready [`EncodedImageBlock`].
    pub fn to_encoded_image(&self) -> Result<EncodedImageBlock, ImageEncodeError> {
        EncodedImageBlock::from_bytes(&self.media_type, &self.bytes, None)
    }
}

/// Structured result of an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallResult {
    pub content: Vec<ContentBlock>,
    pub is_error: bool,
    pub raw_json: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ToolArtifact>,
    #[serde(skip)]
    pub media_payloads: Vec<McpMediaPayload>,
}

impl McpCallResult {
    /// Register all validated decoded media payloads from this result into `resolver` so
    /// downstream model providers can resolve [`ContentBlock::ImageRef`] blocks via
    /// [`oms_provider_support::media::resolve_and_encode_image_ref`].
    pub fn populate_image_resolver(&self, resolver: &mut InMemoryImagePayloadResolver) {
        for payload in &self.media_payloads {
            resolver.insert(payload.blob_ref.clone(), payload.bytes.clone());
        }
    }
}

/// Transport-neutral MCP client interface implemented by
/// [`StdioMcpClient`](super::StdioMcpClient),
/// [`StreamableHttpMcpClient`](super::StreamableHttpMcpClient), and
/// [`LegacySseMcpClient`](super::LegacySseMcpClient).
#[async_trait]
pub trait McpTransportClient: Send + Sync {
    /// Bound authority principal for this MCP server connection.
    fn principal(&self) -> &Arc<McpServerPrincipal>;

    /// Server metadata negotiated during `initialize`.
    fn server_info(&self) -> &McpServerInfo;

    /// Server capabilities negotiated during `initialize`.
    fn server_capabilities(&self) -> McpServerCapabilities {
        McpServerCapabilities::default()
    }

    /// Call MCP `tools/list`.
    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError>;

    /// Call MCP `tools/call`.
    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError>;

    /// Call MCP `tools/call` while forwarding bounded `notifications/progress` updates to
    /// `progress` when provided.
    async fn call_tool_with_progress(
        &self,
        name: &str,
        arguments: serde_json::Value,
        progress: Option<ProgressReporter>,
    ) -> Result<McpCallResult, McpError> {
        let _ = progress;
        self.call_tool(name, arguments).await
    }

    /// Call MCP `resources/list` across all bounded cursor pages.
    async fn list_resources(&self) -> Result<Vec<McpResourceInfo>, McpError> {
        Err(McpError::Protocol(
            "resources/list is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `resources/templates/list` across all bounded cursor pages.
    ///
    /// Returns an empty list if the server responds with JSON-RPC `-32601` (Method not found).
    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        Err(McpError::Protocol(
            "resources/templates/list is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `resources/read` for `uri`, enforcing bounded payload sizes (`CS-37`).
    async fn read_resource(&self, uri: &str) -> Result<McpResourceReadResult, McpError> {
        let _ = uri;
        Err(McpError::Protocol(
            "resources/read is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `resources/subscribe` for `uri`.
    async fn subscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        let _ = uri;
        Err(McpError::Protocol(
            "resources/subscribe is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `resources/unsubscribe` for `uri`.
    async fn unsubscribe_resource(&self, uri: &str) -> Result<(), McpError> {
        let _ = uri;
        Err(McpError::Protocol(
            "resources/unsubscribe is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `prompts/list` across all bounded cursor pages.
    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        Err(McpError::Protocol(
            "prompts/list is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Call MCP `prompts/get` for `name` with optional string arguments.
    async fn get_prompt(
        &self,
        name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        let _ = (name, arguments);
        Err(McpError::Protocol(
            "prompts/get is not supported by this MCP transport".to_owned(),
        ))
    }

    /// Monotonic counter incremented each time this server emits `notifications/tools/list_changed`.
    fn tools_list_revision(&self) -> u64 {
        0
    }

    /// Monotonic counter incremented each time this server emits
    /// `notifications/resources/list_changed`.
    fn resources_list_revision(&self) -> u64 {
        0
    }

    /// Monotonic counter incremented each time this server emits
    /// `notifications/prompts/list_changed`.
    fn prompts_list_revision(&self) -> u64 {
        0
    }

    /// Subscribe to server-initiated lifecycle notifications (`notifications/tools/list_changed`,
    /// `notifications/resources/list_changed`, `notifications/resources/updated`,
    /// `notifications/prompts/list_changed`, `notifications/progress`, etc.) when supported by
    /// the transport.
    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        None
    }

    /// Explicitly reconnect the underlying transport (subject to principal revocation checks).
    async fn reconnect(&self) -> Result<(), McpError> {
        Err(McpError::Protocol(
            "reconnect is not supported by this MCP transport".to_owned(),
        ))
    }
}
