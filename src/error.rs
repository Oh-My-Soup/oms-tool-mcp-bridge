//! Typed error surface for `oms-tool-mcp-bridge` (RFC-0001 §7.7).

use oms_confinement::ConfinementError;
use oms_contracts::SessionId;
use oms_sdk::SdkError;
use oms_wire::WireError;
use thiserror::Error;

/// Unified error type returned by MCP capability attenuation, session scope management,
/// confined stdio spawning, and JSON-RPC 2.0 / HTTP broker transports.
#[derive(Debug, Error)]
pub enum McpError {
    /// Child MCP server requested capabilities exceeding its parent session's authority
    /// (`oms_kernel::delegate_capabilities` returned `AuthorityAmplification`).
    #[error("authority amplification denied for MCP server `{server_id}`: {reason}")]
    AuthorityAmplification { server_id: String, reason: String },

    /// Parent session capability set lacks `Delegate` permission.
    #[error("delegation denied for MCP server `{server_id}`: {reason}")]
    DelegationDenied { server_id: String, reason: String },

    /// Parent authority for this MCP server was revoked; all subsequent operations fail closed.
    #[error("MCP server `{server_id}` in {session_id} has been revoked")]
    Revoked {
        server_id: String,
        session_id: SessionId,
    },

    /// Attempted to access or register an MCP tool across incompatible session boundaries.
    #[error("session scope mismatch: expected {expected}, got {actual}")]
    SessionMismatch {
        expected: SessionId,
        actual: SessionId,
    },

    /// OS confinement policy violated zero-ambient-authority invariant or mismatched principal.
    #[error("invalid confinement policy for MCP server `{server_id}`: {reason}")]
    InvalidPolicy { server_id: String, reason: String },

    /// Underlying OS confinement error (`oms-confinement`).
    #[error("OS confinement error: {0}")]
    Confinement(#[from] ConfinementError),

    /// Malformed identifier, tool descriptor, or server name.
    #[error("invalid MCP descriptor: {0}")]
    InvalidDescriptor(String),

    /// JSON-RPC 2.0 wire/framing/schema violation.
    #[error("MCP protocol violation: {0}")]
    Protocol(String),

    /// Remote MCP server returned a JSON-RPC error object.
    #[error("MCP JSON-RPC error {code}: {message}")]
    JsonRpc {
        code: i64,
        message: String,
        data: Option<serde_json::Value>,
    },

    /// MCP request exceeded configured timeout.
    #[error("MCP request `{method}` timed out after {timeout_ms}ms")]
    Timeout { method: String, timeout_ms: u64 },

    /// NDJSON response line exceeded configured `max_line_bytes` limit.
    #[error("MCP response line exceeded max_line_bytes ({max_bytes})")]
    LineTooLong { max_bytes: usize },

    /// Underlying stdio pipe or transport closed unexpectedly.
    #[error("MCP transport closed: {0}")]
    TransportClosed(String),

    /// Host HTTP credential broker failed or rejected the request.
    #[error("MCP HTTP broker error: {0}")]
    HttpBroker(String),

    /// Error of the brokered request itself. It says whether the server may have received it.
    #[error("MCP HTTP broker error: {0}")]
    HttpRequest(SdkError),

    /// I/O error communicating with the confined child process.
    #[error("MCP I/O error: {0}")]
    Io(String),

    /// Remote MCP server rejected a request with an HTTP 401/403 authentication challenge
    /// (carrying any `WWW-Authenticate` header values for discovery or step-up reauth).
    #[error("MCP authentication challenge (HTTP {status}): {detail}")]
    AuthChallenge {
        status: u16,
        www_authenticate: Vec<String>,
        detail: String,
    },

    /// OAuth 2.0 / OIDC discovery, SSRF guard, PKCE login, DCR, token refresh, or step-up
    /// reauthorization failure (never includes raw secrets).
    #[error("MCP OAuth error: {0}")]
    OAuth(String),

    /// Requested MCP resource or server was not found in the active session scope.
    #[error("MCP resource not found: {0}")]
    ResourceNotFound(String),

    /// Requested MCP prompt was not found on the target server.
    #[error("MCP prompt not found: {0}")]
    PromptNotFound(String),

    /// Decoded MCP resource or response payload exceeded the configured byte bound (`CS-37`).
    #[error("MCP payload ({actual_bytes} bytes) exceeded maximum of {max_bytes} bytes")]
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },

    /// MCP response or paginated list exceeded the configured item or message count bound (`CS-37`).
    #[error("MCP {kind} count ({actual_items} items) exceeded maximum of {max_items} items")]
    TooManyItems {
        kind: String,
        max_items: usize,
        actual_items: usize,
    },
}

impl From<McpError> for SdkError {
    fn from(err: McpError) -> Self {
        match err {
            McpError::AuthorityAmplification { .. }
            | McpError::DelegationDenied { .. }
            | McpError::Revoked { .. }
            | McpError::SessionMismatch { .. }
            | McpError::InvalidPolicy { .. }
            | McpError::Confinement(_)
            | McpError::AuthChallenge { .. }
            | McpError::OAuth(_) => Self::CapabilityDenied(err.to_string()),
            McpError::InvalidDescriptor(msg) => Self::InvalidArgument(msg),
            McpError::ResourceNotFound(msg) | McpError::PromptNotFound(msg) => Self::NotFound(msg),
            McpError::PayloadTooLarge { .. } | McpError::TooManyItems { .. } => {
                Self::InvalidArgument(err.to_string())
            }
            McpError::HttpRequest(error) => error,
            McpError::Timeout { .. } => Self::TimedOut(err.to_string()),
            // The server got the request, but its answer is missing or unusable.
            McpError::TransportClosed(_)
            | McpError::Io(_)
            | McpError::Protocol(_)
            | McpError::LineTooLong { .. } => {
                Self::ConnectionLost(WireError::ConnectionClosed(err.to_string()))
            }
            other => Self::Internal(other.to_string()),
        }
    }
}
