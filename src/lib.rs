//! `oms-tool-mcp-bridge` — Confined MCP JSON-RPC 2.0 tool, resource, and prompt bridge with
//! transitive capability attenuation (`oms_kernel::delegate_capabilities`), OS confinement
//! (`oms-confinement`), immediate parent revocation process-tree termination, `.mcp.json`
//! discovery & consent gating, Streamable HTTP + Legacy SSE transports, rich media &
//! `structuredContent` mapping, bounded auto-reconnect, lifecycle notifications, per-session
//! `McpToolScope` isolation, `mcp://<server>/<uri>` resolution, typed prompt execution, and
//! SSRF-safe OAuth 2.0 / OIDC PKCE + RFC 9728/8414 discovery + `insufficient_scope` step-up
//! reauthorization for OMS v2 (RFC-0001 v5 §4.3, §4.4 Slot 3, §7.7).

#![forbid(unsafe_code)]

mod bridged_tool;
pub mod client;
pub mod config;
pub mod error;
pub mod manager;
pub mod oauth;
pub mod resource_uri;
pub mod scope;

use std::sync::Arc;

pub use bridged_tool::{McpBridgedCatalog, McpBridgedTool, SharedImageResolver};
pub use client::{
    DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_PROGRESS_UPDATES_PER_CALL,
    DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES, DEFAULT_MCP_REQUEST_TIMEOUT, DEFAULT_RECONNECT_BASE_DELAY,
    DEFAULT_RECONNECT_MAX_ATTEMPTS, DEFAULT_RECONNECT_MAX_DELAY,
    HARD_MAX_PROGRESS_UPDATES_PER_CALL, HARD_MAX_RECONNECT_ATTEMPTS, HARD_MAX_RECONNECT_DELAY,
    HARD_MAX_RESOURCE_PAYLOAD_BYTES, HttpBrokerEpochs, LegacySseMcpClient, MAX_AUTHORIZED_ROOTS,
    MAX_NOTIFICATION_QUEUE, MAX_PROGRESS_MESSAGE_BYTES, MAX_PROMPT_ARGUMENT_NAME_BYTES,
    MAX_PROMPT_ARGUMENT_VALUE_BYTES, MAX_PROMPT_ARGUMENTS, MAX_PROMPT_MESSAGES,
    MAX_PROMPTS_PER_SERVER, MAX_RESOURCE_CONTENT_ITEMS, MAX_RESOURCE_TEMPLATES_PER_SERVER,
    MAX_RESOURCES_PER_SERVER, MAX_SUBSCRIBED_RESOURCES_PER_SERVER, MCP_PROTOCOL_VERSION,
    McpAuthorizedRoot, McpCallResult, McpClientConfig, McpMediaPayload, McpProgressNotification,
    McpProgressToken, McpPromptArgValue, McpPromptArgument, McpPromptInfo, McpPromptMessage,
    McpPromptResult, McpPromptRole, McpPromptsCapability, McpReconnectPolicy,
    McpResourceAnnotations, McpResourceContent, McpResourceInfo, McpResourcePayload,
    McpResourceReadResult, McpResourceTemplateInfo, McpResourcesCapability, McpServerCapabilities,
    McpServerInfo, McpServerNotification, McpToolInfo, McpToolsCapability, McpTransportClient,
    StdioMcpClient, StreamableHttpMcpClient, map_prompt_arguments, parse_progress_notification,
    validate_prompt_arguments, validate_typed_prompt_arguments,
};
pub use config::{
    DiscoveredMcpConfigs, EnvVarRef, MAX_MCP_ARGS, MAX_MCP_CONFIG_BYTES, MAX_MCP_ENV_ENTRIES,
    MAX_MCP_HEADERS, MAX_MCP_SERVERS, McpConfigScope, McpDiscoveryOptions, McpServerConfig,
    McpTransportConfig, ParsedMcpConfigFile, discover_mcp_configs,
    discover_mcp_configs_with_options, expand_env_references, parse_env_references,
    parse_mcp_config_str, parse_only_mcp_list,
};
pub use error::McpError;
pub use manager::{McpManager, McpManagerEvent, McpResolvedResource, McpServerResourcesSnapshot};
pub use oauth::{
    AuthorizationServerMetadata, DEFAULT_MAX_STEP_UP_ATTEMPTS, DEFAULT_OAUTH_DISCOVERY_TIMEOUT,
    DEFAULT_OAUTH_LOGIN_TTL_MS, DEFAULT_OAUTH_REFRESH_SKEW_MS, DEFAULT_OAUTH_TOKEN_TIMEOUT,
    DynamicClientRegistrationRequest, DynamicClientRegistrationResponse, HARD_MAX_STEP_UP_ATTEMPTS,
    InMemoryOAuthSecretStore, MAX_AUTHORIZATION_SERVERS, MAX_OAUTH_METADATA_BYTES,
    MAX_OAUTH_SCOPES, MAX_OAUTH_SECRET_BYTES, MAX_OAUTH_TOKEN_RESPONSE_BYTES, MAX_OAUTH_URL_BYTES,
    MAX_STORED_SECRET_HANDLES, McpOAuthCoordinatorConfig, McpOAuthLoginFlow,
    McpOAuthReauthCoordinator, OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthClock,
    OAuthConsentHandler, OAuthDiscoveryOptions, OAuthDiscoveryResult, OAuthLoginConfig,
    OAuthLoginState, OAuthSecretBrokerStore, OAuthTokenHandle, OAuthUrlPolicy, PkcePair,
    ProtectedResourceMetadata, RedactedSecret, StepUpChallenge, StepUpReauthOutcome,
    StepUpReauthPlan, SystemOAuthClock, WwwAuthenticateChallenge, detect_step_up_reauth,
    discover_oauth_metadata, dynamic_client_registration_preview, extract_challenge_scopes,
    extract_insufficient_scope, extract_resource_metadata_url,
    extract_tool_result_www_authenticate, generate_oauth_state, merge_oauth_scopes,
    normalize_issuer_url, oauth_access_token_handle, oauth_client_secret_handle,
    oauth_refresh_token_handle, parse_oauth_callback_url, parse_scope_list, parse_www_authenticate,
    refresh_oauth_token_handle, register_dynamic_client, rfc8414_metadata_urls,
    rfc9728_metadata_urls, validate_oauth_redirect_uri, validate_oauth_url,
    verify_response_redirect_safety,
};
use oms_contracts::{ContractSlot, TrustClass};
use oms_sdk::{RpcToolServer, Tool, default_handshake_info};
use oms_wire::{WireLimits, proto::HandshakeInfo};
pub use resource_uri::{
    MAX_MCP_URI_BYTES, MAX_URI_SEGMENTS, MAX_URI_TEMPLATE_EXPRESSIONS, McpResourceUri,
    UriTemplateMatch, expand_uri_template, is_bare_mcp_catalog_uri, match_uri_template,
    normalize_resource_uri,
};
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

/// Build the RPC [`HandshakeInfo`] advertised by the standalone `oms-tool-mcp-bridge` binary.
pub fn handshake_info(limits: &WireLimits) -> HandshakeInfo {
    default_handshake_info(
        MODULE_ID,
        MODULE_VERSION,
        TrustClass::ConfinedNative,
        &[ContractSlot::Tool],
        limits,
    )
}

/// Build a ready-to-serve [`RpcToolServer`] hosting the supplied bridged MCP tools.
pub fn build_rpc_server<I>(tools: I) -> RpcToolServer
where
    I: IntoIterator<Item = Arc<dyn Tool>>,
{
    let limits = WireLimits::default();
    let mut server = RpcToolServer::new(handshake_info(&limits)).with_limits(limits);
    for tool in tools {
        server = server.with_tool(tool);
    }
    server
}
