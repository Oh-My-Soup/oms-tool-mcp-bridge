//! MCP OAuth 2.0 / OIDC PKCE (`S256`), RFC 9728 Protected Resource Metadata discovery,
//! RFC 8414 Authorization Server Metadata discovery, RFC 7591 Dynamic Client Registration,
//! SSRF-safe HTTPS enforcement, brokered [`oms_contracts::SecretHandleId`] credential storage,
//! and RFC 6750 `insufficient_scope` automatic step-up reauthorization (`R19`, `B5`).

mod credentials;
mod dcr;
mod discovery;
mod pinned_http;
mod pkce;
mod reauth;
mod token_exchange;
mod url_guard;

pub use self::{
    credentials::{
        DEFAULT_OAUTH_REFRESH_SKEW_MS, InMemoryOAuthSecretStore, MAX_OAUTH_SECRET_BYTES,
        MAX_STORED_SECRET_HANDLES, OAuthSecretBrokerStore, OAuthTokenHandle, RedactedSecret,
        oauth_access_token_handle, oauth_client_secret_handle, oauth_refresh_token_handle,
    },
    dcr::{
        DynamicClientRegistrationRequest, DynamicClientRegistrationResponse,
        dynamic_client_registration_preview, register_dynamic_client,
    },
    discovery::{
        AuthorizationServerMetadata, DEFAULT_OAUTH_DISCOVERY_TIMEOUT, MAX_AUTHORIZATION_SERVERS,
        MAX_OAUTH_METADATA_BYTES, MAX_OAUTH_SCOPES, OAuthDiscoveryOptions, OAuthDiscoveryResult,
        ProtectedResourceMetadata, StepUpChallenge, WwwAuthenticateChallenge,
        discover_oauth_metadata, extract_challenge_scopes, extract_insufficient_scope,
        extract_resource_metadata_url, extract_tool_result_www_authenticate, parse_scope_list,
        parse_www_authenticate, rfc8414_metadata_urls, rfc9728_metadata_urls,
    },
    pkce::{
        DEFAULT_OAUTH_LOGIN_TTL_MS, DEFAULT_OAUTH_TOKEN_TIMEOUT, MAX_OAUTH_TOKEN_RESPONSE_BYTES,
        McpOAuthLoginFlow, OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthLoginConfig,
        OAuthLoginState, PkcePair, generate_oauth_state, parse_oauth_callback_url,
        refresh_oauth_token_handle,
    },
    reauth::{
        DEFAULT_MAX_STEP_UP_ATTEMPTS, HARD_MAX_STEP_UP_ATTEMPTS, McpOAuthCoordinatorConfig,
        McpOAuthReauthCoordinator, OAuthClock, OAuthConsentHandler, StepUpReauthOutcome,
        StepUpReauthPlan, SystemOAuthClock, detect_step_up_reauth, merge_oauth_scopes,
    },
    token_exchange::{OAuthRevocationRequest, revoke_oauth_token},
    url_guard::{
        DEFAULT_OAUTH_DNS_TIMEOUT, HARD_MAX_OAUTH_DNS_TIMEOUT, MAX_OAUTH_RESOLVED_ADDRS,
        MAX_OAUTH_URL_BYTES, OAuthDnsResolver, OAuthUrlPolicy, StaticOAuthDnsResolver,
        TokioOAuthDnsResolver, ValidatedOAuthEndpoint, normalize_issuer_url,
        validate_and_resolve_oauth_url, validate_oauth_redirect_uri, validate_oauth_url,
        verify_response_redirect_safety,
    },
};
