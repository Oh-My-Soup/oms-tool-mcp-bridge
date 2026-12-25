//! Integration tests for MCP OAuth 2.0 / OIDC PKCE (`S256`), RFC 9728 Protected Resource
//! Metadata discovery, RFC 8414 Authorization Server Metadata discovery, RFC 7591 Dynamic Client
//! Registration, SSRF-safe HTTPS enforcement, brokered [`SecretHandleId`] storage, automatic
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` step-up reauthorization,
//! and secret redaction (`R19`, `B5`, `CS-34`, `CS-37`, `CS-54`).

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oms_contracts::{
    AuthorizationDomain, ContentBlock, HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy,
    SessionId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{HttpCredentialBroker, SdkError};
use oms_tool_mcp_bridge::{
    DEFAULT_OAUTH_TOKEN_TIMEOUT, DynamicClientRegistrationRequest, HttpBrokerEpochs,
    InMemoryOAuthSecretStore, McpClientConfig, McpError, McpOAuthCoordinatorConfig,
    McpOAuthLoginFlow, McpOAuthReauthCoordinator, McpServerPrincipal, McpTransportClient,
    OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthConsentHandler, OAuthDiscoveryOptions,
    OAuthLoginConfig, OAuthLoginState, OAuthSecretBrokerStore, OAuthUrlPolicy, PkcePair,
    RedactedSecret, StepUpReauthOutcome, StreamableHttpMcpClient, discover_oauth_metadata,
    extract_insufficient_scope, extract_tool_result_www_authenticate, parse_oauth_callback_url,
    refresh_oauth_token_handle, register_dynamic_client, validate_oauth_url,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use url::{Url, form_urlencoded};

// ============================================================================
// Minimal Real Local TCP Mock HTTP Server + Brokered Secret-Injecting Client
// ============================================================================

struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct HttpReply {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(value).unwrap(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    }
}

struct MockHttpServer {
    base_url: String,
    handle: JoinHandle<()>,
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_mock_http_server<F>(handler: F) -> MockHttpServer
where
    F: Fn(HttpRequest) -> HttpReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());
    let shared_handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler_ref = Arc::clone(&shared_handler);
            tokio::spawn(async move {
                handle_http_connection(stream, handler_ref).await;
            });
        }
    });

    MockHttpServer { base_url, handle }
}

async fn handle_http_connection<F>(mut stream: TcpStream, handler: Arc<F>)
where
    F: Fn(HttpRequest) -> HttpReply + Send + Sync + 'static,
{
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    let header_end = loop {
        let read = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(count) => count,
        };
        raw.extend_from_slice(&buf[..read]);
        if let Some(pos) = find_double_crlf(&raw) {
            break pos;
        }
        if raw.len() > 256 * 1024 {
            return;
        }
    };

    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((key, val)) = line.split_once(':') {
            headers.insert(key.trim().to_ascii_lowercase(), val.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|val| val.parse().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while raw.len().saturating_sub(body_start) < content_len {
        let read = match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        raw.extend_from_slice(&buf[..read]);
    }
    let body_end = (body_start + content_len).min(raw.len());
    let body = raw[body_start..body_end].to_vec();

    let reply = handler(HttpRequest {
        method,
        path,
        headers,
        body,
    });

    let mut wire = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        reply.status,
        reply.reason,
        reply.body.len()
    );
    for (name, value) in reply.headers {
        writeln!(wire, "{name}: {value}\r").unwrap();
    }
    wire.push_str("\r\n");

    drop(stream.write_all(wire.as_bytes()).await);
    drop(stream.write_all(&reply.body).await);
    drop(stream.shutdown().await);
}

fn find_double_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Real local TCP HTTP broker enforcing [`RedirectPolicy::DenyAll`] and injecting bearer tokens
/// strictly from [`InMemoryOAuthSecretStore`] by opaque [`oms_contracts::SecretHandleId`].
struct LocalTcpBroker {
    secret_store: Arc<InMemoryOAuthSecretStore>,
}

impl LocalTcpBroker {
    fn new(secret_store: Arc<InMemoryOAuthSecretStore>) -> Self {
        Self { secret_store }
    }
}

#[async_trait]
impl HttpCredentialBroker for LocalTcpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed = Url::parse(&req.url)
            .map_err(|err| SdkError::InvalidArgument(format!("bad url: {err}")))?;
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|err| SdkError::Internal(format!("connect failed: {err}")))?;

        let mut path_and_query = parsed.path().to_owned();
        if let Some(qry) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(qry);
        }

        let mut headers = req.headers.clone();
        if let Some(ref handle) = req.secret_handle {
            if let Ok(Some(secret)) = self.secret_store.get_secret(handle).await {
                let header_name = req
                    .credential_header
                    .clone()
                    .unwrap_or_else(|| "authorization".to_owned());
                let prefix = req.credential_prefix.clone().unwrap_or_default();
                headers.insert(header_name, format!("{prefix}{}", secret.expose()));
            }
        }

        let mut wire = format!(
            "{} {} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Length: {}\r\nConnection: close\r\n",
            req.method,
            path_and_query,
            req.body.len()
        );
        for (name, value) in &headers {
            writeln!(wire, "{name}: {value}\r").unwrap();
        }
        wire.push_str("\r\n");

        stream
            .write_all(wire.as_bytes())
            .await
            .map_err(|err| SdkError::Internal(format!("write failed: {err}")))?;
        if !req.body.is_empty() {
            stream
                .write_all(&req.body)
                .await
                .map_err(|err| SdkError::Internal(format!("write body failed: {err}")))?;
        }

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|err| SdkError::Internal(format!("read failed: {err}")))?;

        let header_end = find_double_crlf(&raw)
            .ok_or_else(|| SdkError::Internal("malformed HTTP response".to_owned()))?;
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(500);

        let mut resp_headers = BTreeMap::new();
        for line in lines {
            if let Some((key, val)) = line.split_once(':') {
                let lower_key = key.trim().to_ascii_lowercase();
                let trimmed_val = val.trim().to_owned();
                resp_headers
                    .entry(lower_key)
                    .and_modify(|existing: &mut String| {
                        existing.push('\n');
                        existing.push_str(&trimmed_val);
                    })
                    .or_insert(trimmed_val);
            }
        }

        // Strict DenyAll enforcement on redirects.
        if req.redirect_policy == RedirectPolicy::DenyAll && (300..400).contains(&status) {
            return Ok(HttpBrokerResponse {
                status,
                headers: resp_headers,
                body: raw[header_end + 4..].to_vec(),
                final_url: req.url,
                redirect_count: 0,
            });
        }

        Ok(HttpBrokerResponse {
            status,
            headers: resp_headers,
            body: raw[header_end + 4..].to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

fn parse_form_body(body: &[u8]) -> HashMap<String, String> {
    form_urlencoded::parse(body)
        .map(|(key, val)| (key.into_owned(), val.into_owned()))
        .collect()
}

fn make_http_principal(server_id: &str, session_id: SessionId) -> Arc<McpServerPrincipal> {
    let mut parent_flags = CapFlags::empty();
    parent_flags.network_connect = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(31),
        secret_scope: ResourceScope::Single(31),
    };
    let mut child_flags = CapFlags::empty();
    child_flags.network_connect = true;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(31),
        secret_scope: ResourceScope::Single(31),
    };
    Arc::new(
        McpServerPrincipal::attenuate(
            server_id,
            session_id,
            AuthorizationDomain::new("domain-oauth-test").unwrap(),
            parent,
            child,
        )
        .unwrap(),
    )
}

// ============================================================================
// Tests: RFC 9728 / RFC 8414 Discovery Against Real Mock HTTP Server
// ============================================================================

#[tokio::test]
async fn protected_resource_and_authorization_server_metadata_discovery_works_against_mock_http_server()
 {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_slot);

    let server = start_mock_http_server(move |req| {
        let base = base_for_handler.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/tenant/mcp") => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/tenant/mcp"),
                    "authorization_servers": [format!("{base}/auth")],
                    "scopes_supported": ["mcp:read"],
                    "bearer_methods_supported": ["header"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/auth") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/auth"),
                    "authorization_endpoint": format!("{base}/auth/authorize"),
                    "token_endpoint": format!("{base}/auth/token"),
                    "registration_endpoint": format!("{base}/auth/register"),
                    "scopes_supported": ["mcp:read", "mcp:write", "admin:all"],
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            _ => HttpReply::json(404, &json!({ "error": "not_found" })),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(store);
    let options = OAuthDiscoveryOptions {
        url_policy: OAuthUrlPolicy::for_loopback_tests(),
        ..OAuthDiscoveryOptions::default()
    };

    let discovered = discover_oauth_metadata(
        &broker,
        &format!("{}/tenant/mcp", server.base_url),
        HttpBrokerEpochs::default(),
        &options,
    )
    .await
    .expect("RFC 9728 -> RFC 8414 discovery must succeed");

    assert_eq!(
        discovered.resource,
        format!("{}/tenant/mcp", server.base_url)
    );
    assert!(!discovered.resource_is_fallback);
    assert_eq!(
        discovered.authorization_server.issuer,
        format!("{}/auth", server.base_url)
    );
    assert_eq!(
        discovered.authorization_server.authorization_endpoint,
        format!("{}/auth/authorize", server.base_url)
    );
    assert_eq!(
        discovered.authorization_server.token_endpoint,
        format!("{}/auth/token", server.base_url)
    );
    assert_eq!(
        discovered
            .authorization_server
            .registration_endpoint
            .as_deref(),
        Some(format!("{}/auth/register", server.base_url).as_str())
    );
    // Scopes come from Protected Resource Metadata, NOT the authorization server's catalogue!
    assert_eq!(discovered.scopes, vec!["mcp:read"]);
}

#[tokio::test]
async fn discovery_refuses_issuer_mismatch_redirects_missing_s256_and_ssrf_targets() {
    // 1. Strict SSRF policy blocks HTTP, private, link-local, loopback, and cloud metadata.
    let strict = OAuthUrlPolicy::strict();
    for forbidden in [
        "http://auth.example.com/token",
        "https://127.0.0.1/token",
        "https://10.0.0.1/token",
        "https://172.16.1.1/token",
        "https://192.168.0.1/token",
        "https://169.254.169.254/latest/meta-data/",
        "https://[fe80::1]/token",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            validate_oauth_url(forbidden, &strict).is_err(),
            "strict SSRF policy must refuse `{forbidden}`"
        );
    }

    // 2. Issuer mismatch (RFC 8414 §3.3) fails closed even if origin-root serves a different AS!
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let mismatch_server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/.well-known/oauth-protected-resource/mcp" => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/tenant-as")]
                }),
            ),
            "/.well-known/oauth-authorization-server/tenant-as" => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/wrong-issuer"),
                    "authorization_endpoint": format!("{base}/wrong/authorize"),
                    "token_endpoint": format!("{base}/wrong/token")
                }),
            ),
            "/.well-known/oauth-authorization-server" => HttpReply::json(
                200,
                &json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/root/authorize"),
                    "token_endpoint": format!("{base}/root/token")
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = mismatch_server.base_url.clone();

    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(store);
    let opts = OAuthDiscoveryOptions {
        url_policy: OAuthUrlPolicy::for_loopback_tests(),
        ..OAuthDiscoveryOptions::default()
    };

    let mismatch_err = discover_oauth_metadata(
        &broker,
        &format!("{}/mcp", mismatch_server.base_url),
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&mismatch_err, McpError::OAuth(msg) if msg.contains("issuer mismatch")),
        "expected issuer mismatch error, got {mismatch_err:?}"
    );

    // 3. HTTP 302 redirect on discovery endpoint is refused under RedirectPolicy::DenyAll!
    let redirect_server = start_mock_http_server(move |_req| {
        HttpReply::json(302, &json!({}))
            .with_header("Location", "https://attacker.example.com/evil")
    })
    .await;
    let redirect_err = discover_oauth_metadata(
        &broker,
        &format!("{}/mcp", redirect_server.base_url),
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&redirect_err, McpError::OAuth(msg) if msg.contains("redirect refused")),
        "expected redirect refusal, got {redirect_err:?}"
    );

    // 4. Server explicitly forbidding PKCE S256 (only advertising `plain`) fails closed.
    let plain_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let plain_ref = Arc::clone(&plain_slot);
    let plain_pkce_server = start_mock_http_server(move |req| {
        let base = plain_ref.lock().unwrap().clone();
        if req.path == "/.well-known/oauth-authorization-server" {
            HttpReply::json(
                200,
                &json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "code_challenge_methods_supported": ["plain"]
                }),
            )
        } else {
            HttpReply::json(404, &json!({}))
        }
    })
    .await;
    *plain_slot.lock().unwrap() = plain_pkce_server.base_url.clone();

    let pkce_err = discover_oauth_metadata(
        &broker,
        &plain_pkce_server.base_url,
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&pkce_err, McpError::OAuth(msg) if msg.contains("S256")),
        "expected PKCE S256 refusal, got {pkce_err:?}"
    );
}

// ============================================================================
// Tests: PKCE S256 State Machine + RFC 7591 DCR + Token Refresh
// ============================================================================

#[tokio::test]
async fn pkce_login_flow_with_dynamic_client_registration_and_token_refresh_validates_verifier() {
    let expected_challenge: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let challenge_for_server = Arc::clone(&expected_challenge);

    let server =
        start_mock_http_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/auth/register") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["token_endpoint_auth_method"], "none");
                HttpReply::json(
                    201,
                    &json!({
                        "client_id": "dcr-client-42",
                        "client_secret": "dcr-super-secret-xyz",
                        "registration_access_token": "reg-secret-token-abc"
                    }),
                )
            }
            ("POST", "/auth/token") => {
                let form = parse_form_body(&req.body);
                match form.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        assert_eq!(
                            form.get("client_id").map(String::as_str),
                            Some("dcr-client-42")
                        );
                        assert_eq!(
                            form.get("client_secret").map(String::as_str),
                            Some("dcr-super-secret-xyz")
                        );
                        let verifier = form
                            .get("code_verifier")
                            .expect("PKCE code_verifier required");
                        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                        let expected = challenge_for_server.lock().unwrap().clone().unwrap();
                        assert_eq!(computed, expected, "PKCE S256 challenge must verify");

                        HttpReply::json(
                            200,
                            &json!({
                                "access_token": "tok-access-initial-secret",
                                "refresh_token": "tok-refresh-initial-secret",
                                "token_type": "Bearer",
                                "expires_in": 600,
                                "scope": "mcp:read offline_access"
                            }),
                        )
                    }
                    Some("refresh_token") => {
                        assert_eq!(
                            form.get("refresh_token").map(String::as_str),
                            Some("tok-refresh-initial-secret")
                        );
                        assert_eq!(
                            form.get("client_secret").map(String::as_str),
                            Some("dcr-super-secret-xyz")
                        );
                        HttpReply::json(
                            200,
                            &json!({
                                "access_token": "tok-access-refreshed-secret",
                                "refresh_token": "tok-refresh-rotated-secret",
                                "token_type": "Bearer",
                                "expires_in": 3600,
                                "scope": "mcp:read offline_access"
                            }),
                        )
                    }
                    other => panic!("unexpected grant_type: {other:?}"),
                }
            }
            _ => HttpReply::json(404, &json!({})),
        })
        .await;

    let secret_store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(Arc::clone(&secret_store));

    let mut login_cfg = OAuthLoginConfig::new(
        format!("{}/auth/authorize", server.base_url),
        format!("{}/auth/token", server.base_url),
        "http://127.0.0.1:4567/callback",
    );
    login_cfg.registration_endpoint = Some(format!("{}/auth/register", server.base_url));
    login_cfg.scopes = vec!["mcp:read".to_owned(), "offline_access".to_owned()];
    login_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    // Verify CSRF state mismatch fails closed and moves state machine to Failed.
    let mut bad_flow = McpOAuthLoginFlow::new("csrf-srv", login_cfg.clone()).unwrap();
    let bad_prompt = bad_flow
        .begin(
            &broker,
            secret_store.as_ref(),
            HttpBrokerEpochs::default(),
            1_000,
        )
        .await
        .unwrap();
    let wrong_cb = parse_oauth_callback_url(&format!(
        "http://127.0.0.1:4567/callback?code=code-1&state=wrong-state-{}",
        bad_prompt.state
    ))
    .unwrap();
    let csrf_err = bad_flow
        .complete_callback(
            &wrong_cb,
            &broker,
            secret_store.as_ref(),
            HttpBrokerEpochs::default(),
            2_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(csrf_err, McpError::OAuth(msg) if msg.contains("state mismatch")));
    assert!(matches!(bad_flow.state(), OAuthLoginState::Failed { .. }));

    // Full valid PKCE + DCR login flow.
    let mut flow = McpOAuthLoginFlow::new("pkce-srv", login_cfg).unwrap();
    assert_eq!(flow.state(), &OAuthLoginState::Initialized);

    let prompt = flow
        .begin(
            &broker,
            secret_store.as_ref(),
            HttpBrokerEpochs::default(),
            10_000,
        )
        .await
        .unwrap();
    assert_eq!(prompt.client_id.as_deref(), Some("dcr-client-42"));

    let parsed_auth_url = Url::parse(&prompt.authorization_url).unwrap();
    let query: HashMap<String, String> = parsed_auth_url
        .query_pairs()
        .map(|(key, val)| (key.into_owned(), val.into_owned()))
        .collect();
    assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
    assert_eq!(
        query.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(query.get("prompt").map(String::as_str), Some("consent"));
    assert!(!query.contains_key("code_verifier"));
    *expected_challenge.lock().unwrap() = query.get("code_challenge").cloned();

    let cb = parse_oauth_callback_url(&format!(
        "http://127.0.0.1:4567/callback?code=valid-auth-code-99&state={}",
        prompt.state
    ))
    .unwrap();

    let token_handle = flow
        .complete_callback(
            &cb,
            &broker,
            secret_store.as_ref(),
            HttpBrokerEpochs::default(),
            15_000,
        )
        .await
        .unwrap();
    assert!(matches!(flow.state(), OAuthLoginState::Completed { .. }));
    assert_eq!(
        token_handle.access_token_handle.as_str(),
        "mcp-oauth-access-pkce-srv"
    );
    assert_eq!(
        token_handle
            .refresh_token_handle
            .as_ref()
            .map(oms_contracts::SecretHandleId::as_str),
        Some("mcp-oauth-refresh-pkce-srv")
    );
    assert_eq!(token_handle.expires_at_unix_ms, 615_000);

    // Replaying the callback against a completed flow fails closed.
    assert!(
        flow.complete_callback(
            &cb,
            &broker,
            secret_store.as_ref(),
            HttpBrokerEpochs::default(),
            16_000,
        )
        .await
        .is_err()
    );

    // Verify token refresh rotates both access & refresh tokens strictly inside the broker store.
    let refreshed = refresh_oauth_token_handle(
        &token_handle,
        &broker,
        secret_store.as_ref(),
        HttpBrokerEpochs::default(),
        &OAuthUrlPolicy::for_loopback_tests(),
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        600_000,
    )
    .await
    .unwrap();
    assert_eq!(refreshed.expires_at_unix_ms, 4_200_000);

    let stored_access = secret_store
        .get_secret(&refreshed.access_token_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_access.expose(), "tok-access-refreshed-secret");
    let stored_refresh = secret_store
        .get_secret(refreshed.refresh_token_handle.as_ref().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_refresh.expose(), "tok-refresh-rotated-secret");
}

// ============================================================================
// Tests: Automatic `insufficient_scope` Step-Up Reauth End-to-End
// ============================================================================

struct MockConsentHandler {
    issued_challenges: Arc<Mutex<HashMap<String, (String, String)>>>,
    code_seq: AtomicUsize,
    observed_prompts: Mutex<Vec<OAuthAuthorizationPrompt>>,
}

impl MockConsentHandler {
    fn new(issued_challenges: Arc<Mutex<HashMap<String, (String, String)>>>) -> Self {
        Self {
            issued_challenges,
            code_seq: AtomicUsize::new(0),
            observed_prompts: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl OAuthConsentHandler for MockConsentHandler {
    async fn authorize(
        &self,
        prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError> {
        self.observed_prompts.lock().unwrap().push(prompt.clone());
        let parsed = Url::parse(&prompt.authorization_url).unwrap();
        let query: HashMap<String, String> = parsed
            .query_pairs()
            .map(|(key, val)| (key.into_owned(), val.into_owned()))
            .collect();
        let challenge = query.get("code_challenge").cloned().unwrap();
        let scope = query.get("scope").cloned().unwrap_or_default();

        let seq = self.code_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let code = format!("auth-code-step-{seq}");
        self.issued_challenges
            .lock()
            .unwrap()
            .insert(code.clone(), (challenge, scope));

        Ok(OAuthCallbackCode {
            code: RedactedSecret::new(code)?,
            state: prompt.state.clone(),
        })
    }
}

#[tokio::test]
async fn insufficient_scope_challenge_triggers_automatic_step_up_reauth_and_retries_mcp_call() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_for_handler = Arc::clone(&base_slot);
    let issued_challenges: Arc<Mutex<HashMap<String, (String, String)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let challenges_for_handler = Arc::clone(&issued_challenges);
    let issued_tokens: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let tokens_for_handler = Arc::clone(&issued_tokens);
    let token_seq = Arc::new(AtomicUsize::new(0));
    let token_seq_ref = Arc::clone(&token_seq);

    let server = start_mock_http_server(move |req| {
        let base = base_for_handler.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/auth")],
                    "scopes_supported": ["mcp:read"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/auth") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/auth"),
                    "authorization_endpoint": format!("{base}/auth/authorize"),
                    "token_endpoint": format!("{base}/auth/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("POST", "/auth/token") => {
                let form = parse_form_body(&req.body);
                let code = form.get("code").cloned().unwrap_or_default();
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let (expected_challenge, scope) = challenges_for_handler
                    .lock()
                    .unwrap()
                    .remove(&code)
                    .expect("valid auth code");
                let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                assert_eq!(computed, expected_challenge);

                let num = token_seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
                let token = format!("broker-opaque-bearer-{num}");
                tokens_for_handler
                    .lock()
                    .unwrap()
                    .insert(token.clone(), scope.clone());
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": token,
                        "refresh_token": format!("broker-refresh-{num}"),
                        "expires_in": 3600,
                        "scope": scope
                    }),
                )
            }
            ("POST", "/mcp") => {
                let bearer = req
                    .headers
                    .get("authorization")
                    .and_then(|val| val.strip_prefix("Bearer "))
                    .unwrap_or_default();
                let scope = tokens_for_handler
                    .lock()
                    .unwrap()
                    .get(bearer)
                    .cloned()
                    .unwrap_or_default();

                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let method = body["method"].as_str().unwrap_or_default();
                let id = body.get("id").cloned();

                match method {
                    "initialize" => HttpReply::json(
                        200,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "oauth-mcp-mock", "version": "1.0.0" }
                            }
                        }),
                    ),
                    "notifications/initialized" => HttpReply::json(202, &json!({})),
                    "tools/call" => {
                        let tool_name = body["params"]["name"].as_str().unwrap_or_default();
                        if tool_name == "write_doc" && !scope.split_whitespace().any(|tok| tok == "mcp:write") {
                            let www_auth = format!(
                                r#"Bearer realm="mcp", error="insufficient_scope", scope="mcp:write", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp""#
                            );
                            return HttpReply::json(403, &json!({ "error": "insufficient_scope" }))
                                .with_header("WWW-Authenticate", www_auth);
                        }
                        if tool_name == "always_forbidden" {
                            return HttpReply::json(403, &json!({ "error": "insufficient_scope" }))
                                .with_header(
                                    "WWW-Authenticate",
                                    r#"Bearer error="insufficient_scope", scope="admin:super""#,
                                );
                        }
                        HttpReply::json(
                            200,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": format!("written-with:{scope}") }],
                                    "isError": false
                                }
                            }),
                        )
                    }
                    other => panic!("unexpected MCP method `{other}`"),
                }
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let secret_store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&secret_store)));
    let consent = MockConsentHandler::new(Arc::clone(&issued_challenges));

    let mut coord_cfg = McpOAuthCoordinatorConfig::new(
        "stepup-srv",
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4568/callback",
    );
    coord_cfg.client_id = Some("static-client-1".to_owned());
    coord_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    coord_cfg.max_step_up_attempts = 1;

    let coordinator = McpOAuthReauthCoordinator::new(
        coord_cfg,
        broker.clone(),
        secret_store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();

    // 1. Initial authentication obtains baseline `mcp:read` token strictly behind a SecretHandleId.
    let initial_handle = coordinator
        .authenticate(&consent, &[], 50_000)
        .await
        .unwrap();
    assert_eq!(initial_handle.granted_scopes, vec!["mcp:read"]);

    // 2. Connect StreamableHttpMcpClient using ONLY the opaque SecretHandleId!
    let principal = make_http_principal("stepup-srv", SessionId::new(301));
    let client = Arc::new(
        StreamableHttpMcpClient::connect(
            principal,
            format!("{}/mcp", server.base_url),
            broker.clone(),
            Some(initial_handle.access_token_handle.clone()),
            Some("authorization".to_owned()),
            Some("Bearer ".to_owned()),
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .unwrap(),
    );

    // 3. Call privileged tool via `execute_with_step_up`:
    //    First call receives HTTP 403 `insufficient_scope`, triggers automatic PKCE step-up
    //    unioning `mcp:read` + `mcp:write`, rotates secret in broker store, and succeeds on retry!
    let call_result = coordinator
        .execute_with_step_up(&consent, 60_000, |handle| {
            let client_ref = Arc::clone(&client);
            async move {
                client_ref.set_secret_handle(handle).await;
                client_ref.call_tool("write_doc", json!({})).await
            }
        })
        .await
        .expect("step-up reauth must automatically succeed and retry");

    assert_eq!(
        call_result.content,
        vec![ContentBlock::Text {
            text: "written-with:mcp:read mcp:write".to_owned(),
        }]
    );

    let updated_handle = coordinator.current_handle().await.unwrap();
    assert_eq!(updated_handle.granted_scopes, vec!["mcp:read", "mcp:write"]);
    assert_eq!(
        consent.observed_prompts.lock().unwrap().len(),
        2,
        "expected initial login + one step-up consent"
    );

    // 4. Verify bounded retry ceiling: perpetual 403 `insufficient_scope` stops after max_step_up_attempts!
    let perpetual_err = coordinator
        .execute_with_step_up(&consent, 70_000, |handle| {
            let client_ref = Arc::clone(&client);
            async move {
                client_ref.set_secret_handle(handle).await;
                client_ref.call_tool("always_forbidden", json!({})).await
            }
        })
        .await
        .unwrap_err();
    assert!(matches!(
        perpetual_err,
        McpError::AuthChallenge { status: 403, .. }
    ));

    // Direct `handle_auth_challenge` returns typed `StepUpReauthOutcome::SteppedUp`.
    let step_up_headers = vec![format!(
        r#"Bearer error="insufficient_scope", scope="mcp:export", resource_metadata="{}/.well-known/oauth-protected-resource/mcp""#,
        server.base_url
    )];
    let outcome = coordinator
        .handle_auth_challenge(&step_up_headers, &consent, 80_000)
        .await
        .unwrap();
    match outcome {
        StepUpReauthOutcome::SteppedUp {
            handle,
            added_scopes,
        } => {
            assert_eq!(added_scopes, vec!["mcp:export"]);
            assert!(handle.granted_scopes.contains(&"mcp:read".to_owned()));
            assert!(handle.granted_scopes.contains(&"mcp:write".to_owned()));
            assert!(handle.granted_scopes.contains(&"mcp:export".to_owned()));
        }
        other => panic!("expected SteppedUp outcome, got {other:?}"),
    }

    // Logout removes brokered secret handles cleanly.
    coordinator.logout().await.unwrap();
    assert!(coordinator.current_handle().await.is_none());
    assert!(
        secret_store
            .get_secret(&initial_handle.access_token_handle)
            .await
            .unwrap()
            .is_none()
    );
}

// ============================================================================
// Tests: Secret Redaction Across All OAuth Types (`R19`, `CS-54`, `CS-56`)
// ============================================================================

#[tokio::test]
async fn oauth_secrets_are_redacted_across_debug_display_and_handles() {
    let raw_verifier = "a".repeat(64);
    let pkce = PkcePair::from_verifier(raw_verifier.clone()).unwrap();
    assert!(!format!("{pkce:?}").contains(&raw_verifier));
    assert!(!format!("{pkce}").contains(&raw_verifier));

    let raw_access = "raw-access-secret-99999";
    let raw_client_secret = "raw-client-secret-88888";
    let raw_reg_token = "raw-reg-token-77777";
    let raw_code = "raw-auth-code-66666";

    let server = start_mock_http_server(move |_req| {
        HttpReply::json(
            201,
            &json!({
                "client_id": "public-id-1",
                "client_secret": raw_client_secret,
                "registration_access_token": raw_reg_token
            }),
        )
    })
    .await;

    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(Arc::clone(&store));

    let dcr_req = DynamicClientRegistrationRequest::native_pkce(
        "oms-test",
        "http://127.0.0.1:4569/callback",
        &["mcp:read".to_owned()],
    )
    .unwrap();
    let dcr_resp = register_dynamic_client(
        &broker,
        &format!("{}/register", server.base_url),
        &dcr_req,
        HttpBrokerEpochs::default(),
        &OAuthUrlPolicy::for_loopback_tests(),
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap();
    let dcr_debug = format!("{dcr_resp:?}");
    assert!(!dcr_debug.contains(raw_client_secret));
    assert!(!dcr_debug.contains(raw_reg_token));
    assert!(dcr_debug.contains("[REDACTED]"));

    let cb = OAuthCallbackCode {
        code: RedactedSecret::new(raw_code).unwrap(),
        state: "state-1".to_owned(),
    };
    assert!(!format!("{cb:?}").contains(raw_code));
    assert!(format!("{cb:?}").contains("[REDACTED]"));

    let secret = RedactedSecret::new(raw_access).unwrap();
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");

    let handle = oms_contracts::SecretHandleId::new("mcp-oauth-access-redact-test").unwrap();
    store.put_secret(&handle, secret).await.unwrap();
    let store_debug = format!("{store:?}");
    assert!(!store_debug.contains(raw_access));
    assert!(store_debug.contains("mcp-oauth-access-redact-test"));

    // Verify WWW-Authenticate parser extracts `insufficient_scope` accurately.
    let parsed = extract_insufficient_scope(&[
        r#"Bearer realm="api", error="insufficient_scope", scope="read:all write:docs""#.to_owned(),
    ])
    .unwrap();
    assert_eq!(parsed.required_scopes, vec!["read:all", "write:docs"]);

    // Verify tool-result `_meta["mcp/www_authenticate"]` challenge extraction.
    let call_result = oms_tool_mcp_bridge::McpCallResult {
        content: Vec::new(),
        is_error: true,
        raw_json: json!({
            "isError": true,
            "content": [],
            "_meta": {
                "mcp/www_authenticate": [
                    r#"Bearer error="insufficient_scope", scope="repo:write""#
                ]
            }
        }),
        structured_content: None,
        artifacts: Vec::new(),
        media_payloads: Vec::new(),
    };
    let tool_challenges = extract_tool_result_www_authenticate(&call_result);
    let tool_step_up = extract_insufficient_scope(&tool_challenges).unwrap();
    assert_eq!(tool_step_up.required_scopes, vec!["repo:write"]);
}

struct FailingConsent;

#[async_trait]
impl OAuthConsentHandler for FailingConsent {
    async fn authorize(
        &self,
        _prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError> {
        panic!("interactive consent must not be called when refresh_token succeeds");
    }
}

#[tokio::test]
async fn expired_token_challenge_refreshes_silently_without_interactive_consent() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/auth/token") => {
                let form = parse_form_body(&req.body);
                assert_eq!(
                    form.get("grant_type").map(String::as_str),
                    Some("refresh_token")
                );
                assert_eq!(
                    form.get("refresh_token").map(String::as_str),
                    Some("silent-refresh-secret-1")
                );
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": "silent-fresh-access-2",
                        "refresh_token": "silent-refresh-secret-2",
                        "expires_in": 3600,
                        "scope": "mcp:read"
                    }),
                )
            }
            ("POST", "/mcp") => {
                let auth = req.headers.get("authorization").map(String::as_str);
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let id = body.get("id").cloned();
                if auth != Some("Bearer silent-fresh-access-2") {
                    return HttpReply::json(401, &json!({ "error": "invalid_token" })).with_header(
                        "WWW-Authenticate",
                        format!(r#"Bearer realm="{base}", error="invalid_token""#),
                    );
                }
                HttpReply::json(
                    200,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "ok-after-silent-refresh" }],
                            "isError": false
                        }
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let secret_store = Arc::new(InMemoryOAuthSecretStore::new());
    let access_handle = oms_tool_mcp_bridge::oauth_access_token_handle("silent-srv").unwrap();
    let refresh_handle = oms_tool_mcp_bridge::oauth_refresh_token_handle("silent-srv").unwrap();
    secret_store
        .put_secret(
            &access_handle,
            RedactedSecret::new("expired-access-1").unwrap(),
        )
        .await
        .unwrap();
    secret_store
        .put_secret(
            &refresh_handle,
            RedactedSecret::new("silent-refresh-secret-1").unwrap(),
        )
        .await
        .unwrap();

    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&secret_store)));
    let mut cfg = McpOAuthCoordinatorConfig::new(
        "silent-srv",
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4570/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = McpOAuthReauthCoordinator::new(
        cfg,
        broker.clone(),
        secret_store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle.clone(),
            refresh_token_handle: Some(refresh_handle.clone()),
            client_secret_handle: None,
            client_id: Some("client-1".to_owned()),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["mcp:read".to_owned()],
            expires_at_unix_ms: 100,
            expires_inferred: false,
        })
        .await;

    let outcome = coordinator
        .handle_auth_challenge(
            &[r#"Bearer error="invalid_token""#.to_owned()],
            &FailingConsent,
            200_000,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, StepUpReauthOutcome::Refreshed { .. }));

    let rotated_access = secret_store
        .get_secret(&access_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated_access.expose(), "silent-fresh-access-2");
    let rotated_refresh = secret_store
        .get_secret(&refresh_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated_refresh.expose(), "silent-refresh-secret-2");
}
