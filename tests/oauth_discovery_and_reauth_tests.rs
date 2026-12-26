//! Integration tests for MCP OAuth 2.0 / OIDC PKCE (`S256`), RFC 9728 Protected Resource
//! Metadata discovery, RFC 8414 Authorization Server Metadata discovery, RFC 7591 Dynamic Client
//! Registration, SSRF-safe HTTPS enforcement, brokered [`SecretHandleId`] storage, automatic
//! `WWW-Authenticate: Bearer error="insufficient_scope", scope="..."` step-up reauthorization,
//! and secret redaction (`R19`, `B5`, `CS-34`, `CS-37`, `CS-54`).

#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use oms_contracts::{
    AuthorizationDomain, ContentBlock, HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy,
    SecretHandleId, SessionId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_sdk::{HttpCredentialBroker, SdkError};
use oms_tool_mcp_bridge::{
    DEFAULT_OAUTH_TOKEN_TIMEOUT, DynamicClientRegistrationRequest, HttpBrokerEpochs,
    InMemoryOAuthSecretStore, McpClientConfig, McpError, McpOAuthCoordinatorConfig,
    McpOAuthLoginFlow, McpOAuthReauthCoordinator, McpServerPrincipal, McpTransportClient,
    OAuthAuthorizationPrompt, OAuthCallbackCode, OAuthClock, OAuthConsentHandler,
    OAuthDiscoveryOptions, OAuthDnsResolver, OAuthLoginConfig, OAuthLoginState,
    OAuthRevocationRequest, OAuthSecretBrokerStore, OAuthUrlPolicy, PkcePair, RedactedSecret,
    StaticOAuthDnsResolver, StepUpReauthOutcome, StreamableHttpMcpClient, discover_oauth_metadata,
    extract_insufficient_scope, extract_tool_result_www_authenticate, oauth_access_token_handle,
    oauth_client_secret_handle, oauth_refresh_token_handle, parse_oauth_callback_url,
    refresh_oauth_token_handle, register_dynamic_client, revoke_oauth_token,
    validate_and_resolve_oauth_url, validate_oauth_url,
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

    async fn execute_over_stream(
        &self,
        req: HttpBrokerRequest,
        parsed: &Url,
        mut stream: TcpStream,
    ) -> Result<HttpBrokerResponse, SdkError> {
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port_or_known_default().unwrap_or(80);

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

#[async_trait]
impl HttpCredentialBroker for LocalTcpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed = Url::parse(&req.url)
            .map_err(|err| SdkError::InvalidArgument(format!("bad url: {err}")))?;
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port_or_known_default().unwrap_or(80);
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|err| SdkError::Internal(format!("connect failed: {err}")))?;
        self.execute_over_stream(req, &parsed, stream).await
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "execute_http_pinned requires at least one pinned socket address".to_owned(),
            ));
        }
        let parsed = Url::parse(&req.url)
            .map_err(|err| SdkError::InvalidArgument(format!("bad url: {err}")))?;
        // Connect strictly to the pre-validated pinned socket address(es); never re-resolve DNS.
        let stream = TcpStream::connect(pinned_addrs)
            .await
            .map_err(|err| SdkError::Internal(format!("pinned connect failed: {err}")))?;
        self.execute_over_stream(req, &parsed, stream).await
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

    let session_id = SessionId::new(101);
    let auth_domain = AuthorizationDomain::new("domain-pkce-test").unwrap();

    // Verify CSRF state mismatch fails closed and moves state machine to Failed.
    let mut bad_flow = McpOAuthLoginFlow::new(
        "csrf-srv",
        session_id,
        auth_domain.clone(),
        login_cfg.clone(),
    )
    .unwrap();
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
    let mut flow =
        McpOAuthLoginFlow::new("pkce-srv", session_id, auth_domain.clone(), login_cfg).unwrap();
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
        token_handle.access_token_handle,
        oauth_access_token_handle(session_id, &auth_domain, "pkce-srv").unwrap()
    );
    assert_eq!(
        token_handle.refresh_token_handle,
        Some(oauth_refresh_token_handle(session_id, &auth_domain, "pkce-srv").unwrap())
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

    let stepup_session = SessionId::new(301);
    let stepup_domain = AuthorizationDomain::new("domain-oauth-test").unwrap();
    let mut coord_cfg = McpOAuthCoordinatorConfig::new(
        "stepup-srv",
        stepup_session,
        stepup_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4568/callback",
    );
    coord_cfg.client_id = Some("static-client-1".to_owned());
    coord_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    coord_cfg.max_step_up_attempts = 1;

    let clock = Arc::new(ManualClock::new(50_000));
    let coordinator = McpOAuthReauthCoordinator::new(
        coord_cfg,
        broker.clone(),
        secret_store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap()
    .with_clock(clock.clone());

    // 1. Initial authentication obtains baseline `mcp:read` token strictly behind a SecretHandleId.
    let initial_handle = coordinator.authenticate(&consent, &[]).await.unwrap();
    assert_eq!(initial_handle.granted_scopes, vec!["mcp:read"]);

    // 2. Connect StreamableHttpMcpClient using ONLY the opaque SecretHandleId!
    let principal = make_http_principal("stepup-srv", stepup_session);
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
    clock.set(60_000);
    let call_result = coordinator
        .execute_with_step_up(&consent, |handle| {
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
    clock.set(70_000);
    let perpetual_err = coordinator
        .execute_with_step_up(&consent, |handle| {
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
    clock.set(80_000);
    let step_up_headers = vec![format!(
        r#"Bearer error="insufficient_scope", scope="mcp:export", resource_metadata="{}/.well-known/oauth-protected-resource/mcp""#,
        server.base_url
    )];
    let outcome = coordinator
        .handle_auth_challenge(403, &step_up_headers, &consent)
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

    let handle = SecretHandleId::new("mcp-oauth-access-redact-test").unwrap();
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

    let silent_session = SessionId::new(302);
    let silent_domain = AuthorizationDomain::new("domain-silent-refresh").unwrap();
    let secret_store = Arc::new(InMemoryOAuthSecretStore::new());
    let access_handle =
        oauth_access_token_handle(silent_session, &silent_domain, "silent-srv").unwrap();
    let refresh_handle =
        oauth_refresh_token_handle(silent_session, &silent_domain, "silent-srv").unwrap();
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
        silent_session,
        silent_domain,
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
    .unwrap()
    .with_clock(Arc::new(ManualClock::new(200_000)));
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle.clone(),
            refresh_token_handle: Some(refresh_handle.clone()),
            client_secret_handle: None,
            client_id: Some("client-1".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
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
            401,
            &[r#"Bearer error="invalid_token""#.to_owned()],
            &FailingConsent,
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

// ============================================================================
// Security Regression Tests: RFC 9728/8414 Validation, Session Isolation,
// Login TTL Clock, Plain 403 Refusal, Cross-AS Secret Isolation, Stampede
// Coalescing, and Refresh-Token Orphan Scrubbing
// ============================================================================

struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    fn set(&self, value_ms: u64) {
        self.now_ms.store(value_ms, Ordering::SeqCst);
    }

    fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl OAuthClock for ManualClock {
    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn discovery_rejects_cross_origin_resource_metadata_missing_or_mismatched_resource() {
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(store);
    let base_policy = OAuthUrlPolicy::for_loopback_tests();

    // 1. Cross-origin `options.resource_metadata_url` is rejected BEFORE any HTTP fetch.
    let external_hits = Arc::new(AtomicUsize::new(0));
    let hits_ref = Arc::clone(&external_hits);
    let external_server = start_mock_http_server(move |_req| {
        hits_ref.fetch_add(1, Ordering::SeqCst);
        HttpReply::json(200, &json!({}))
    })
    .await;

    let local_server = start_mock_http_server(|_req| HttpReply::json(404, &json!({}))).await;
    let cross_origin_opts = OAuthDiscoveryOptions {
        resource_metadata_url: Some(format!(
            "{}/.well-known/oauth-protected-resource",
            external_server.base_url
        )),
        url_policy: base_policy.clone(),
        ..OAuthDiscoveryOptions::default()
    };
    let cross_err = discover_oauth_metadata(
        &broker,
        &format!("{}/mcp", local_server.base_url),
        HttpBrokerEpochs::default(),
        &cross_origin_opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(&cross_err, McpError::OAuth(msg) if msg.contains("share origin")));
    assert_eq!(
        external_hits.load(Ordering::SeqCst),
        0,
        "cross-origin resource_metadata_url must never be fetched"
    );

    // 2. Missing `resource` in RFC 9728 PRM fails closed even when `authorization_servers` is present.
    let missing_res_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let missing_ref = Arc::clone(&missing_res_base);
    let missing_res_server = start_mock_http_server(move |req| {
        let base = missing_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/.well-known/oauth-protected-resource/mcp" => HttpReply::json(
                200,
                &json!({
                    "authorization_servers": [format!("{base}/auth")]
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *missing_res_base.lock().unwrap() = missing_res_server.base_url.clone();

    let opts = OAuthDiscoveryOptions {
        url_policy: base_policy.clone(),
        ..OAuthDiscoveryOptions::default()
    };
    let missing_err = discover_oauth_metadata(
        &broker,
        &format!("{}/mcp", missing_res_server.base_url),
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&missing_err, McpError::OAuth(msg) if msg.contains("missing required `resource`"))
    );

    // 3. Cross-origin `prm.resource` pointing at a victim server fails closed (RFC 8707 confused deputy).
    let hijack_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let hijack_ref = Arc::clone(&hijack_base);
    let hijack_server = start_mock_http_server(move |req| {
        let base = hijack_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/.well-known/oauth-protected-resource/mcp" => HttpReply::json(
                200,
                &json!({
                    "resource": "https://victim.example.com/mcp",
                    "authorization_servers": [format!("{base}/auth")]
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *hijack_base.lock().unwrap() = hijack_server.base_url.clone();

    let hijack_err = discover_oauth_metadata(
        &broker,
        &format!("{}/mcp", hijack_server.base_url),
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&hijack_err, McpError::OAuth(msg) if msg.contains("resource origin mismatch"))
    );

    // 4. Same-origin sibling path `prm.resource` fails closed.
    let sibling_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let sibling_ref = Arc::clone(&sibling_base);
    let sibling_server = start_mock_http_server(move |req| {
        let base = sibling_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/.well-known/oauth-protected-resource/tenant-a/mcp" => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/tenant-b/mcp"),
                    "authorization_servers": [format!("{base}/auth")]
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *sibling_base.lock().unwrap() = sibling_server.base_url.clone();

    let sibling_err = discover_oauth_metadata(
        &broker,
        &format!("{}/tenant-a/mcp", sibling_server.base_url),
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(&sibling_err, McpError::OAuth(msg) if msg.contains("resource mismatch")));
}

#[tokio::test]
async fn discovery_enforces_issuer_and_s256_on_fallback_and_auth_server_hint_without_fallthrough() {
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(store);
    let opts = OAuthDiscoveryOptions {
        url_policy: OAuthUrlPolicy::for_loopback_tests(),
        ..OAuthDiscoveryOptions::default()
    };

    // 1. Fallback discovery (no PRM) with missing `issuer` fails closed.
    let no_issuer_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let no_issuer_ref = Arc::clone(&no_issuer_base);
    let no_issuer_server = start_mock_http_server(move |req| {
        let base = no_issuer_ref.lock().unwrap().clone();
        if req.path == "/.well-known/oauth-authorization-server" {
            HttpReply::json(
                200,
                &json!({
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            )
        } else {
            HttpReply::json(404, &json!({}))
        }
    })
    .await;
    *no_issuer_base.lock().unwrap() = no_issuer_server.base_url.clone();

    let no_issuer_err = discover_oauth_metadata(
        &broker,
        &no_issuer_server.base_url,
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&no_issuer_err, McpError::OAuth(msg) if msg.contains("missing required `issuer`"))
    );

    // 2. Fallback discovery with arbitrary cross-origin `issuer` fails closed.
    let cross_issuer_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let cross_issuer_ref = Arc::clone(&cross_issuer_base);
    let cross_issuer_server = start_mock_http_server(move |req| {
        let base = cross_issuer_ref.lock().unwrap().clone();
        if req.path == "/.well-known/oauth-authorization-server" {
            HttpReply::json(
                200,
                &json!({
                    "issuer": "https://attacker.example.com",
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            )
        } else {
            HttpReply::json(404, &json!({}))
        }
    })
    .await;
    *cross_issuer_base.lock().unwrap() = cross_issuer_server.base_url.clone();

    let cross_issuer_err = discover_oauth_metadata(
        &broker,
        &cross_issuer_server.base_url,
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(&cross_issuer_err, McpError::OAuth(msg) if msg.contains("issuer mismatch")));

    // 3. `auth_server_hint` failing issuer match fails closed instead of falling through to server.
    let hint_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let hint_ref = Arc::clone(&hint_base);
    let hint_server = start_mock_http_server(move |req| {
        let base = hint_ref.lock().unwrap().clone();
        match req.path.as_str() {
            "/.well-known/oauth-authorization-server/hinted" => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/wrong-issuer"),
                    "authorization_endpoint": format!("{base}/hinted/authorize"),
                    "token_endpoint": format!("{base}/hinted/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            "/.well-known/oauth-authorization-server" => HttpReply::json(
                200,
                &json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/root/authorize"),
                    "token_endpoint": format!("{base}/root/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *hint_base.lock().unwrap() = hint_server.base_url.clone();

    let hint_opts = OAuthDiscoveryOptions {
        auth_server_hint: Some(format!("{}/hinted", hint_server.base_url)),
        url_policy: OAuthUrlPolicy::for_loopback_tests(),
        ..OAuthDiscoveryOptions::default()
    };
    let hint_err = discover_oauth_metadata(
        &broker,
        &hint_server.base_url,
        HttpBrokerEpochs::default(),
        &hint_opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(&hint_err, McpError::OAuth(msg) if msg.contains("issuer mismatch")));

    // 4. Omitted `code_challenge_methods_supported` fails closed per MCP Authorization spec.
    let omitted_pkce_base: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let omitted_pkce_ref = Arc::clone(&omitted_pkce_base);
    let omitted_pkce_server = start_mock_http_server(move |req| {
        let base = omitted_pkce_ref.lock().unwrap().clone();
        if req.path == "/.well-known/oauth-authorization-server" {
            HttpReply::json(
                200,
                &json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token")
                }),
            )
        } else {
            HttpReply::json(404, &json!({}))
        }
    })
    .await;
    *omitted_pkce_base.lock().unwrap() = omitted_pkce_server.base_url.clone();

    let omitted_pkce_err = discover_oauth_metadata(
        &broker,
        &omitted_pkce_server.base_url,
        HttpBrokerEpochs::default(),
        &opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(&omitted_pkce_err, McpError::OAuth(msg) if msg.contains("S256")));
}

#[tokio::test]
async fn sessions_sharing_secret_store_isolate_oauth_handles_and_logout() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let issued_challenges: Arc<Mutex<HashMap<String, (String, String)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let challenges_ref = Arc::clone(&issued_challenges);
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_ref = Arc::clone(&seq);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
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
                    "registration_endpoint": format!("{base}/auth/register"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("POST", "/auth/register") => {
                let id = seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
                HttpReply::json(
                    201,
                    &json!({
                        "client_id": format!("dcr-id-{id}"),
                        "client_secret": format!("dcr-secret-{id}")
                    }),
                )
            }
            ("POST", "/auth/token") => {
                let form = parse_form_body(&req.body);
                let code = form.get("code").cloned().unwrap_or_default();
                let _ = challenges_ref.lock().unwrap().remove(&code);
                let id = seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": format!("access-tok-{id}"),
                        "refresh_token": format!("refresh-tok-{id}"),
                        "expires_in": 3600,
                        "scope": "mcp:read"
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let shared_store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&shared_store)));
    let consent = MockConsentHandler::new(Arc::clone(&issued_challenges));

    let domain = AuthorizationDomain::new("shared-domain").unwrap();
    let mut cfg_a = McpOAuthCoordinatorConfig::new(
        "docs",
        SessionId::new(10),
        domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4571/callback",
    );
    cfg_a.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let mut cfg_b = McpOAuthCoordinatorConfig::new(
        "docs",
        SessionId::new(20),
        domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4571/callback",
    );
    cfg_b.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coord_a = McpOAuthReauthCoordinator::new(
        cfg_a,
        broker.clone(),
        shared_store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();
    let coord_b = McpOAuthReauthCoordinator::new(
        cfg_b,
        broker,
        shared_store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();

    let handle_a = coord_a.authenticate(&consent, &[]).await.unwrap();
    let handle_b = coord_b.authenticate(&consent, &[]).await.unwrap();

    assert_ne!(handle_a.access_token_handle, handle_b.access_token_handle);
    assert_ne!(handle_a.refresh_token_handle, handle_b.refresh_token_handle);
    assert_ne!(handle_a.client_secret_handle, handle_b.client_secret_handle);

    let first_session_secret = shared_store
        .get_secret(&handle_a.access_token_handle)
        .await
        .unwrap()
        .unwrap();
    let second_session_secret = shared_store
        .get_secret(&handle_b.access_token_handle)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(first_session_secret, second_session_secret);

    // Logging out session A scrubs only session A's handles and leaves session B intact.
    coord_a.logout().await.unwrap();
    assert!(
        shared_store
            .get_secret(&handle_a.access_token_handle)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        shared_store
            .get_secret(handle_a.refresh_token_handle.as_ref().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        shared_store
            .get_secret(handle_a.client_secret_handle.as_ref().unwrap())
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(
        shared_store
            .get_secret(&handle_b.access_token_handle)
            .await
            .unwrap()
            .unwrap(),
        second_session_secret
    );
    assert!(
        shared_store
            .get_secret(handle_b.refresh_token_handle.as_ref().unwrap())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        shared_store
            .get_secret(handle_b.client_secret_handle.as_ref().unwrap())
            .await
            .unwrap()
            .is_some()
    );
}

struct AdvancingClockConsent {
    clock: Arc<ManualClock>,
    advance_ms: u64,
}

#[async_trait]
impl OAuthConsentHandler for AdvancingClockConsent {
    async fn authorize(
        &self,
        prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError> {
        self.clock.advance(self.advance_ms);
        Ok(OAuthCallbackCode {
            code: RedactedSecret::new("clock-auth-code")?,
            state: prompt.state.clone(),
        })
    }
}

#[tokio::test]
async fn coordinator_enforces_pkce_login_ttl_and_computes_post_consent_expiry() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-authorization-server") => HttpReply::json(
                200,
                &json!({
                    "issuer": base,
                    "authorization_endpoint": format!("{base}/authorize"),
                    "token_endpoint": format!("{base}/token"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("POST", "/token") => HttpReply::json(
                200,
                &json!({
                    "access_token": "timed-access-token",
                    "expires_in": 600
                }),
            ),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let clock = Arc::new(ManualClock::new(100_000));

    let mut cfg = McpOAuthCoordinatorConfig::new(
        "ttl-srv",
        SessionId::new(40),
        AuthorizationDomain::new("domain-ttl").unwrap(),
        server.base_url.clone(),
        "http://127.0.0.1:4572/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    cfg.login_ttl_ms = 30_000;

    let coordinator =
        McpOAuthReauthCoordinator::new(cfg, broker, store, HttpBrokerEpochs::default())
            .unwrap()
            .with_clock(Arc::clone(&clock) as Arc<dyn OAuthClock>);

    // Consent taking 35s (> 30s login_ttl_ms) must fail closed!
    let slow_consent = AdvancingClockConsent {
        clock: Arc::clone(&clock),
        advance_ms: 35_000,
    };
    let expired_err = coordinator
        .authenticate(&slow_consent, &[])
        .await
        .unwrap_err();
    assert!(
        matches!(&expired_err, McpError::OAuth(msg) if msg.contains("expired")),
        "expected login_ttl_ms expiry error, got {expired_err:?}"
    );

    // Consent taking 20s (< 30s login_ttl_ms) succeeds and computes expiry from post-consent time.
    clock.set(200_000);
    let ok_consent = AdvancingClockConsent {
        clock: Arc::clone(&clock),
        advance_ms: 20_000,
    };
    let handle = coordinator.authenticate(&ok_consent, &[]).await.unwrap();
    assert_eq!(
        handle.expires_at_unix_ms,
        220_000 + 600_000,
        "expires_at_unix_ms must be computed relative to post-consent timestamp"
    );
}

#[tokio::test]
async fn plain_http_forbidden_does_not_trigger_reauth_or_retry() {
    let token_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_ref = Arc::clone(&token_hits);
    let mcp_hits = Arc::new(AtomicUsize::new(0));
    let mcp_hits_ref = Arc::clone(&mcp_hits);

    let server =
        start_mock_http_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/auth/token") => {
                token_hits_ref.fetch_add(1, Ordering::SeqCst);
                HttpReply::json(200, &json!({ "access_token": "should-not-refresh" }))
            }
            ("POST", "/mcp") => {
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
                                "serverInfo": { "name": "forbidden-mock", "version": "1.0.0" }
                            }
                        }),
                    ),
                    "notifications/initialized" => HttpReply::json(202, &json!({})),
                    "tools/call" => {
                        mcp_hits_ref.fetch_add(1, Ordering::SeqCst);
                        // Plain HTTP 403 Forbidden WITHOUT `WWW-Authenticate: Bearer error="insufficient_scope"`.
                        HttpReply::json(403, &json!({ "error": "forbidden" }))
                    }
                    other => panic!("unexpected MCP method `{other}`"),
                }
            }
            _ => HttpReply::json(404, &json!({})),
        })
        .await;

    let session_id = SessionId::new(50);
    let auth_domain = AuthorizationDomain::new("domain-plain-403").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "forb-srv").unwrap();
    let refresh_handle = oauth_refresh_token_handle(session_id, &auth_domain, "forb-srv").unwrap();
    store
        .put_secret(&access_handle, RedactedSecret::new("tok-1").unwrap())
        .await
        .unwrap();
    store
        .put_secret(&refresh_handle, RedactedSecret::new("ref-1").unwrap())
        .await
        .unwrap();

    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let mut cfg = McpOAuthCoordinatorConfig::new(
        "forb-srv",
        session_id,
        auth_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4573/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = McpOAuthReauthCoordinator::new(
        cfg,
        broker.clone(),
        store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle.clone(),
            refresh_token_handle: Some(refresh_handle),
            client_secret_handle: None,
            client_id: Some("cid".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["mcp:read".to_owned()],
            expires_at_unix_ms: u64::MAX,
            expires_inferred: false,
        })
        .await;

    // 1. StreamableHttpMcpClient surfaces plain 403 as HttpBroker (not AuthChallenge).
    let principal = make_http_principal("forb-srv", session_id);
    let client = Arc::new(
        StreamableHttpMcpClient::connect(
            principal,
            format!("{}/mcp", server.base_url),
            broker,
            Some(access_handle),
            Some("authorization".to_owned()),
            Some("Bearer ".to_owned()),
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .unwrap(),
    );
    let call_err = coordinator
        .execute_with_step_up(&FailingConsent, |_| {
            let client_ref = Arc::clone(&client);
            async move { client_ref.call_tool("forbidden_op", json!({})).await }
        })
        .await
        .unwrap_err();
    assert!(matches!(call_err, McpError::HttpBroker(_)));
    assert_eq!(
        mcp_hits.load(Ordering::SeqCst),
        1,
        "must not retry plain 403"
    );
    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        0,
        "must not refresh on plain 403"
    );

    // 2. Even an explicit `AuthChallenge { status: 403 }` without `insufficient_scope` fails without retry.
    let direct_attempts = Arc::new(AtomicUsize::new(0));
    let attempts_ref = Arc::clone(&direct_attempts);
    let direct_err: McpError = coordinator
        .execute_with_step_up(&FailingConsent, |_| {
            let count = Arc::clone(&attempts_ref);
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                Err::<(), McpError>(McpError::AuthChallenge {
                    status: 403,
                    www_authenticate: vec![r#"Bearer realm="mcp""#.to_owned()],
                    detail: "forbidden".to_owned(),
                })
            }
        })
        .await
        .unwrap_err();
    assert!(matches!(
        direct_err,
        McpError::AuthChallenge { status: 403, .. }
    ));
    assert_eq!(direct_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(token_hits.load(Ordering::SeqCst), 0);

    // 3. Direct `handle_auth_challenge(403, ...)` without `insufficient_scope` fails closed.
    assert!(
        coordinator
            .handle_auth_challenge(403, &[], &FailingConsent)
            .await
            .is_err()
    );
    assert_eq!(token_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn switching_authorization_server_never_reuses_client_secret_and_scrubs_orphaned_refresh() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let use_as_b = Arc::new(AtomicBool::new(false));
    let use_as_b_ref = Arc::clone(&use_as_b);
    let as_b_received_secret = Arc::new(AtomicBool::new(false));
    let as_b_secret_ref = Arc::clone(&as_b_received_secret);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        let active_as = if use_as_b_ref.load(Ordering::SeqCst) {
            "as-b"
        } else {
            "as-a"
        };
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/{active_as}")],
                    "scopes_supported": ["mcp:read"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/as-a") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/as-a"),
                    "authorization_endpoint": format!("{base}/as-a/authorize"),
                    "token_endpoint": format!("{base}/as-a/token"),
                    "registration_endpoint": format!("{base}/as-a/register"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/as-b") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/as-b"),
                    "authorization_endpoint": format!("{base}/as-b/authorize"),
                    "token_endpoint": format!("{base}/as-b/token"),
                    "registration_endpoint": format!("{base}/as-b/register"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("POST", "/as-a/register") => HttpReply::json(
                201,
                &json!({
                    "client_id": "client-as-a",
                    "client_secret": "secret-only-for-as-a"
                }),
            ),
            ("POST", "/as-b/register") => HttpReply::json(
                201,
                &json!({
                    "client_id": "client-as-b"
                }),
            ),
            ("POST", "/as-a/token") => HttpReply::json(
                200,
                &json!({
                    "access_token": "tok-from-as-a",
                    "refresh_token": "refresh-from-as-a",
                    "expires_in": 3600
                }),
            ),
            ("POST", "/as-b/token") => {
                let form = parse_form_body(&req.body);
                if form.contains_key("client_secret")
                    || form.get("client_id").map(String::as_str) == Some("client-as-a")
                {
                    as_b_secret_ref.store(true, Ordering::SeqCst);
                }
                assert_eq!(
                    form.get("client_id").map(String::as_str),
                    Some("client-as-b")
                );
                // Intentionally omit `refresh_token` to verify stale refresh token scrubbing!
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": "tok-from-as-b",
                        "expires_in": 3600
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let session_id = SessionId::new(60);
    let auth_domain = AuthorizationDomain::new("domain-switch-as").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = MockConsentHandler::new(Arc::new(Mutex::new(HashMap::new())));

    let mut cfg = McpOAuthCoordinatorConfig::new(
        "switch-srv",
        session_id,
        auth_domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4574/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = McpOAuthReauthCoordinator::new(
        cfg,
        broker.clone(),
        store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();

    // Login against AS A stores refresh token and DCR client_secret.
    let handle_a = coordinator.authenticate(&consent, &[]).await.unwrap();
    assert_eq!(handle_a.client_id.as_deref(), Some("client-as-a"));
    let refresh_handle_a = handle_a.refresh_token_handle.clone().unwrap();
    let client_secret_handle_a = handle_a.client_secret_handle.clone().unwrap();
    assert!(store.get_secret(&refresh_handle_a).await.unwrap().is_some());
    assert!(
        store
            .get_secret(&client_secret_handle_a)
            .await
            .unwrap()
            .is_some()
    );

    // Switch discovery to AS B and step up: AS B must NEVER receive AS A's client_id or secret,
    // and both AS A's refresh token and DCR client_secret must be scrubbed!
    use_as_b.store(true, Ordering::SeqCst);
    let outcome = coordinator
        .handle_auth_challenge(
            403,
            &[r#"Bearer error="insufficient_scope", scope="mcp:write""#.to_owned()],
            &consent,
        )
        .await
        .unwrap();
    let handle_b = outcome.token_handle();
    assert!(!as_b_received_secret.load(Ordering::SeqCst));
    assert_eq!(handle_b.client_id.as_deref(), Some("client-as-b"));
    assert!(handle_b.refresh_token_handle.is_none());
    assert!(handle_b.client_secret_handle.is_none());
    assert!(
        store.get_secret(&refresh_handle_a).await.unwrap().is_none(),
        "stale refresh token must be removed when re-login omits refresh_token"
    );
    assert!(
        store
            .get_secret(&client_secret_handle_a)
            .await
            .unwrap()
            .is_none(),
        "stale DCR client_secret from previous AS must be removed"
    );

    // Also verify statically configured `client_secret_handle` refuses cross-AS switch fail-closed.
    let static_secret_handle =
        oauth_client_secret_handle(SessionId::new(61), &auth_domain, "static-as").unwrap();
    store
        .put_secret(
            &static_secret_handle,
            RedactedSecret::new("static-secret").unwrap(),
        )
        .await
        .unwrap();
    let mut static_cfg = McpOAuthCoordinatorConfig::new(
        "static-as",
        SessionId::new(61),
        auth_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4574/callback",
    );
    static_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    static_cfg.client_id = Some("static-cid".to_owned());
    static_cfg.client_secret_handle = Some(static_secret_handle);

    let static_coord =
        McpOAuthReauthCoordinator::new(static_cfg, broker, store, HttpBrokerEpochs::default())
            .unwrap();
    use_as_b.store(false, Ordering::SeqCst);
    let _ = static_coord.authenticate(&consent, &[]).await.unwrap();
    use_as_b.store(true, Ordering::SeqCst);
    let switch_err = static_coord
        .handle_auth_challenge(
            403,
            &[r#"Bearer error="insufficient_scope", scope="mcp:write""#.to_owned()],
            &consent,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&switch_err, McpError::OAuth(msg) if msg.contains("authorization server changed"))
    );
}

struct DelayedCountingConsent {
    calls: AtomicUsize,
}

#[async_trait]
impl OAuthConsentHandler for DelayedCountingConsent {
    async fn authorize(
        &self,
        prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError> {
        let seq = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        tokio::time::sleep(Duration::from_millis(40)).await;
        Ok(OAuthCallbackCode {
            code: RedactedSecret::new(format!("delayed-code-{seq}"))?,
            state: prompt.state.clone(),
        })
    }
}

#[tokio::test]
async fn concurrent_auth_challenges_coalesce_inside_auth_lock_without_stampede() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let token_seq = Arc::new(AtomicUsize::new(0));
    let token_seq_ref = Arc::clone(&token_seq);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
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
                let num = token_seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": format!("coalesced-tok-{num}"),
                        "expires_in": 3600,
                        "scope": "mcp:read mcp:write"
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let session_id = SessionId::new(70);
    let auth_domain = AuthorizationDomain::new("domain-coalesce").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = Arc::new(DelayedCountingConsent {
        calls: AtomicUsize::new(0),
    });

    let mut cfg = McpOAuthCoordinatorConfig::new(
        "coalesce-srv",
        session_id,
        auth_domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4575/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = Arc::new(
        McpOAuthReauthCoordinator::new(cfg, broker, store, HttpBrokerEpochs::default()).unwrap(),
    );
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: oauth_access_token_handle(
                session_id,
                &auth_domain,
                "coalesce-srv",
            )
            .unwrap(),
            refresh_token_handle: None,
            client_secret_handle: None,
            client_id: Some("cid".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["mcp:read".to_owned()],
            expires_at_unix_ms: u64::MAX,
            expires_inferred: false,
        })
        .await;

    let headers = vec![r#"Bearer error="insufficient_scope", scope="mcp:write""#.to_owned()];
    let (res_a, res_b) = tokio::join!(
        coordinator.handle_auth_challenge(403, &headers, consent.as_ref()),
        coordinator.handle_auth_challenge(403, &headers, consent.as_ref()),
    );
    let outcome_a = res_a.unwrap();
    let outcome_b = res_b.unwrap();

    assert_eq!(
        consent.calls.load(Ordering::SeqCst),
        1,
        "concurrent step-up callers must trigger only a single interactive consent"
    );
    assert_eq!(token_seq.load(Ordering::SeqCst), 1);
    let outcomes = [outcome_a, outcome_b];
    assert!(
        outcomes
            .iter()
            .any(|item| matches!(item, StepUpReauthOutcome::SteppedUp { .. }))
    );
    assert!(
        outcomes
            .iter()
            .any(|item| matches!(item, StepUpReauthOutcome::Reused { .. }))
    );
}

#[tokio::test]
async fn concurrent_execute_with_step_up_coalesces_expired_token_refresh() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_ref = Arc::clone(&refresh_calls);
    let server =
        start_mock_http_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/auth/token") => {
                let num = refresh_ref.fetch_add(1, Ordering::SeqCst) + 1;
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": format!("refreshed-bearer-{num}"),
                        "refresh_token": format!("rotated-refresh-{num}"),
                        "expires_in": 3600,
                        "scope": "mcp:read"
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        })
        .await;

    let session_id = SessionId::new(71);
    let auth_domain = AuthorizationDomain::new("domain-refresh-coalesce").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "ref-srv").unwrap();
    let refresh_handle = oauth_refresh_token_handle(session_id, &auth_domain, "ref-srv").unwrap();
    store
        .put_secret(&access_handle, RedactedSecret::new("stale-tok").unwrap())
        .await
        .unwrap();
    store
        .put_secret(&refresh_handle, RedactedSecret::new("refresh-1").unwrap())
        .await
        .unwrap();

    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let mut cfg = McpOAuthCoordinatorConfig::new(
        "ref-srv",
        session_id,
        auth_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4576/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = Arc::new(
        McpOAuthReauthCoordinator::new(cfg, broker, store.clone(), HttpBrokerEpochs::default())
            .unwrap(),
    );
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle.clone(),
            refresh_token_handle: Some(refresh_handle),
            client_secret_handle: None,
            client_id: Some("cid".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["mcp:read".to_owned()],
            expires_at_unix_ms: 100,
            expires_inferred: false,
        })
        .await;

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let challenge_count = Arc::new(AtomicUsize::new(0));
    let attempts_a = Arc::new(AtomicUsize::new(0));
    let attempts_b = Arc::new(AtomicUsize::new(0));
    let call_a = {
        let coord = Arc::clone(&coordinator);
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        let challenge_ref = Arc::clone(&challenge_count);
        let attempts_ref = Arc::clone(&attempts_a);
        async move {
            let mut first = true;
            coord
                .execute_with_step_up(&FailingConsent, |handle| {
                    let store_inner = Arc::clone(&store_ref);
                    let barrier_inner = Arc::clone(&barrier_ref);
                    let challenge_inner = Arc::clone(&challenge_ref);
                    let attempts_inner = Arc::clone(&attempts_ref);
                    let is_first = first;
                    first = false;
                    async move {
                        attempts_inner.fetch_add(1, Ordering::SeqCst);
                        // Capture the active bearer token BEFORE synchronizing so both callers
                        // deterministically observe `"stale-tok"` and emit HTTP 401.
                        let secret = store_inner
                            .get_secret(&handle.unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                        if is_first {
                            barrier_inner.wait().await;
                        }
                        if secret.expose() == "stale-tok" {
                            challenge_inner.fetch_add(1, Ordering::SeqCst);
                            Err(McpError::AuthChallenge {
                                status: 401,
                                www_authenticate: vec![
                                    r#"Bearer error="invalid_token""#.to_owned(),
                                ],
                                detail: "expired".to_owned(),
                            })
                        } else {
                            Ok(secret.expose().to_owned())
                        }
                    }
                })
                .await
                .unwrap()
        }
    };
    let call_b = {
        let coord = Arc::clone(&coordinator);
        let store_ref = Arc::clone(&store);
        let barrier_ref = Arc::clone(&barrier);
        let challenge_ref = Arc::clone(&challenge_count);
        let attempts_ref = Arc::clone(&attempts_b);
        async move {
            let mut first = true;
            coord
                .execute_with_step_up(&FailingConsent, |handle| {
                    let store_inner = Arc::clone(&store_ref);
                    let barrier_inner = Arc::clone(&barrier_ref);
                    let challenge_inner = Arc::clone(&challenge_ref);
                    let attempts_inner = Arc::clone(&attempts_ref);
                    let is_first = first;
                    first = false;
                    async move {
                        attempts_inner.fetch_add(1, Ordering::SeqCst);
                        // Capture the active bearer token BEFORE synchronizing so both callers
                        // deterministically observe `"stale-tok"` and emit HTTP 401.
                        let secret = store_inner
                            .get_secret(&handle.unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                        if is_first {
                            barrier_inner.wait().await;
                        }
                        if secret.expose() == "stale-tok" {
                            challenge_inner.fetch_add(1, Ordering::SeqCst);
                            Err(McpError::AuthChallenge {
                                status: 401,
                                www_authenticate: vec![
                                    r#"Bearer error="invalid_token""#.to_owned(),
                                ],
                                detail: "expired".to_owned(),
                            })
                        } else {
                            Ok(secret.expose().to_owned())
                        }
                    }
                })
                .await
                .unwrap()
        }
    };

    let (tok_a, tok_b) = tokio::join!(call_a, call_b);
    assert_eq!(tok_a, "refreshed-bearer-1");
    assert_eq!(tok_b, "refreshed-bearer-1");
    assert_eq!(
        challenge_count.load(Ordering::SeqCst),
        2,
        "both concurrent callers must observe the stale token and emit AuthChallenge 401"
    );
    assert_eq!(attempts_a.load(Ordering::SeqCst), 2);
    assert_eq!(attempts_b.load(Ordering::SeqCst), 2);
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        1,
        "concurrent 401 callers must coalesce to a single refresh_token exchange"
    );
}

#[tokio::test]
async fn logout_preserves_static_client_secret_for_relogin_and_peer_sessions() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let token_seq = Arc::new(AtomicUsize::new(0));
    let token_seq_ref = Arc::clone(&token_seq);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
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
                let form: HashMap<String, String> = form_urlencoded::parse(&req.body)
                    .map(|(key, val)| (key.into_owned(), val.into_owned()))
                    .collect();
                if form.get("client_secret").map(String::as_str) != Some("shared-static-secret") {
                    return HttpReply::json(401, &json!({ "error": "invalid_client" }));
                }
                let seq = token_seq_ref.fetch_add(1, Ordering::SeqCst) + 1;
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": format!("static-access-{seq}"),
                        "refresh_token": format!("static-refresh-{seq}"),
                        "expires_in": 3600,
                        "scope": "mcp:read"
                    }),
                )
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let auth_domain = AuthorizationDomain::new("domain-static-logout").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let shared_secret_handle = SecretHandleId::new("static-app-client-secret-shared").unwrap();
    store
        .put_secret(
            &shared_secret_handle,
            RedactedSecret::new("shared-static-secret").unwrap(),
        )
        .await
        .unwrap();

    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = MockConsentHandler::new(Arc::new(Mutex::new(HashMap::new())));

    let mut cfg_a = McpOAuthCoordinatorConfig::new(
        "shared-srv",
        SessionId::new(80),
        auth_domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4580/callback",
    );
    cfg_a.url_policy = OAuthUrlPolicy::for_loopback_tests();
    cfg_a.client_id = Some("static-app-client".to_owned());
    cfg_a.client_secret_handle = Some(shared_secret_handle.clone());

    let mut cfg_b = McpOAuthCoordinatorConfig::new(
        "shared-srv",
        SessionId::new(81),
        auth_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4581/callback",
    );
    cfg_b.url_policy = OAuthUrlPolicy::for_loopback_tests();
    cfg_b.client_id = Some("static-app-client".to_owned());
    cfg_b.client_secret_handle = Some(shared_secret_handle.clone());

    let coord_a = McpOAuthReauthCoordinator::new(
        cfg_a,
        broker.clone(),
        store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();
    let coord_b =
        McpOAuthReauthCoordinator::new(cfg_b, broker, store.clone(), HttpBrokerEpochs::default())
            .unwrap();

    let handle_a = coord_a.authenticate(&consent, &[]).await.unwrap();
    let handle_b = coord_b.authenticate(&consent, &[]).await.unwrap();
    assert_eq!(
        handle_a.client_secret_handle,
        Some(shared_secret_handle.clone())
    );
    assert_eq!(
        handle_b.client_secret_handle,
        Some(shared_secret_handle.clone())
    );

    // Logging out session A scrubs session A's access/refresh tokens but preserves the static secret.
    coord_a.logout().await.unwrap();
    assert!(
        store
            .get_secret(&handle_a.access_token_handle)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .get_secret(handle_a.refresh_token_handle.as_ref().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .get_secret(&shared_secret_handle)
            .await
            .unwrap()
            .expect("static configured client_secret must survive logout")
            .expose(),
        "shared-static-secret"
    );

    // Peer session B can still refresh using the shared static client secret.
    let refreshed_b = refresh_oauth_token_handle(
        &handle_b,
        &LocalTcpBroker::new(Arc::clone(&store)),
        store.as_ref(),
        HttpBrokerEpochs::default(),
        &OAuthUrlPolicy::for_loopback_tests(),
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        1_000_000,
    )
    .await
    .unwrap();
    assert_eq!(
        refreshed_b.client_secret_handle,
        Some(shared_secret_handle.clone())
    );

    // Session A can also log back in immediately using the preserved static client secret.
    let relogin_a = coord_a.authenticate(&consent, &[]).await.unwrap();
    assert_eq!(relogin_a.client_secret_handle, Some(shared_secret_handle));
}

#[tokio::test]
async fn missing_client_secret_handle_fails_closed_on_pkce_callback_and_token_refresh() {
    let token_calls = Arc::new(AtomicUsize::new(0));
    let token_calls_ref = Arc::clone(&token_calls);

    let server = start_mock_http_server(move |req| {
        if req.method == "POST" && req.path == "/token" {
            token_calls_ref.fetch_add(1, Ordering::SeqCst);
            return HttpReply::json(
                200,
                &json!({
                    "access_token": "should-never-be-issued",
                    "expires_in": 3600
                }),
            );
        }
        HttpReply::json(404, &json!({}))
    })
    .await;

    let session_id = SessionId::new(82);
    let auth_domain = AuthorizationDomain::new("domain-missing-secret").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = LocalTcpBroker::new(Arc::clone(&store));
    let missing_client_secret = SecretHandleId::new("missing-client-secret-handle").unwrap();

    // PKCE complete_callback must fail closed without contacting token_endpoint.
    let mut login_cfg = OAuthLoginConfig::new(
        format!("{}/authorize", server.base_url),
        format!("{}/token", server.base_url),
        "http://127.0.0.1:4582/callback",
    );
    login_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    login_cfg.client_id = Some("confidential-client".to_owned());
    login_cfg.client_secret_handle = Some(missing_client_secret.clone());

    let mut flow =
        McpOAuthLoginFlow::new("missing-srv", session_id, auth_domain.clone(), login_cfg).unwrap();
    let prompt = flow
        .begin(&broker, store.as_ref(), HttpBrokerEpochs::default(), 1_000)
        .await
        .unwrap();
    let callback = OAuthCallbackCode {
        code: RedactedSecret::new("auth-code-missing-secret").unwrap(),
        state: prompt.state,
    };
    let pkce_err = flow
        .complete_callback(
            &callback,
            &broker,
            store.as_ref(),
            HttpBrokerEpochs::default(),
            1_050,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&pkce_err, McpError::OAuth(msg) if msg.contains("client secret missing")),
        "expected fail-closed missing client secret error on PKCE callback, got {pkce_err:?}"
    );
    assert!(matches!(flow.state(), OAuthLoginState::Failed { .. }));
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        0,
        "token endpoint must not be contacted when client_secret_handle is missing"
    );

    // refresh_oauth_token_handle must likewise fail closed without contacting token_endpoint.
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "missing-srv").unwrap();
    let refresh_handle =
        oauth_refresh_token_handle(session_id, &auth_domain, "missing-srv").unwrap();
    store
        .put_secret(
            &refresh_handle,
            RedactedSecret::new("valid-refresh-tok").unwrap(),
        )
        .await
        .unwrap();

    let token_handle = oms_tool_mcp_bridge::OAuthTokenHandle {
        access_token_handle: access_handle,
        refresh_token_handle: Some(refresh_handle),
        client_secret_handle: Some(missing_client_secret),
        client_id: Some("confidential-client".to_owned()),
        issuer: Some(server.base_url.clone()),
        token_endpoint: format!("{}/token", server.base_url),
        authorization_endpoint: format!("{}/authorize", server.base_url),
        resource: None,
        resource_is_fallback: false,
        granted_scopes: vec!["mcp:read".to_owned()],
        expires_at_unix_ms: 100,
        expires_inferred: false,
    };

    let refresh_err = refresh_oauth_token_handle(
        &token_handle,
        &broker,
        store.as_ref(),
        HttpBrokerEpochs::default(),
        &OAuthUrlPolicy::for_loopback_tests(),
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        2_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&refresh_err, McpError::OAuth(msg) if msg.contains("client secret missing")),
        "expected fail-closed missing client secret error on refresh, got {refresh_err:?}"
    );
    assert_eq!(
        token_calls.load(Ordering::SeqCst),
        0,
        "token endpoint must not be contacted on refresh when client_secret_handle is missing"
    );
}

struct DecliningConsent;

#[async_trait]
impl OAuthConsentHandler for DecliningConsent {
    async fn authorize(
        &self,
        _prompt: &OAuthAuthorizationPrompt,
    ) -> Result<OAuthCallbackCode, McpError> {
        Err(McpError::OAuth("user declined consent".to_owned()))
    }
}

#[tokio::test]
async fn aborted_cross_as_step_up_dcr_preserves_original_as_client_secret_and_avoids_orphans() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let use_as_b = Arc::new(AtomicBool::new(false));
    let use_as_b_ref = Arc::clone(&use_as_b);
    let as_a_refresh_secrets: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let as_a_refresh_ref = Arc::clone(&as_a_refresh_secrets);
    let as_b_dcr_calls = Arc::new(AtomicUsize::new(0));
    let as_b_dcr_ref = Arc::clone(&as_b_dcr_calls);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        let active_as = if use_as_b_ref.load(Ordering::SeqCst) {
            "as-b"
        } else {
            "as-a"
        };
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/{active_as}")],
                    "scopes_supported": ["mcp:read"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/as-a") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/as-a"),
                    "authorization_endpoint": format!("{base}/as-a/authorize"),
                    "token_endpoint": format!("{base}/as-a/token"),
                    "registration_endpoint": format!("{base}/as-a/register"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("GET", "/.well-known/oauth-authorization-server/as-b") => HttpReply::json(
                200,
                &json!({
                    "issuer": format!("{base}/as-b"),
                    "authorization_endpoint": format!("{base}/as-b/authorize"),
                    "token_endpoint": format!("{base}/as-b/token"),
                    "registration_endpoint": format!("{base}/as-b/register"),
                    "code_challenge_methods_supported": ["S256"]
                }),
            ),
            ("POST", "/as-a/register") => HttpReply::json(
                201,
                &json!({
                    "client_id": "dcr-client-as-a",
                    "client_secret": "dcr-secret-as-a"
                }),
            ),
            ("POST", "/as-b/register") => {
                as_b_dcr_ref.fetch_add(1, Ordering::SeqCst);
                HttpReply::json(
                    201,
                    &json!({
                        "client_id": "dcr-client-as-b",
                        "client_secret": "dcr-secret-as-b"
                    }),
                )
            }
            ("POST", "/as-a/token") => {
                let form: HashMap<String, String> = form_urlencoded::parse(&req.body)
                    .map(|(key, val)| (key.into_owned(), val.into_owned()))
                    .collect();
                if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
                    as_a_refresh_ref
                        .lock()
                        .unwrap()
                        .push(form.get("client_secret").cloned());
                }
                if form.get("client_secret").map(String::as_str) != Some("dcr-secret-as-a") {
                    return HttpReply::json(401, &json!({ "error": "invalid_client" }));
                }
                HttpReply::json(
                    200,
                    &json!({
                        "access_token": "as-a-access",
                        "refresh_token": "as-a-refresh",
                        "expires_in": 3600,
                        "scope": "mcp:read"
                    }),
                )
            }
            ("POST", "/as-b/token") => HttpReply::json(400, &json!({ "error": "invalid_grant" })),
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let session_id = SessionId::new(83);
    let auth_domain = AuthorizationDomain::new("domain-cross-as-abort").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = MockConsentHandler::new(Arc::new(Mutex::new(HashMap::new())));

    let mut cfg = McpOAuthCoordinatorConfig::new(
        "cross-as-srv",
        session_id,
        auth_domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4583/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

    let coordinator = McpOAuthReauthCoordinator::new(
        cfg,
        broker.clone(),
        store.clone(),
        HttpBrokerEpochs::default(),
    )
    .unwrap();

    // Initial login against AS-A commits AS-A's DCR client_secret.
    let handle_a = coordinator.authenticate(&consent, &[]).await.unwrap();
    let client_secret_handle = handle_a.client_secret_handle.clone().unwrap();
    assert_eq!(
        store
            .get_secret(&client_secret_handle)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        "dcr-secret-as-a"
    );

    // Switch PRM to AS-B and trigger step-up that completes DCR against AS-B but aborts during consent.
    use_as_b.store(true, Ordering::SeqCst);
    let consent_err = coordinator
        .handle_auth_challenge(
            403,
            &[r#"Bearer error="insufficient_scope", scope="mcp:write""#.to_owned()],
            &DecliningConsent,
        )
        .await
        .unwrap_err();
    assert!(matches!(consent_err, McpError::OAuth(_)));
    assert_eq!(as_b_dcr_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .get_secret(&client_secret_handle)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        "dcr-secret-as-a",
        "aborted consent after AS-B DCR must not overwrite AS-A's stored client_secret"
    );

    // Also verify token-exchange failure against AS-B leaves AS-A's stored client_secret untouched.
    let token_err = coordinator
        .handle_auth_challenge(
            403,
            &[r#"Bearer error="insufficient_scope", scope="mcp:write""#.to_owned()],
            &consent,
        )
        .await
        .unwrap_err();
    assert!(matches!(token_err, McpError::OAuth(_)));
    assert_eq!(as_b_dcr_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        store
            .get_secret(&client_secret_handle)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        "dcr-secret-as-a",
        "failed token exchange after AS-B DCR must not overwrite AS-A's stored client_secret"
    );
    assert_eq!(
        coordinator.current_handle().await.unwrap().token_endpoint,
        format!("{}/as-a/token", server.base_url)
    );

    // Refreshing AS-A's retained handle must transmit AS-A's original client_secret, never AS-B's.
    let refreshed = refresh_oauth_token_handle(
        &handle_a,
        broker.as_ref(),
        store.as_ref(),
        HttpBrokerEpochs::default(),
        &OAuthUrlPolicy::for_loopback_tests(),
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        10_000,
    )
    .await
    .unwrap();
    assert_eq!(refreshed.client_id.as_deref(), Some("dcr-client-as-a"));
    assert_eq!(
        as_a_refresh_secrets.lock().unwrap().as_slice(),
        &[Some("dcr-secret-as-a".to_owned())]
    );

    // Verify a brand-new login flow aborted after DCR leaks zero orphaned secrets into secret_store.
    let orphan_store = Arc::new(InMemoryOAuthSecretStore::new());
    let orphan_broker = LocalTcpBroker::new(Arc::clone(&orphan_store));
    let mut fresh_cfg = OAuthLoginConfig::new(
        format!("{}/as-b/authorize", server.base_url),
        format!("{}/as-b/token", server.base_url),
        "http://127.0.0.1:4584/callback",
    );
    fresh_cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    fresh_cfg.registration_endpoint = Some(format!("{}/as-b/register", server.base_url));

    let mut fresh_flow =
        McpOAuthLoginFlow::new("orphan-srv", SessionId::new(84), auth_domain, fresh_cfg).unwrap();
    let _prompt = fresh_flow
        .begin(
            &orphan_broker,
            orphan_store.as_ref(),
            HttpBrokerEpochs::default(),
            1_000,
        )
        .await
        .unwrap();
    assert!(
        orphan_store.handles().await.is_empty(),
        "DCR client_secret must remain transient until callback token exchange succeeds"
    );
    fresh_flow.cancel("user cancelled consent");
    assert!(
        orphan_store.handles().await.is_empty(),
        "cancelled DCR login must leave zero orphaned secrets in secret_store"
    );
}

#[tokio::test]
async fn empty_scope_insufficient_scope_does_not_coalesce_onto_concurrent_refresh() {
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_ref = Arc::clone(&refresh_calls);
    let auth_code_calls = Arc::new(AtomicUsize::new(0));
    let auth_code_ref = Arc::clone(&auth_code_calls);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => HttpReply::json(
                200,
                &json!({
                    "resource": format!("{base}/mcp"),
                    "authorization_servers": [format!("{base}/auth")],
                    "scopes_supported": ["read", "write"]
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
                match form.get("grant_type").map(String::as_str) {
                    Some("refresh_token") => {
                        refresh_ref.fetch_add(1, Ordering::SeqCst);
                        HttpReply::json(
                            200,
                            &json!({
                                "access_token": "refreshed-read-only-tok",
                                "refresh_token": "rotated-refresh-tok",
                                "expires_in": 3600,
                                "scope": "read"
                            }),
                        )
                    }
                    Some("authorization_code") => {
                        auth_code_ref.fetch_add(1, Ordering::SeqCst);
                        HttpReply::json(
                            200,
                            &json!({
                                "access_token": "stepped-up-read-write-tok",
                                "refresh_token": "stepped-up-refresh-tok",
                                "expires_in": 3600,
                                "scope": "read write"
                            }),
                        )
                    }
                    _ => HttpReply::json(400, &json!({ "error": "unsupported_grant_type" })),
                }
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    let session_id = SessionId::new(85);
    let auth_domain = AuthorizationDomain::new("domain-empty-scope-step-up").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "scope-srv").unwrap();
    let refresh_handle = oauth_refresh_token_handle(session_id, &auth_domain, "scope-srv").unwrap();
    store
        .put_secret(
            &access_handle,
            RedactedSecret::new("initial-read-only-tok").unwrap(),
        )
        .await
        .unwrap();
    store
        .put_secret(
            &refresh_handle,
            RedactedSecret::new("initial-refresh-tok").unwrap(),
        )
        .await
        .unwrap();

    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = Arc::new(DelayedCountingConsent {
        calls: AtomicUsize::new(0),
    });

    let mut cfg = McpOAuthCoordinatorConfig::new(
        "scope-srv",
        session_id,
        auth_domain,
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4585/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    cfg.configured_scopes = vec!["read".to_owned(), "write".to_owned()];

    let coordinator = Arc::new(
        McpOAuthReauthCoordinator::new(cfg, broker, store.clone(), HttpBrokerEpochs::default())
            .unwrap(),
    );
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle,
            refresh_token_handle: Some(refresh_handle),
            client_secret_handle: None,
            client_id: Some("cid".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["read".to_owned()],
            expires_at_unix_ms: 100,
            expires_inferred: false,
        })
        .await;

    // Task B enters `execute_with_step_up` at generation 1 (`["read"]`), waits until Task A
    // completes a `401` refresh bumping generation to 2 (still `["read"]`), then returns a
    // `403` RFC 6750 `insufficient_scope` challenge omitting `scope=`.
    let b_observed_gen1 = Arc::new(tokio::sync::Notify::new());
    let a_refreshed_gen2 = Arc::new(tokio::sync::Notify::new());

    let task_b = {
        let coord = Arc::clone(&coordinator);
        let store_ref = Arc::clone(&store);
        let consent_ref = Arc::clone(&consent);
        let observed_notify = Arc::clone(&b_observed_gen1);
        let refreshed_notify = Arc::clone(&a_refreshed_gen2);
        tokio::spawn(async move {
            let mut first = true;
            coord
                .execute_with_step_up(consent_ref.as_ref(), |handle| {
                    let store_inner = Arc::clone(&store_ref);
                    let obs = Arc::clone(&observed_notify);
                    let ref_done = Arc::clone(&refreshed_notify);
                    let is_first = first;
                    first = false;
                    async move {
                        let secret = store_inner
                            .get_secret(&handle.unwrap())
                            .await
                            .unwrap()
                            .unwrap();
                        if is_first {
                            obs.notify_one();
                            ref_done.notified().await;
                        }
                        if secret.expose() == "stepped-up-read-write-tok" {
                            Ok(secret.expose().to_owned())
                        } else {
                            Err(McpError::AuthChallenge {
                                status: 403,
                                www_authenticate: vec![
                                    r#"Bearer error="insufficient_scope""#.to_owned(),
                                ],
                                detail: "missing write scope".to_owned(),
                            })
                        }
                    }
                })
                .await
        })
    };

    // Wait until Task B has captured generation 1 before running Task A's `401` refresh.
    b_observed_gen1.notified().await;
    let refresh_outcome = coordinator
        .handle_auth_challenge(
            401,
            &[r#"Bearer error="invalid_token""#.to_owned()],
            &FailingConsent,
        )
        .await
        .unwrap();
    assert!(matches!(
        refresh_outcome,
        StepUpReauthOutcome::Refreshed { .. }
    ));
    assert_eq!(refresh_outcome.token_handle().granted_scopes, vec!["read"]);
    a_refreshed_gen2.notify_one();

    let result = task_b
        .await
        .unwrap()
        .expect("403 insufficient_scope without scope= must step up via consent instead of reusing stale refreshed token");
    assert_eq!(result, "stepped-up-read-write-tok");
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        consent.calls.load(Ordering::SeqCst),
        1,
        "consent.authorize must be invoked for empty-scope insufficient_scope after refresh"
    );
    assert_eq!(auth_code_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        coordinator.current_handle().await.unwrap().granted_scopes,
        vec!["read", "write"]
    );
}

#[tokio::test]
async fn empty_scope_insufficient_scope_handles_discovered_empty_scopes_and_coalesces_on_expansion()
{
    let base_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_ref = Arc::clone(&base_slot);
    let advertise_prm_scopes = Arc::new(AtomicBool::new(false));
    let prm_scopes_ref = Arc::clone(&advertise_prm_scopes);
    let granted_after_login: Arc<Mutex<String>> = Arc::new(Mutex::new("read write".to_owned()));
    let granted_ref = Arc::clone(&granted_after_login);

    let server = start_mock_http_server(move |req| {
        let base = base_ref.lock().unwrap().clone();
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource/mcp") => {
                let scopes = if prm_scopes_ref.load(Ordering::SeqCst) {
                    json!(["read", "write"])
                } else {
                    json!([])
                };
                HttpReply::json(
                    200,
                    &json!({
                        "resource": format!("{base}/mcp"),
                        "authorization_servers": [format!("{base}/auth")],
                        "scopes_supported": scopes
                    }),
                )
            }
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
                match form.get("grant_type").map(String::as_str) {
                    Some("refresh_token") => HttpReply::json(
                        200,
                        &json!({
                            "access_token": "refreshed-read-only",
                            "refresh_token": "rotated-refresh",
                            "expires_in": 3600,
                            "scope": "read"
                        }),
                    ),
                    Some("authorization_code") => {
                        let scope = granted_ref.lock().unwrap().clone();
                        HttpReply::json(
                            200,
                            &json!({
                                "access_token": "expanded-access-tok",
                                "refresh_token": "expanded-refresh-tok",
                                "expires_in": 3600,
                                "scope": scope
                            }),
                        )
                    }
                    _ => HttpReply::json(400, &json!({ "error": "unsupported_grant_type" })),
                }
            }
            _ => HttpReply::json(404, &json!({})),
        }
    })
    .await;
    *base_slot.lock().unwrap() = server.base_url.clone();

    // Case A: Both `configured_scopes` and discovered PRM `scopes_supported` are empty.
    // A concurrent `401` refresh that keeps `["read"]` must NOT satisfy `403 insufficient_scope`.
    for advertise_prm in [false, true] {
        advertise_prm_scopes.store(advertise_prm, Ordering::SeqCst);
        let session_id = SessionId::new(if advertise_prm { 87 } else { 86 });
        let auth_domain = AuthorizationDomain::new("domain-empty-scope-fallback").unwrap();
        let store = Arc::new(InMemoryOAuthSecretStore::new());
        let access_handle = oauth_access_token_handle(session_id, &auth_domain, "fb-srv").unwrap();
        let refresh_handle =
            oauth_refresh_token_handle(session_id, &auth_domain, "fb-srv").unwrap();
        store
            .put_secret(&access_handle, RedactedSecret::new("old-read-tok").unwrap())
            .await
            .unwrap();
        store
            .put_secret(&refresh_handle, RedactedSecret::new("old-refresh").unwrap())
            .await
            .unwrap();

        let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
        let consent = Arc::new(DelayedCountingConsent {
            calls: AtomicUsize::new(0),
        });
        let mut cfg = McpOAuthCoordinatorConfig::new(
            "fb-srv",
            session_id,
            auth_domain,
            format!("{}/mcp", server.base_url),
            "http://127.0.0.1:4586/callback",
        );
        cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();

        let coordinator = Arc::new(
            McpOAuthReauthCoordinator::new(cfg, broker, store.clone(), HttpBrokerEpochs::default())
                .unwrap(),
        );
        coordinator
            .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
                access_token_handle: access_handle,
                refresh_token_handle: Some(refresh_handle),
                client_secret_handle: None,
                client_id: Some("cid".to_owned()),
                issuer: Some(format!("{}/auth", server.base_url)),
                token_endpoint: format!("{}/auth/token", server.base_url),
                authorization_endpoint: format!("{}/auth/authorize", server.base_url),
                resource: None,
                resource_is_fallback: false,
                granted_scopes: vec!["read".to_owned()],
                expires_at_unix_ms: 100,
                expires_inferred: false,
            })
            .await;

        let b_started = Arc::new(tokio::sync::Notify::new());
        let refresh_done = Arc::new(tokio::sync::Notify::new());
        let task_b = {
            let coord = Arc::clone(&coordinator);
            let store_ref = Arc::clone(&store);
            let consent_ref = Arc::clone(&consent);
            let started = Arc::clone(&b_started);
            let done = Arc::clone(&refresh_done);
            tokio::spawn(async move {
                let mut first = true;
                coord
                    .execute_with_step_up(consent_ref.as_ref(), |handle| {
                        let store_inner = Arc::clone(&store_ref);
                        let st = Arc::clone(&started);
                        let dn = Arc::clone(&done);
                        let is_first = first;
                        first = false;
                        async move {
                            let tok = store_inner
                                .get_secret(&handle.unwrap())
                                .await
                                .unwrap()
                                .unwrap();
                            if is_first {
                                st.notify_one();
                                dn.notified().await;
                            }
                            if tok.expose() == "expanded-access-tok" {
                                Ok(tok.expose().to_owned())
                            } else {
                                Err(McpError::AuthChallenge {
                                    status: 403,
                                    www_authenticate: vec![
                                        r#"Bearer error="insufficient_scope""#.to_owned(),
                                    ],
                                    detail: "insufficient scope".to_owned(),
                                })
                            }
                        }
                    })
                    .await
            })
        };

        b_started.notified().await;
        let _ = coordinator
            .handle_auth_challenge(
                401,
                &[r#"Bearer error="invalid_token""#.to_owned()],
                &FailingConsent,
            )
            .await
            .unwrap();
        refresh_done.notify_one();

        let final_tok = task_b.await.unwrap().unwrap();
        assert_eq!(final_tok, "expanded-access-tok");
        assert_eq!(
            consent.calls.load(Ordering::SeqCst),
            1,
            "must invoke consent when refresh did not expand scopes (advertise_prm={advertise_prm})"
        );
    }

    // Case B: Two concurrent `403 insufficient_scope` (no `scope=`) callers DO coalesce to a
    // single interactive consent once the first caller expands scopes to cover `configured_scopes`.
    advertise_prm_scopes.store(true, Ordering::SeqCst);
    let session_id = SessionId::new(88);
    let auth_domain = AuthorizationDomain::new("domain-empty-scope-coalesce").unwrap();
    let store = Arc::new(InMemoryOAuthSecretStore::new());
    let broker = Arc::new(LocalTcpBroker::new(Arc::clone(&store)));
    let consent = Arc::new(DelayedCountingConsent {
        calls: AtomicUsize::new(0),
    });
    let mut cfg = McpOAuthCoordinatorConfig::new(
        "coalesce-empty-srv",
        session_id,
        auth_domain.clone(),
        format!("{}/mcp", server.base_url),
        "http://127.0.0.1:4588/callback",
    );
    cfg.url_policy = OAuthUrlPolicy::for_loopback_tests();
    cfg.configured_scopes = vec!["read".to_owned(), "write".to_owned()];

    let coordinator = Arc::new(
        McpOAuthReauthCoordinator::new(cfg, broker, store, HttpBrokerEpochs::default()).unwrap(),
    );
    coordinator
        .set_handle(oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: oauth_access_token_handle(
                session_id,
                &auth_domain,
                "coalesce-empty-srv",
            )
            .unwrap(),
            refresh_token_handle: None,
            client_secret_handle: None,
            client_id: Some("cid".to_owned()),
            issuer: Some(format!("{}/auth", server.base_url)),
            token_endpoint: format!("{}/auth/token", server.base_url),
            authorization_endpoint: format!("{}/auth/authorize", server.base_url),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["read".to_owned()],
            expires_at_unix_ms: u64::MAX,
            expires_inferred: false,
        })
        .await;

    let headers = vec![r#"Bearer error="insufficient_scope""#.to_owned()];
    let (res_a, res_b) = tokio::join!(
        coordinator.handle_auth_challenge(403, &headers, consent.as_ref()),
        coordinator.handle_auth_challenge(403, &headers, consent.as_ref()),
    );
    let outcomes = [res_a.unwrap(), res_b.unwrap()];
    assert_eq!(consent.calls.load(Ordering::SeqCst), 1);
    assert!(
        outcomes
            .iter()
            .any(|item| matches!(item, StepUpReauthOutcome::SteppedUp { .. }))
    );
    assert!(
        outcomes
            .iter()
            .any(|item| matches!(item, StepUpReauthOutcome::Reused { .. }))
    );
}

// ============================================================================
// Tests: DNS Resolution SSRF Pinning, Fail-Closed Broker Pinning & DNS Rebinding
// ============================================================================

#[derive(Debug)]
struct SequenceDnsResolver {
    queues: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    lookups: AtomicUsize,
}

impl SequenceDnsResolver {
    fn new(entries: Vec<(&str, Vec<Vec<IpAddr>>)>) -> Self {
        let mut map = HashMap::new();
        for (host, steps) in entries {
            map.insert(
                host.trim().trim_end_matches('.').to_ascii_lowercase(),
                VecDeque::from(steps),
            );
        }
        Self {
            queues: Mutex::new(map),
            lookups: AtomicUsize::new(0),
        }
    }

    fn lookup_count(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl OAuthDnsResolver for SequenceDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, McpError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut guard = self.queues.lock().unwrap();
        let queue = guard.get_mut(&key).ok_or_else(|| {
            McpError::OAuth(format!("sequence DNS resolver has no record for `{host}`"))
        })?;
        let ips = if queue.len() > 1 {
            queue.pop_front().unwrap()
        } else {
            queue.front().cloned().unwrap_or_default()
        };
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

#[derive(Debug)]
struct EmptyDnsResolver;

#[async_trait]
impl OAuthDnsResolver for EmptyDnsResolver {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, McpError> {
        Ok(Vec::new())
    }
}

/// Broker that implements ONLY unpinned `execute_http`, inheriting `oms_sdk::HttpCredentialBroker`'s
/// fail-closed default `execute_http_pinned` returning `SdkError::CapabilityDenied`.
struct NonPinningBroker {
    unpinned_calls: AtomicUsize,
}

impl NonPinningBroker {
    fn new() -> Self {
        Self {
            unpinned_calls: AtomicUsize::new(0),
        }
    }

    fn unpinned_calls(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HttpCredentialBroker for NonPinningBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: br#"{"access_token":"must-never-be-reached"}"#.to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

type PinnedHandler =
    Arc<dyn Fn(&HttpBrokerRequest, &[SocketAddr]) -> HttpBrokerResponse + Send + Sync>;

struct RecordedPinnedCall {
    method: String,
    url: String,
    pinned_addrs: Vec<SocketAddr>,
}

/// Pinned-only test broker recording every `(method, url, pinned_addrs)` delivered to
/// `execute_http_pinned` and failing + counting if unpinned `execute_http` is ever invoked.
struct RecordingPinnedBroker {
    handler: PinnedHandler,
    pinned_calls: Mutex<Vec<RecordedPinnedCall>>,
    unpinned_calls: AtomicUsize,
}

impl RecordingPinnedBroker {
    fn new<F>(handler: F) -> Self
    where
        F: Fn(&HttpBrokerRequest, &[SocketAddr]) -> HttpBrokerResponse + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
            pinned_calls: Mutex::new(Vec::new()),
            unpinned_calls: AtomicUsize::new(0),
        }
    }

    fn pinned_call_count(&self) -> usize {
        self.pinned_calls.lock().unwrap().len()
    }

    fn unpinned_call_count(&self) -> usize {
        self.unpinned_calls.load(Ordering::SeqCst)
    }

    fn recorded_pinned_addrs(&self) -> Vec<Vec<SocketAddr>> {
        self.pinned_calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| call.pinned_addrs.clone())
            .collect()
    }

    fn recorded_urls(&self) -> Vec<(String, String)> {
        self.pinned_calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| (call.method.clone(), call.url.clone()))
            .collect()
    }
}

#[async_trait]
impl HttpCredentialBroker for RecordingPinnedBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.unpinned_calls.fetch_add(1, Ordering::SeqCst);
        Err(SdkError::CapabilityDenied(
            "OAuth requests must never call unpinned execute_http".to_owned(),
        ))
    }

    async fn execute_http_pinned(
        &self,
        req: HttpBrokerRequest,
        pinned_addrs: &[SocketAddr],
    ) -> Result<HttpBrokerResponse, SdkError> {
        if pinned_addrs.is_empty() {
            return Err(SdkError::InvalidArgument(
                "pinned_addrs must not be empty".to_owned(),
            ));
        }
        self.pinned_calls.lock().unwrap().push(RecordedPinnedCall {
            method: req.method.clone(),
            url: req.url.clone(),
            pinned_addrs: pinned_addrs.to_vec(),
        });
        Ok((self.handler)(&req, pinned_addrs))
    }
}

fn json_broker_response(status: u16, url: &str, body: &Value) -> HttpBrokerResponse {
    HttpBrokerResponse {
        status,
        headers: BTreeMap::from([("content-type".to_owned(), "application/json".to_owned())]),
        body: serde_json::to_vec(body).unwrap(),
        final_url: url.to_owned(),
        redirect_count: 0,
    }
}

#[tokio::test]
async fn oauth_endpoints_refuse_hostname_resolving_directly_to_private_loopback_or_metadata_ips() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let forbidden_cases: Vec<(&str, Vec<IpAddr>)> = vec![
        ("rfc1918-10", vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]),
        (
            "rfc1918-172",
            vec![IpAddr::V4(Ipv4Addr::new(172, 16, 0, 9))],
        ),
        (
            "rfc1918-192",
            vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))],
        ),
        ("loopback-v4", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        ("loopback-v6", vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]),
        (
            "imds-v4",
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
        ),
        (
            "link-local-v6",
            vec![IpAddr::V6("fe80::1".parse().unwrap())],
        ),
        ("cgnat", vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))]),
        (
            "alibaba-meta",
            vec![IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))],
        ),
        (
            "aws-imds-v6-ula",
            vec![IpAddr::V6("fd00:ec2::254".parse().unwrap())],
        ),
        (
            "ipv4-mapped-imds",
            vec![IpAddr::V6("::ffff:169.254.169.254".parse().unwrap())],
        ),
        (
            "ipv4-mapped-loopback",
            vec![IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())],
        ),
        (
            "dual-record-smuggling",
            vec![public_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
        ),
    ];

    for (label, resolved_ips) in forbidden_cases {
        let resolver =
            Arc::new(StaticOAuthDnsResolver::new().with_record("auth.example.com", resolved_ips));
        let policy = OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&resolver) as _);
        let broker = RecordingPinnedBroker::new(|req, _| {
            json_broker_response(200, &req.url, &json!({ "unexpected": true }))
        });
        let store = InMemoryOAuthSecretStore::new();
        let session_id = SessionId::new(101);
        let auth_domain = AuthorizationDomain::new("domain-ssrf-direct").unwrap();
        let access_handle =
            oauth_access_token_handle(session_id, &auth_domain, "ssrf-srv").unwrap();
        let refresh_handle =
            oauth_refresh_token_handle(session_id, &auth_domain, "ssrf-srv").unwrap();
        store
            .put_secret(
                &access_handle,
                RedactedSecret::new("access-secret-direct-ssrf").unwrap(),
            )
            .await
            .unwrap();
        store
            .put_secret(
                &refresh_handle,
                RedactedSecret::new("refresh-secret-direct-ssrf").unwrap(),
            )
            .await
            .unwrap();

        // 1. OAuth Discovery (RFC 9728 + RFC 8414) must refuse before any HTTP call.
        let disc_opts = OAuthDiscoveryOptions {
            url_policy: policy.clone(),
            ..OAuthDiscoveryOptions::default()
        };
        let disc_err = discover_oauth_metadata(
            &broker,
            "https://auth.example.com/mcp",
            HttpBrokerEpochs::default(),
            &disc_opts,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(disc_err, McpError::OAuth(_)),
            "discovery ({label}) must fail with McpError::OAuth, got {disc_err:?}"
        );

        // 2. Dynamic Client Registration (RFC 7591) must refuse before any HTTP call.
        let dcr_req = DynamicClientRegistrationRequest::native_pkce(
            "oms-ssrf-test",
            "http://127.0.0.1:4601/callback",
            &["mcp:read".to_owned()],
        )
        .unwrap();
        let dcr_err = register_dynamic_client(
            &broker,
            "https://auth.example.com/register",
            &dcr_req,
            HttpBrokerEpochs::default(),
            &policy,
            DEFAULT_OAUTH_TOKEN_TIMEOUT,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(dcr_err, McpError::OAuth(_)),
            "DCR ({label}) must fail with McpError::OAuth, got {dcr_err:?}"
        );

        // 3. Authorization-code token exchange must refuse before any HTTP call.
        let mut login_cfg = OAuthLoginConfig::new(
            "https://auth.example.com/authorize",
            "https://auth.example.com/token",
            "http://127.0.0.1:4601/callback",
        );
        login_cfg.client_id = Some("cid-ssrf".to_owned());
        login_cfg.url_policy = policy.clone();
        let mut flow =
            McpOAuthLoginFlow::new("ssrf-srv", session_id, auth_domain.clone(), login_cfg).unwrap();
        let prompt = flow
            .begin(&broker, &store, HttpBrokerEpochs::default(), 1_000)
            .await
            .unwrap();
        let cb = OAuthCallbackCode {
            code: RedactedSecret::new("auth-code-ssrf-direct").unwrap(),
            state: prompt.state,
        };
        let token_err = flow
            .complete_callback(&cb, &broker, &store, HttpBrokerEpochs::default(), 2_000)
            .await
            .unwrap_err();
        assert!(
            matches!(token_err, McpError::OAuth(_)),
            "token exchange ({label}) must fail with McpError::OAuth, got {token_err:?}"
        );

        // 4. Token refresh must refuse before any HTTP call.
        let token_handle = oms_tool_mcp_bridge::OAuthTokenHandle {
            access_token_handle: access_handle.clone(),
            refresh_token_handle: Some(refresh_handle),
            client_secret_handle: None,
            client_id: Some("cid-ssrf".to_owned()),
            issuer: Some("https://auth.example.com".to_owned()),
            token_endpoint: "https://auth.example.com/token".to_owned(),
            authorization_endpoint: "https://auth.example.com/authorize".to_owned(),
            resource: None,
            resource_is_fallback: false,
            granted_scopes: vec!["mcp:read".to_owned()],
            expires_at_unix_ms: 1_500,
            expires_inferred: false,
        };
        let refresh_err = refresh_oauth_token_handle(
            &token_handle,
            &broker,
            &store,
            HttpBrokerEpochs::default(),
            &policy,
            DEFAULT_OAUTH_TOKEN_TIMEOUT,
            3_000,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(refresh_err, McpError::OAuth(_)),
            "token refresh ({label}) must fail with McpError::OAuth, got {refresh_err:?}"
        );

        // 5. Token revocation (RFC 7009) must refuse before any HTTP call and keep handle intact.
        let revoke_req = OAuthRevocationRequest {
            revocation_endpoint: "https://auth.example.com/revoke".to_owned(),
            token_handle: access_handle.clone(),
            token_type_hint: Some("access_token".to_owned()),
            client_id: Some("cid-ssrf".to_owned()),
            client_secret_handle: None,
        };
        let revoke_err = revoke_oauth_token(
            &revoke_req,
            &broker,
            &store,
            HttpBrokerEpochs::default(),
            &policy,
            DEFAULT_OAUTH_TOKEN_TIMEOUT,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(revoke_err, McpError::OAuth(_)),
            "revocation ({label}) must fail with McpError::OAuth, got {revoke_err:?}"
        );
        assert!(store.get_secret(&access_handle).await.unwrap().is_some());

        assert_eq!(
            broker.pinned_call_count(),
            0,
            "case `{label}` must never invoke broker.execute_http_pinned"
        );
        assert_eq!(
            broker.unpinned_call_count(),
            0,
            "case `{label}` must never invoke broker.execute_http"
        );
    }

    // Even under `for_loopback_tests()`, a non-localhost domain resolving to 127.0.0.1 is blocked.
    let loopback_rebind_resolver = Arc::new(
        StaticOAuthDnsResolver::new()
            .with_record("rebind.example.com", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    );
    let loopback_policy =
        OAuthUrlPolicy::for_loopback_tests().with_dns_resolver(loopback_rebind_resolver);
    let broker = RecordingPinnedBroker::new(|req, _| {
        json_broker_response(200, &req.url, &json!({ "unexpected": true }))
    });
    let err = discover_oauth_metadata(
        &broker,
        "https://rebind.example.com/mcp",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: loopback_policy,
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, McpError::OAuth(_)));
    assert_eq!(broker.pinned_call_count(), 0);
    assert_eq!(broker.unpinned_call_count(), 0);
}

#[tokio::test]
async fn oauth_fails_closed_when_broker_lacks_pinning_or_dns_returns_empty() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver =
        Arc::new(StaticOAuthDnsResolver::new().with_record("auth.example.com", vec![public_ip]));
    let policy = OAuthUrlPolicy::strict().with_dns_resolver(resolver);
    let unpinned_broker = NonPinningBroker::new();
    let store = InMemoryOAuthSecretStore::new();
    let session_id = SessionId::new(102);
    let auth_domain = AuthorizationDomain::new("domain-unpinned-broker").unwrap();
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "pin-srv").unwrap();
    let refresh_handle = oauth_refresh_token_handle(session_id, &auth_domain, "pin-srv").unwrap();
    store
        .put_secret(
            &access_handle,
            RedactedSecret::new("pin-required-access-token").unwrap(),
        )
        .await
        .unwrap();
    store
        .put_secret(
            &refresh_handle,
            RedactedSecret::new("pin-required-refresh-token").unwrap(),
        )
        .await
        .unwrap();

    // Every OAuth call must fail closed against a broker lacking `execute_http_pinned` and
    // NEVER fall back to `execute_http`.
    let disc_err = discover_oauth_metadata(
        &unpinned_broker,
        "https://auth.example.com/mcp",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: policy.clone(),
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&disc_err, McpError::OAuth(msg) if msg.contains("execute_http_pinned")),
        "expected fail-closed pinning error, got {disc_err:?}"
    );

    let dcr_req = DynamicClientRegistrationRequest::native_pkce(
        "oms-pin-test",
        "http://127.0.0.1:4602/callback",
        &[],
    )
    .unwrap();
    let dcr_err = register_dynamic_client(
        &unpinned_broker,
        "https://auth.example.com/register",
        &dcr_req,
        HttpBrokerEpochs::default(),
        &policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(&dcr_err, McpError::OAuth(msg) if msg.contains("execute_http_pinned")));

    let mut login_cfg = OAuthLoginConfig::new(
        "https://auth.example.com/authorize",
        "https://auth.example.com/token",
        "http://127.0.0.1:4602/callback",
    );
    login_cfg.client_id = Some("cid-pin".to_owned());
    login_cfg.url_policy = policy.clone();
    let mut flow =
        McpOAuthLoginFlow::new("pin-srv", session_id, auth_domain.clone(), login_cfg).unwrap();
    let prompt = flow
        .begin(&unpinned_broker, &store, HttpBrokerEpochs::default(), 1_000)
        .await
        .unwrap();
    let cb = OAuthCallbackCode {
        code: RedactedSecret::new("code-pin-test").unwrap(),
        state: prompt.state,
    };
    let tok_err = flow
        .complete_callback(
            &cb,
            &unpinned_broker,
            &store,
            HttpBrokerEpochs::default(),
            2_000,
        )
        .await
        .unwrap_err();
    assert!(matches!(&tok_err, McpError::OAuth(msg) if msg.contains("execute_http_pinned")));

    let handle = oms_tool_mcp_bridge::OAuthTokenHandle {
        access_token_handle: access_handle.clone(),
        refresh_token_handle: Some(refresh_handle),
        client_secret_handle: None,
        client_id: Some("cid-pin".to_owned()),
        issuer: Some("https://auth.example.com".to_owned()),
        token_endpoint: "https://auth.example.com/token".to_owned(),
        authorization_endpoint: "https://auth.example.com/authorize".to_owned(),
        resource: None,
        resource_is_fallback: false,
        granted_scopes: vec!["mcp:read".to_owned()],
        expires_at_unix_ms: 1_500,
        expires_inferred: false,
    };
    let refresh_err = refresh_oauth_token_handle(
        &handle,
        &unpinned_broker,
        &store,
        HttpBrokerEpochs::default(),
        &policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        3_000,
    )
    .await
    .unwrap_err();
    assert!(matches!(&refresh_err, McpError::OAuth(msg) if msg.contains("execute_http_pinned")));

    let revoke_err = revoke_oauth_token(
        &OAuthRevocationRequest {
            revocation_endpoint: "https://auth.example.com/revoke".to_owned(),
            token_handle: access_handle,
            token_type_hint: Some("access_token".to_owned()),
            client_id: Some("cid-pin".to_owned()),
            client_secret_handle: None,
        },
        &unpinned_broker,
        &store,
        HttpBrokerEpochs::default(),
        &policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(&revoke_err, McpError::OAuth(msg) if msg.contains("execute_http_pinned")));
    assert_eq!(
        unpinned_broker.unpinned_calls(),
        0,
        "unpinned execute_http must NEVER be invoked as a fallback"
    );

    // An empty DNS result must fail closed before reaching the broker (so `execute_http_pinned`
    // is never called with `&[]`).
    let empty_policy = OAuthUrlPolicy::strict().with_dns_resolver(Arc::new(EmptyDnsResolver));
    let empty_err = discover_oauth_metadata(
        &unpinned_broker,
        "https://auth.example.com/mcp",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: empty_policy,
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(&empty_err, McpError::OAuth(msg) if msg.contains("no addresses")));
    assert_eq!(unpinned_broker.unpinned_calls(), 0);
}

#[tokio::test]
async fn dns_rebinding_public_first_private_second_is_blocked_across_discovery_dcr_token_and_revocation()
 {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let public_addr = SocketAddr::new(public_ip, 443);
    let private_imds = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let private_rfc1918 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
    let private_loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let private_ula: IpAddr = "fd00:ec2::254".parse().unwrap();

    // ------------------------------------------------------------------------
    // Case 1: Discovery multi-hop rebinding — RFC 9728 PRM resolves public,
    // then RFC 8414 AS metadata on the same hostname rebinds to IMDS.
    // ------------------------------------------------------------------------
    let disc_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_imds]],
    )]));
    let disc_policy = OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&disc_resolver) as _);
    let disc_broker = RecordingPinnedBroker::new(|req, _| {
        if req.url == "https://rebind.example.com/.well-known/oauth-protected-resource/mcp" {
            json_broker_response(
                200,
                &req.url,
                &json!({
                    "resource": "https://rebind.example.com/mcp",
                    "authorization_servers": ["https://rebind.example.com"]
                }),
            )
        } else {
            json_broker_response(200, &req.url, &json!({ "unexpected": true }))
        }
    });
    let disc_err = discover_oauth_metadata(
        &disc_broker,
        "https://rebind.example.com/mcp",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: disc_policy,
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(disc_err, McpError::OAuth(_)),
        "rebound AS metadata hop must fail closed, got {disc_err:?}"
    );
    assert_eq!(disc_resolver.lookup_count(), 2);
    assert_eq!(disc_broker.pinned_call_count(), 1);
    assert_eq!(disc_broker.unpinned_call_count(), 0);
    assert_eq!(disc_broker.recorded_pinned_addrs(), vec![vec![public_addr]]);

    // ------------------------------------------------------------------------
    // Case 2: Discovery succeeds pinned to public IP, then DCR on the same
    // hostname rebinds to RFC 1918 private space.
    // ------------------------------------------------------------------------
    let dcr_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![public_ip], vec![private_rfc1918]],
    )]));
    let dcr_policy = OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&dcr_resolver) as _);
    let dcr_broker = RecordingPinnedBroker::new(|req, _| match req.url.as_str() {
        "https://rebind.example.com/.well-known/oauth-protected-resource/mcp" => {
            json_broker_response(
                200,
                &req.url,
                &json!({
                    "resource": "https://rebind.example.com/mcp",
                    "authorization_servers": ["https://rebind.example.com"]
                }),
            )
        }
        "https://rebind.example.com/.well-known/oauth-authorization-server" => {
            json_broker_response(
                200,
                &req.url,
                &json!({
                    "issuer": "https://rebind.example.com",
                    "authorization_endpoint": "https://rebind.example.com/authorize",
                    "token_endpoint": "https://rebind.example.com/token",
                    "registration_endpoint": "https://rebind.example.com/register",
                    "code_challenge_methods_supported": ["S256"]
                }),
            )
        }
        _ => json_broker_response(200, &req.url, &json!({ "unexpected": true })),
    });
    let discovered = discover_oauth_metadata(
        &dcr_broker,
        "https://rebind.example.com/mcp",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: dcr_policy.clone(),
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(dcr_broker.pinned_call_count(), 2);
    assert_eq!(
        dcr_broker.recorded_pinned_addrs(),
        vec![vec![public_addr], vec![public_addr]]
    );

    let dcr_req = DynamicClientRegistrationRequest::native_pkce(
        "oms-rebind-dcr",
        "http://127.0.0.1:4603/callback",
        &["mcp:read".to_owned()],
    )
    .unwrap();
    let dcr_err = register_dynamic_client(
        &dcr_broker,
        discovered
            .authorization_server
            .registration_endpoint
            .as_deref()
            .unwrap(),
        &dcr_req,
        HttpBrokerEpochs::default(),
        &dcr_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(dcr_err, McpError::OAuth(_)),
        "rebound DCR call must fail closed, got {dcr_err:?}"
    );
    assert_eq!(dcr_resolver.lookup_count(), 3);
    assert_eq!(
        dcr_broker.pinned_call_count(),
        2,
        "rebound DCR must never hit the broker"
    );
    assert_eq!(dcr_broker.unpinned_call_count(), 0);

    // ------------------------------------------------------------------------
    // Case 3: DCR succeeds pinned to public IP (hop 1), then authorization-code
    // token exchange on the same hostname rebinds to loopback (hop 2).
    // ------------------------------------------------------------------------
    let token_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_loopback]],
    )]));
    let token_policy = OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&token_resolver) as _);
    let token_broker = RecordingPinnedBroker::new(|req, _| {
        if req.url == "https://rebind.example.com/register" {
            json_broker_response(
                201,
                &req.url,
                &json!({
                    "client_id": "dcr-pinned-client",
                    "client_secret": "dcr-pinned-secret-value"
                }),
            )
        } else {
            json_broker_response(200, &req.url, &json!({ "unexpected": true }))
        }
    });
    let store = InMemoryOAuthSecretStore::new();
    let session_id = SessionId::new(103);
    let auth_domain = AuthorizationDomain::new("domain-rebind-token").unwrap();
    let mut login_cfg = OAuthLoginConfig::new(
        "https://rebind.example.com/authorize",
        "https://rebind.example.com/token",
        "http://127.0.0.1:4603/callback",
    );
    login_cfg.registration_endpoint = Some("https://rebind.example.com/register".to_owned());
    login_cfg.url_policy = token_policy;
    let mut flow =
        McpOAuthLoginFlow::new("rebind-srv", session_id, auth_domain.clone(), login_cfg).unwrap();
    let prompt = flow
        .begin(&token_broker, &store, HttpBrokerEpochs::default(), 1_000)
        .await
        .unwrap();
    assert_eq!(token_broker.pinned_call_count(), 1);
    assert_eq!(
        token_broker.recorded_pinned_addrs(),
        vec![vec![public_addr]]
    );

    let cb = OAuthCallbackCode {
        code: RedactedSecret::new("auth-code-rebind-sentinel").unwrap(),
        state: prompt.state,
    };
    let tok_err = flow
        .complete_callback(
            &cb,
            &token_broker,
            &store,
            HttpBrokerEpochs::default(),
            2_000,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(tok_err, McpError::OAuth(_)),
        "rebound token exchange must fail closed, got {tok_err:?}"
    );
    let tok_diag = format!("{tok_err} / {tok_err:?}");
    assert!(!tok_diag.contains("auth-code-rebind-sentinel"));
    assert!(!tok_diag.contains("dcr-pinned-secret-value"));
    assert_eq!(token_resolver.lookup_count(), 2);
    assert_eq!(
        token_broker.pinned_call_count(),
        1,
        "rebound token exchange must never hit the broker"
    );
    assert_eq!(token_broker.unpinned_call_count(), 0);

    // ------------------------------------------------------------------------
    // Case 4: Single-hop connection-time DNS rebinding (validation gets public,
    // immediate 2nd DNS answer is IMDS):
    // - Pinning broker receives ONLY the validated public IP (`93.184.216.34:443`)
    //   even though the resolver's next answer is ALREADY `169.254.169.254`.
    // - Non-pinning broker fails closed and NEVER sends the request.
    // ------------------------------------------------------------------------
    let conn_time_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_imds]],
    )]));
    let conn_time_policy =
        OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&conn_time_resolver) as _);
    let refresh_broker = RecordingPinnedBroker::new(|req, _| {
        json_broker_response(
            200,
            &req.url,
            &json!({
                "access_token": "rotated-pinned-access-token",
                "refresh_token": "rotated-pinned-refresh-token",
                "expires_in": 3600
            }),
        )
    });
    let access_handle = oauth_access_token_handle(session_id, &auth_domain, "refresh-srv").unwrap();
    let refresh_handle =
        oauth_refresh_token_handle(session_id, &auth_domain, "refresh-srv").unwrap();
    store
        .put_secret(&access_handle, RedactedSecret::new("old-access").unwrap())
        .await
        .unwrap();
    store
        .put_secret(&refresh_handle, RedactedSecret::new("old-refresh").unwrap())
        .await
        .unwrap();
    let token_handle = oms_tool_mcp_bridge::OAuthTokenHandle {
        access_token_handle: access_handle.clone(),
        refresh_token_handle: Some(refresh_handle),
        client_secret_handle: None,
        client_id: Some("cid-refresh".to_owned()),
        issuer: Some("https://rebind.example.com".to_owned()),
        token_endpoint: "https://rebind.example.com/token".to_owned(),
        authorization_endpoint: "https://rebind.example.com/authorize".to_owned(),
        resource: None,
        resource_is_fallback: false,
        granted_scopes: vec!["mcp:read".to_owned()],
        expires_at_unix_ms: 1_500,
        expires_inferred: false,
    };

    // First refresh pins to the 1st (public) answer; the resolver has already flipped to IMDS
    // for any unpinned connection-time re-lookup, which is completely bypassed by pinning!
    let refreshed = refresh_oauth_token_handle(
        &token_handle,
        &refresh_broker,
        &store,
        HttpBrokerEpochs::default(),
        &conn_time_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        3_000,
    )
    .await
    .unwrap();
    assert_eq!(refresh_broker.pinned_call_count(), 1);
    assert_eq!(refresh_broker.unpinned_call_count(), 0);
    assert_eq!(
        refresh_broker.recorded_pinned_addrs(),
        vec![vec![public_addr]]
    );

    // Second refresh re-resolves DNS, sees the rebound IMDS IP, and refuses BEFORE the broker.
    let rebound_refresh_err = refresh_oauth_token_handle(
        &refreshed,
        &refresh_broker,
        &store,
        HttpBrokerEpochs::default(),
        &conn_time_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
        4_000,
    )
    .await
    .unwrap_err();
    assert!(matches!(rebound_refresh_err, McpError::OAuth(_)));
    assert_eq!(conn_time_resolver.lookup_count(), 2);
    assert_eq!(refresh_broker.pinned_call_count(), 1);
    assert_eq!(refresh_broker.unpinned_call_count(), 0);

    // ------------------------------------------------------------------------
    // Case 5: RFC 7009 token revocation — 1st call succeeds pinned to public IP
    // and scrubs token; 2nd call rebinds to IPv6 ULA IMDS and fails closed.
    // ------------------------------------------------------------------------
    let revoke_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_ula]],
    )]));
    let revoke_policy =
        OAuthUrlPolicy::strict().with_dns_resolver(Arc::clone(&revoke_resolver) as _);
    let revoke_broker = RecordingPinnedBroker::new(|req, _| {
        json_broker_response(200, &req.url, &json!({ "revoked": true }))
    });
    let revoke_req = OAuthRevocationRequest {
        revocation_endpoint: "https://rebind.example.com/revoke".to_owned(),
        token_handle: access_handle.clone(),
        token_type_hint: Some("access_token".to_owned()),
        client_id: Some("cid-refresh".to_owned()),
        client_secret_handle: None,
    };
    revoke_oauth_token(
        &revoke_req,
        &revoke_broker,
        &store,
        HttpBrokerEpochs::default(),
        &revoke_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap();
    assert!(store.get_secret(&access_handle).await.unwrap().is_none());
    assert_eq!(revoke_broker.pinned_call_count(), 1);
    assert_eq!(
        revoke_broker.recorded_pinned_addrs(),
        vec![vec![public_addr]]
    );

    store
        .put_secret(
            &access_handle,
            RedactedSecret::new("second-token-must-remain").unwrap(),
        )
        .await
        .unwrap();
    let rebound_revoke_err = revoke_oauth_token(
        &revoke_req,
        &revoke_broker,
        &store,
        HttpBrokerEpochs::default(),
        &revoke_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(rebound_revoke_err, McpError::OAuth(_)));
    assert_eq!(revoke_resolver.lookup_count(), 2);
    assert_eq!(revoke_broker.pinned_call_count(), 1);
    assert_eq!(revoke_broker.unpinned_call_count(), 0);
    assert!(store.get_secret(&access_handle).await.unwrap().is_some());
}

#[tokio::test]
async fn oauth_redirect_hops_re_resolve_and_block_dns_rebinding_to_private_space() {
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let public_addr = SocketAddr::new(public_ip, 443);
    let private_imds = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    let private_rfc1918 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));

    // 1. SameOriginOnly redirect hop re-resolves DNS and blocks rebinding on hop 2.
    let same_origin_resolver = Arc::new(SequenceDnsResolver::new(vec![(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_imds]],
    )]));
    let same_origin_policy = OAuthUrlPolicy::strict()
        .with_redirect_policy(RedirectPolicy::SameOriginOnly)
        .with_dns_resolver(Arc::clone(&same_origin_resolver) as _);
    let redirect_broker = RecordingPinnedBroker::new(|req, _| HttpBrokerResponse {
        status: 302,
        headers: BTreeMap::from([(
            "location".to_owned(),
            "https://rebind.example.com/v2/.well-known/oauth-authorization-server".to_owned(),
        )]),
        body: Vec::new(),
        final_url: req.url.clone(),
        redirect_count: 0,
    });
    let hop_err = discover_oauth_metadata(
        &redirect_broker,
        "https://rebind.example.com",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: same_origin_policy,
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(hop_err, McpError::OAuth(_)));
    assert_eq!(same_origin_resolver.lookup_count(), 2);
    assert_eq!(redirect_broker.pinned_call_count(), 1);
    assert_eq!(redirect_broker.unpinned_call_count(), 0);
    assert_eq!(
        redirect_broker.recorded_pinned_addrs(),
        vec![vec![public_addr]]
    );

    // 2. AllowListedOrigins cross-origin hop resolves the allowlisted destination host and
    // blocks it if it resolves to private space.
    let allowlist_resolver = Arc::new(
        StaticOAuthDnsResolver::new()
            .with_record("front.example.com", vec![public_ip])
            .with_record("idp-hop.example.com", vec![private_rfc1918]),
    );
    let allowlist_policy = OAuthUrlPolicy::strict()
        .with_redirect_policy(RedirectPolicy::AllowListedOrigins {
            origins: vec!["https://idp-hop.example.com".to_owned()],
        })
        .with_dns_resolver(allowlist_resolver);
    let hop_broker = RecordingPinnedBroker::new(|req, _| HttpBrokerResponse {
        status: 302,
        headers: BTreeMap::from([(
            "location".to_owned(),
            "https://idp-hop.example.com/metadata".to_owned(),
        )]),
        body: Vec::new(),
        final_url: req.url.clone(),
        redirect_count: 0,
    });
    let cross_err = discover_oauth_metadata(
        &hop_broker,
        "https://front.example.com",
        HttpBrokerEpochs::default(),
        &OAuthDiscoveryOptions {
            url_policy: allowlist_policy,
            ..OAuthDiscoveryOptions::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(cross_err, McpError::OAuth(_)));
    assert_eq!(hop_broker.pinned_call_count(), 1);
    assert_eq!(hop_broker.unpinned_call_count(), 0);
    assert_eq!(
        hop_broker.recorded_urls(),
        vec![(
            "GET".to_owned(),
            "https://front.example.com/.well-known/oauth-protected-resource".to_owned()
        )]
    );

    // 3. Cross-origin 307 redirect on a secret token POST body is refused even when the target
    // origin is allowlisted and resolves to a public IP.
    let secret_hop_resolver = Arc::new(
        StaticOAuthDnsResolver::new()
            .with_record("token-front.example.com", vec![public_ip])
            .with_record("token-other.example.com", vec![public_ip]),
    );
    let secret_hop_policy = OAuthUrlPolicy::strict()
        .with_redirect_policy(RedirectPolicy::AllowListedOrigins {
            origins: vec!["https://token-other.example.com".to_owned()],
        })
        .with_dns_resolver(secret_hop_resolver);
    let secret_hop_broker = RecordingPinnedBroker::new(|req, _| HttpBrokerResponse {
        status: 307,
        headers: BTreeMap::from([(
            "location".to_owned(),
            "https://token-other.example.com/revoke".to_owned(),
        )]),
        body: Vec::new(),
        final_url: req.url.clone(),
        redirect_count: 0,
    });
    let store = InMemoryOAuthSecretStore::new();
    let tok_handle = oauth_access_token_handle(
        SessionId::new(104),
        &AuthorizationDomain::new("domain-secret-307").unwrap(),
        "hop-srv",
    )
    .unwrap();
    store
        .put_secret(
            &tok_handle,
            RedactedSecret::new("must-never-forward-cross-origin").unwrap(),
        )
        .await
        .unwrap();
    let secret_307_err = revoke_oauth_token(
        &OAuthRevocationRequest {
            revocation_endpoint: "https://token-front.example.com/revoke".to_owned(),
            token_handle: tok_handle,
            token_type_hint: Some("access_token".to_owned()),
            client_id: Some("cid-hop".to_owned()),
            client_secret_handle: None,
        },
        &secret_hop_broker,
        &store,
        HttpBrokerEpochs::default(),
        &secret_hop_policy,
        DEFAULT_OAUTH_TOKEN_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&secret_307_err, McpError::OAuth(msg) if msg.contains("secret OAuth request body")),
        "expected cross-origin secret body refusal, got {secret_307_err:?}"
    );
    assert_eq!(secret_hop_broker.pinned_call_count(), 1);
    assert_eq!(secret_hop_broker.unpinned_call_count(), 0);

    // Sanity check `validate_and_resolve_oauth_url` returns exact pinned SocketAddrs.
    let ok_resolver =
        Arc::new(StaticOAuthDnsResolver::new().with_record("ok.example.com", vec![public_ip]));
    let ok_policy = OAuthUrlPolicy::strict().with_dns_resolver(ok_resolver);
    let validated = validate_and_resolve_oauth_url("https://ok.example.com/token", &ok_policy)
        .await
        .unwrap();
    assert_eq!(validated.pinned_addrs, vec![public_addr]);
}
