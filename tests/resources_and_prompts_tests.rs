//! Integration tests for MCP resources (`resources/list`, `resources/templates/list`,
//! `resources/read`, `resources/subscribe`, `resources/unsubscribe`), `mcp://<server>/<uri>`
//! resolution & traversal/injection refusal, bounded payload sizes, prompts (`prompts/list`,
//! `prompts/get` with typed argument validation and rendering), and notification dispatch.

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    env,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_confinement::{ConfinementPolicy, probe_confinement_support};
use oms_contracts::{
    AuthorizationDomain, ContentBlock, HttpBrokerRequest, HttpBrokerResponse, RedirectPolicy,
    SessionId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_provider_support::media::encode_base64;
use oms_sdk::{HttpBrokerStreamResponse, HttpCredentialBroker, SdkError};
use oms_tool_mcp_bridge::{
    HttpBrokerEpochs, LegacySseMcpClient, MAX_MCP_URI_BYTES, MAX_NOTIFICATION_QUEUE,
    MAX_PROMPT_MESSAGES, MAX_RESOURCE_CONTENT_ITEMS, McpCallResult, McpClientConfig, McpError,
    McpManager, McpManagerEvent, McpPromptArgValue, McpPromptArgument, McpPromptInfo,
    McpPromptResult, McpPromptsCapability, McpResourceInfo, McpResourcePayload,
    McpResourceReadResult, McpResourceTemplateInfo, McpResourceUri, McpResourcesCapability,
    McpServerCapabilities, McpServerInfo, McpServerNotification, McpServerPrincipal, McpToolInfo,
    McpTransportClient, StdioMcpClient, StreamableHttpMcpClient, expand_uri_template,
    map_prompt_arguments, match_uri_template, validate_prompt_arguments,
    validate_typed_prompt_arguments,
};
use serde_json::{Value, json};
use tokio::sync::{Notify, broadcast, mpsc};

fn mock_mcp_server_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oms_mock_mcp_server"))
}

fn no_sandbox() -> bool {
    cfg!(windows) && env::var_os("CI").is_none() && probe_confinement_support().is_err()
}

fn make_stdio_principal(
    server_id: &str,
    session_id: SessionId,
    domain: &str,
) -> Arc<McpServerPrincipal> {
    let mut parent_flags = CapFlags::empty();
    parent_flags.fs_read = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };
    let mut child_flags = CapFlags::empty();
    child_flags.fs_read = true;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(42),
        secret_scope: ResourceScope::Empty,
    };
    Arc::new(
        McpServerPrincipal::attenuate(
            server_id,
            session_id,
            AuthorizationDomain::new(domain).unwrap(),
            parent,
            child,
        )
        .unwrap(),
    )
}

fn make_http_principal(
    server_id: &str,
    session_id: SessionId,
    domain: &str,
) -> Arc<McpServerPrincipal> {
    let mut parent_flags = CapFlags::empty();
    parent_flags.network_connect = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(19),
        secret_scope: ResourceScope::Empty,
    };
    let mut child_flags = CapFlags::empty();
    child_flags.network_connect = true;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(19),
        secret_scope: ResourceScope::Empty,
    };
    Arc::new(
        McpServerPrincipal::attenuate(
            server_id,
            session_id,
            AuthorizationDomain::new(domain).unwrap(),
            parent,
            child,
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn confined_stdio_resources_prompts_subscriptions_and_mcp_uri_resolver_work_end_to_end() {
    if no_sandbox() {
        return;
    }

    let session_id = SessionId::new(201);
    let principal = make_stdio_principal("docs-srv", session_id, "domain-resources-stdio");
    let policy = ConfinementPolicy::new(mock_mcp_server_bin(), "domain-resources-stdio");
    let config = McpClientConfig::default().with_max_resource_bytes(512);

    let client = Arc::new(
        StdioMcpClient::spawn_confined(
            Arc::clone(&principal),
            policy,
            ["--extended-tools"],
            config,
        )
        .await
        .expect("spawn confined extended mock server"),
    );

    let caps = client.server_capabilities();
    assert!(caps.supports_tools());
    assert!(caps.supports_resources());
    assert!(caps.supports_resource_subscriptions());
    assert!(caps.supports_prompts());

    // 1. Direct paginated resources/list, templates/list, and resources/read (text + blob).
    let resources = client.list_resources().await.unwrap();
    let uris: Vec<&str> = resources.iter().map(|item| item.uri.as_str()).collect();
    assert_eq!(uris, ["docs://readme", "docs://logo.png"]);

    let templates = client.list_resource_templates().await.unwrap();
    assert_eq!(templates.len(), 1);
    assert_eq!(templates[0].uri_template, "docs://topics/{topic}");

    let blob_res = client.read_resource("docs://logo.png").await.unwrap();
    let (raw_bytes, mime) = blob_res
        .single_binary()
        .expect("logo.png should decode as a single binary resource");
    assert_eq!(mime, "image/png");
    assert!(raw_bytes.starts_with(b"\x89PNG"));
    // Verify binary payload debug output redacts raw bytes!
    let debug_payload = format!("{:?}", blob_res.contents[0].payload);
    assert!(!debug_payload.contains("MOCK"));
    assert!(debug_payload.contains("byte_len"));

    // Oversized resource (> 512 bytes) fails closed with PayloadTooLarge.
    let oversized_err = client.read_resource("docs://oversized").await.unwrap_err();
    assert!(
        matches!(
            oversized_err,
            McpError::PayloadTooLarge { max_bytes: 512, .. }
        ),
        "expected PayloadTooLarge, got {oversized_err:?}"
    );

    // 2. Wire into session-isolated McpManager and test mcp://<server>/<uri> resolution.
    let manager = McpManager::new(session_id).with_max_resource_bytes(512);
    let mut events = manager.subscribe_events();
    manager.register_server(client.clone()).await.unwrap();

    // Cross-session registration must fail closed.
    let other_session_manager = McpManager::new(SessionId::new(999));
    let cross_err = other_session_manager
        .register_server(client.clone())
        .await
        .unwrap_err();
    assert!(matches!(cross_err, McpError::SessionMismatch { .. }));

    // Bare mcp:// lists catalog entries across connected servers.
    let catalog_listing = manager.resolve_mcp_uri("mcp://").await.unwrap();
    let listing_text = catalog_listing.result.render_text();
    assert!(listing_text.contains("mcp://docs-srv/docs://readme"));
    assert!(listing_text.contains("mcp://docs-srv/docs://topics/{topic} (template)"));

    // Explicit mcp://<server>/<uri> reads normalized resource.
    let resolved_readme = manager
        .resolve_mcp_uri("mcp://docs-srv/docs://readme")
        .await
        .unwrap();
    assert_eq!(resolved_readme.server_id, "docs-srv");
    assert_eq!(resolved_readme.resource_uri, "docs://readme");
    assert_eq!(
        resolved_readme.result.render_text(),
        "# Welcome to OMS MCP Resources"
    );

    // Target URI resolution matches RFC 6570 template when exact_only=false, refuses when true.
    assert!(
        manager
            .resolve_resource_by_target_uri("docs://topics/auth", true)
            .await
            .is_err()
    );
    let resolved_topic = manager
        .resolve_resource_by_target_uri("docs://topics/auth", false)
        .await
        .unwrap();
    assert_eq!(resolved_topic.server_id, "docs-srv");
    assert_eq!(resolved_topic.result.render_text(), "Topic article: auth");

    // 3. Subscriptions and server-initiated notifications (`resources/updated`, `resources/list_changed`).
    manager
        .subscribe_resource("docs-srv", "docs://readme")
        .await
        .unwrap();
    assert_eq!(
        manager.subscribed_resources("docs-srv").await,
        vec!["docs://readme".to_owned()]
    );

    let _ = client
        .call_tool("trigger_resource_events", json!({ "uri": "docs://readme" }))
        .await
        .unwrap();

    let mut saw_updated = false;
    let mut saw_list_changed = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
            Ok(Ok(McpManagerEvent::ResourceUpdated {
                server_id,
                uri,
                subscribed,
            })) => {
                assert_eq!(server_id, "docs-srv");
                assert_eq!(uri, "docs://readme");
                assert!(subscribed);
                saw_updated = true;
            }
            Ok(Ok(McpManagerEvent::ResourcesListChanged {
                server_id,
                revision,
            })) => {
                assert_eq!(server_id, "docs-srv");
                assert_eq!(revision, 1);
                saw_list_changed = true;
            }
            Ok(Ok(_)) => {}
            _ => break,
        }
        if saw_updated && saw_list_changed {
            break;
        }
    }
    assert!(saw_updated, "expected ResourceUpdated manager event");
    assert!(
        saw_list_changed,
        "expected ResourcesListChanged manager event"
    );

    // Cache invalidation after `notifications/resources/list_changed` reloads `docs://changelog`.
    let refreshed_resources = manager.list_server_resources("docs-srv").await.unwrap();
    assert!(
        refreshed_resources
            .iter()
            .any(|res| res.uri == "docs://changelog"),
        "expected dynamic resource after list_changed: {refreshed_resources:?}"
    );

    manager
        .unsubscribe_resource("docs-srv", "docs://readme")
        .await
        .unwrap();
    assert_eq!(
        manager.subscribed_resources("docs-srv").await,
        [] as [String; 0]
    );

    // 4. Prompts (`prompts/list`, typed argument validation, CLI token mapping, rendering, list_changed).
    let prompts = manager.list_server_prompts("docs-srv").await.unwrap();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].name, "summarize_file");

    // Missing required argument fails closed.
    let missing_err = manager
        .get_prompt("docs-srv", "summarize_file", &BTreeMap::new())
        .await
        .unwrap_err();
    assert!(matches!(missing_err, McpError::InvalidDescriptor(_)));

    // Unknown argument fails closed.
    let unknown_args = BTreeMap::from([
        ("path".to_owned(), "src/lib.rs".to_owned()),
        ("unexpected".to_owned(), "bad".to_owned()),
    ]);
    let unknown_err = manager
        .get_prompt("docs-srv", "summarize_file", &unknown_args)
        .await
        .unwrap_err();
    assert!(matches!(unknown_err, McpError::InvalidDescriptor(_)));

    // Typed arguments serialize and render multi-turn prompt messages.
    let typed_args = BTreeMap::from([
        (
            "path".to_owned(),
            McpPromptArgValue::String("src/manager.rs".to_owned()),
        ),
        ("max_lines".to_owned(), McpPromptArgValue::Integer(80)),
    ]);
    let prompt_result = manager
        .get_prompt_typed("docs-srv", "summarize_file", &typed_args)
        .await
        .unwrap();
    assert_eq!(
        prompt_result.description.as_deref(),
        Some("Rendered summary prompt")
    );
    let rendered = prompt_result.render_text();
    assert!(rendered.contains("[user]\nSummarize `src/manager.rs` (limit=80)"));
    assert!(rendered.contains("[assistant]\nReady to summarize."));

    // CLI token mapping (`key=value` + positional) works through manager.
    let token_result = manager
        .get_prompt_from_tokens(
            "docs-srv",
            "summarize_file",
            &["max_lines=40", "Cargo.toml"],
        )
        .await
        .unwrap();
    assert!(
        token_result
            .render_text()
            .contains("Summarize `Cargo.toml` (limit=40)")
    );

    // `notifications/prompts/list_changed` invalidates cache and reveals `audit_security`.
    let _ = client
        .call_tool("trigger_prompts_changed", json!({}))
        .await
        .unwrap();
    let mut saw_prompts_changed = false;
    for _ in 0..6 {
        match tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
            Ok(Ok(McpManagerEvent::PromptsListChanged {
                server_id,
                revision,
            })) => {
                assert_eq!(server_id, "docs-srv");
                assert_eq!(revision, 1);
                saw_prompts_changed = true;
                break;
            }
            Ok(Ok(_)) => {}
            _ => break,
        }
    }
    assert!(saw_prompts_changed, "expected PromptsListChanged event");
    let updated_prompts = manager.list_server_prompts("docs-srv").await.unwrap();
    assert!(
        updated_prompts
            .iter()
            .any(|prompt| prompt.name == "audit_security")
    );

    // 5. Revocation fails closed across manager resource and prompt methods.
    manager.revoke_all().await.unwrap();
    assert!(principal.is_revoked());
    let after_revoke = client.list_resources().await.unwrap_err();
    assert!(matches!(after_revoke, McpError::Revoked { .. }));
}

struct ResourcePromptHttpBroker {
    templates_unsupported: bool,
    seen_methods: Mutex<Vec<String>>,
}

impl ResourcePromptHttpBroker {
    fn new(templates_unsupported: bool) -> Self {
        Self {
            templates_unsupported,
            seen_methods: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for ResourcePromptHttpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default().to_owned();
        let id = parsed.get("id").cloned();
        self.seen_methods.lock().unwrap().push(method.clone());

        let body_json = match method.as_str() {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {
                        "resources": { "subscribe": true, "listChanged": true },
                        "prompts": { "listChanged": true }
                    },
                    "serverInfo": { "name": "http-res-mock", "version": "1.0.0" }
                }
            }),
            "notifications/initialized" => json!({}),
            "resources/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "resources": [{
                        "uri": "api://schema/v1",
                        "name": "schema",
                        "mimeType": "application/json"
                    }]
                }
            }),
            "resources/templates/list" => {
                if self.templates_unsupported {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": "Method not found" }
                    })
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "resourceTemplates": [] }
                    })
                }
            }
            "resources/read" => {
                let uri = parsed["params"]["uri"].as_str().unwrap_or_default();
                if uri == "api://blob/big" {
                    let huge = encode_base64(&vec![b'X'; 1024]);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/octet-stream",
                                "blob": huge
                            }]
                        }
                    })
                } else {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "contents": [{
                                "uri": uri,
                                "mimeType": "application/json",
                                "text": "{\"version\":1}"
                            }]
                        }
                    })
                }
            }
            "resources/subscribe" | "resources/unsubscribe" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
            "prompts/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "prompts": [{
                        "name": "draft_note",
                        "description": "Draft a note",
                        "arguments": [{ "name": "title", "required": true }]
                    }]
                }
            }),
            "prompts/get" => {
                let title = parsed["params"]["arguments"]["title"]
                    .as_str()
                    .unwrap_or("untitled");
                let png_b64 = encode_base64(b"\x89PNG\r\n\x1a\nPROMPT");
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "description": "Draft note prompt",
                        "messages": [{
                            "role": "user",
                            "content": [
                                { "type": "text", "text": format!("Draft `{title}`") },
                                { "type": "image", "data": png_b64, "mimeType": "image/png" }
                            ]
                        }]
                    }
                })
            }
            other => panic!("unexpected HTTP RPC method `{other}`"),
        };

        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&body_json).unwrap(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[tokio::test]
async fn streamable_http_handles_resources_optional_templates_fallback_blob_limits_and_prompts() {
    let principal = make_http_principal("http-res", SessionId::new(202), "domain-http-res");
    let broker = Arc::new(ResourcePromptHttpBroker::new(true));
    let client = StreamableHttpMcpClient::connect(
        principal,
        "https://mcp.example.test/rpc",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default().with_max_resource_bytes(256),
    )
    .await
    .unwrap();

    assert!(client.server_capabilities().supports_resources());
    assert!(
        client
            .server_capabilities()
            .supports_resource_subscriptions()
    );
    assert!(client.server_capabilities().supports_prompts());

    let resources = client.list_resources().await.unwrap();
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].uri, "api://schema/v1");

    // JSON-RPC -32601 on optional `resources/templates/list` maps cleanly to empty list.
    let templates = client.list_resource_templates().await.unwrap();
    assert_eq!(templates.len(), 0);

    let read = client.read_resource("api://schema/v1").await.unwrap();
    assert_eq!(
        read.contents[0].payload,
        McpResourcePayload::Text("{\"version\":1}".to_owned())
    );

    // Oversized base64 blob fails closed before decoding into memory.
    let big_err = client.read_resource("api://blob/big").await.unwrap_err();
    assert!(matches!(
        big_err,
        McpError::PayloadTooLarge { max_bytes: 256, .. }
    ));

    client.subscribe_resource("api://schema/v1").await.unwrap();
    client
        .unsubscribe_resource("api://schema/v1")
        .await
        .unwrap();

    let prompts = client.list_prompts().await.unwrap();
    assert_eq!(prompts[0].name, "draft_note");

    let args = BTreeMap::from([("title".to_owned(), "Release Notes".to_owned())]);
    let prompt_res = client.get_prompt("draft_note", &args).await.unwrap();
    assert_eq!(prompt_res.messages.len(), 1);
    assert_eq!(prompt_res.messages[0].content.len(), 2);
    assert!(matches!(
        &prompt_res.messages[0].content[1],
        ContentBlock::ImageRef { media_type, .. } if media_type == "image/png"
    ));
}

type SseChunkSender = mpsc::Sender<Result<Vec<u8>, SdkError>>;

struct LegacyResourceBroker {
    stream_tx: Mutex<Option<SseChunkSender>>,
}

impl LegacyResourceBroker {
    fn new() -> Self {
        Self {
            stream_tx: Mutex::new(None),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for LegacyResourceBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        let tx = self.stream_tx.lock().unwrap().clone().unwrap();
        match method {
            "initialize" => {
                let frame = format!(
                    "event: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {
                                "resources": { "subscribe": true, "listChanged": true },
                                "prompts": { "listChanged": true }
                            },
                            "serverInfo": { "name": "legacy-res-mock", "version": "1.0.0" }
                        }
                    })
                );
                tx.send(Ok(frame.into_bytes())).await.unwrap();
            }
            "notifications/initialized" => {}
            "resources/subscribe" => {
                let uri = parsed["params"]["uri"].as_str().unwrap_or_default();
                let frames = format!(
                    "event: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/resources/updated",
                        "params": { "uri": uri }
                    }),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {}
                    })
                );
                tx.send(Ok(frames.into_bytes())).await.unwrap();
            }
            "prompts/list" => {
                let frame = format!(
                    "event: message\ndata: {}\n\n",
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "prompts": [{ "name": "hello", "arguments": [] }]
                        }
                    })
                );
                tx.send(Ok(frame.into_bytes())).await.unwrap();
            }
            other => panic!("unexpected legacy SSE method `{other}`"),
        }

        Ok(HttpBrokerResponse {
            status: 202,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url: req.url,
            redirect_count: 0,
        })
    }

    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let (tx, rx) = mpsc::channel(16);
        tx.send(Ok(b"event: endpoint\ndata: /rpc\n\n".to_vec()))
            .await
            .unwrap();
        *self.stream_tx.lock().unwrap() = Some(tx);

        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_owned(), "text/event-stream".to_owned());
        Ok(HttpBrokerStreamResponse {
            status: 200,
            headers,
            final_url: req.url,
            redirect_count: 0,
            chunks: rx,
        })
    }
}

#[tokio::test]
async fn legacy_sse_delivers_resource_updated_notifications_and_prompts_list() {
    let principal = make_http_principal("legacy-res", SessionId::new(203), "domain-legacy-res");
    let broker = Arc::new(LegacyResourceBroker::new());
    let client = Arc::new(
        LegacySseMcpClient::connect(
            principal,
            "https://mcp.example.test/sse",
            broker,
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .unwrap(),
    );

    let manager = McpManager::new(SessionId::new(203));
    let mut events = manager.subscribe_events();
    manager.register_server(client.clone()).await.unwrap();

    manager
        .subscribe_resource("legacy-res", "notes://inbox")
        .await
        .unwrap();

    let ev = tokio::time::timeout(Duration::from_millis(300), events.recv())
        .await
        .expect("must receive ResourceUpdated event")
        .unwrap();
    assert!(matches!(
        ev,
        McpManagerEvent::ResourceUpdated {
            server_id,
            uri,
            subscribed: true,
        } if server_id == "legacy-res" && uri == "notes://inbox"
    ));

    let prompts = manager.list_server_prompts("legacy-res").await.unwrap();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].name, "hello");
}

#[test]
fn mcp_uri_parsing_normalizes_safe_targets_and_refuses_traversal_and_injection() {
    let normalized = McpResourceUri::parse("mcp://repo/src/./client//protocol.rs").unwrap();
    assert_eq!(normalized.server_id(), "repo");
    assert_eq!(normalized.resource_uri(), "src/client/protocol.rs");
    assert_eq!(normalized.to_string(), "mcp://repo/src/client/protocol.rs");

    let nested_file =
        McpResourceUri::parse("mcp://files/file:///workspace/./docs//index.md").unwrap();
    assert_eq!(
        nested_file.resource_uri(),
        "file:///workspace/docs/index.md"
    );

    let attacks = [
        "mcp://repo/../../etc/passwd",
        "mcp://repo/a/b/../../../secret",
        "mcp://repo/file:///workspace/../etc/shadow",
        "mcp://repo/%2e%2e/etc/passwd",
        "mcp://repo/%252e%252e/etc/passwd",
        "mcp://repo/dir%2f..%2fsecret",
        "mcp://repo/path%00.txt",
        "mcp://repo/path%0d%0aX-Injected:evil",
        "mcp://repo/path\\..\\secret",
        "mcp://repo/path%5csecret",
        "mcp://repo/bidi\u{202E}file.txt",
        "mcp://user:secret@repo/file",
        "mcp://repo:443/file",
        "mcp://../file",
        "mcp://bad__id/file",
        "mcp://repo/javascript:alert(1)",
        "mcp://repo/data:text/html,<h1>x</h1>",
        "https://repo/file",
        "mcp://repo/",
        "mcp://repo/.",
    ];
    for attack in attacks {
        let err = McpResourceUri::parse(attack)
            .expect_err(&format!("malicious URI `{attack}` must fail closed"));
        assert!(matches!(err, McpError::InvalidDescriptor(_)));
    }

    let oversized = format!("mcp://repo/{}", "x".repeat(MAX_MCP_URI_BYTES));
    assert!(McpResourceUri::parse(&oversized).is_err());

    // Template specificity & traversal refusal on expanded values.
    let specific = match_uri_template("docs://api/v2/auth", "docs://api/v2/{slug}").unwrap();
    let generic = match_uri_template("docs://api/v2/auth", "docs://{section}/{slug}").unwrap();
    assert!(specific.literal_chars > generic.literal_chars);

    let good_vars = BTreeMap::from([("slug".to_owned(), "auth guide".to_owned())]);
    assert_eq!(
        expand_uri_template("docs://api/{slug}", &good_vars).unwrap(),
        "docs://api/auth%20guide"
    );
    let traversal_vars = BTreeMap::from([("slug".to_owned(), "../../etc/passwd".to_owned())]);
    assert!(expand_uri_template("docs://api/{slug}", &traversal_vars).is_err());
}

#[test]
fn prompt_argument_mapping_and_typed_validation_reject_invalid_inputs() {
    let prompt = McpPromptInfo {
        name: "analyze".to_owned(),
        title: None,
        description: None,
        arguments: vec![
            McpPromptArgument {
                name: "file".to_owned(),
                description: None,
                required: true,
            },
            McpPromptArgument {
                name: "strict".to_owned(),
                description: None,
                required: false,
            },
        ],
    };

    let mapped = map_prompt_arguments(&prompt.arguments, &["strict=true", "src/lib.rs"]);
    let validated = validate_prompt_arguments(&prompt, &mapped).unwrap();
    assert_eq!(validated["file"], "src/lib.rs");
    assert_eq!(validated["strict"], "true");

    let nul_arg = BTreeMap::from([("file".to_owned(), "src/\0evil.rs".to_owned())]);
    assert!(validate_prompt_arguments(&prompt, &nul_arg).is_err());

    let typed = BTreeMap::from([
        (
            "file".to_owned(),
            McpPromptArgValue::String("src/lib.rs".to_owned()),
        ),
        ("strict".to_owned(), McpPromptArgValue::Bool(true)),
    ]);
    let wire = validate_typed_prompt_arguments(&prompt, &typed).unwrap();
    assert_eq!(wire["strict"], "true");

    let inf = BTreeMap::from([
        (
            "file".to_owned(),
            McpPromptArgValue::String("src/lib.rs".to_owned()),
        ),
        ("strict".to_owned(), McpPromptArgValue::Float(f64::INFINITY)),
    ]);
    assert!(validate_typed_prompt_arguments(&prompt, &inf).is_err());
}

struct LaggingMockClient {
    principal: Arc<McpServerPrincipal>,
    info: McpServerInfo,
    caps: McpServerCapabilities,
    notifications: broadcast::Sender<McpServerNotification>,
    resource_fetches: AtomicUsize,
    prompt_fetches: AtomicUsize,
}

#[async_trait]
impl McpTransportClient for LaggingMockClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.info
    }

    fn server_capabilities(&self) -> McpServerCapabilities {
        self.caps.clone()
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn call_tool(&self, _name: &str, _arguments: Value) -> Result<McpCallResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn list_resources(&self) -> Result<Vec<McpResourceInfo>, McpError> {
        let count = self.resource_fetches.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(vec![McpResourceInfo {
            uri: format!("docs://v{count}"),
            name: format!("v{count}"),
            title: None,
            description: None,
            mime_type: None,
            size: None,
            annotations: None,
        }])
    }

    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn read_resource(&self, _uri: &str) -> Result<McpResourceReadResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        let count = self.prompt_fetches.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(vec![McpPromptInfo {
            name: format!("prompt_v{count}"),
            title: None,
            description: None,
            arguments: Vec::new(),
        }])
    }

    async fn get_prompt(
        &self,
        _name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        Some(self.notifications.subscribe())
    }
}

#[tokio::test]
async fn manager_invalidates_cached_resources_and_prompts_when_notifications_lag() {
    let session_id = SessionId::new(209);
    let principal = make_http_principal("lag-srv", session_id, "domain-lag");
    let (tx, _) = broadcast::channel(4);
    let client = Arc::new(LaggingMockClient {
        principal,
        info: McpServerInfo {
            name: "lag-mock".to_owned(),
            version: "1.0.0".to_owned(),
            protocol_version: "2025-03-26".to_owned(),
        },
        caps: McpServerCapabilities {
            tools: None,
            resources: Some(McpResourcesCapability {
                subscribe: false,
                list_changed: true,
            }),
            prompts: Some(McpPromptsCapability { list_changed: true }),
        },
        notifications: tx.clone(),
        resource_fetches: AtomicUsize::new(0),
        prompt_fetches: AtomicUsize::new(0),
    });

    let manager = McpManager::new(session_id);
    manager.register_server(client.clone()).await.unwrap();
    let mut manager_events = manager.subscribe_events();

    // Prime both resource and prompt caches.
    let initial_res = manager.list_server_resources("lag-srv").await.unwrap();
    let initial_prompts = manager.list_server_prompts("lag-srv").await.unwrap();
    assert_eq!(initial_res[0].uri, "docs://v1");
    assert_eq!(initial_prompts[0].name, "prompt_v1");

    // Overflow the bounded notification queue synchronously so the forwarder sees RecvError::Lagged,
    // followed by a sentinel notification proving the forwarder processed the lag invalidation.
    for idx in 0..MAX_NOTIFICATION_QUEUE {
        drop(tx.send(McpServerNotification::Other {
            method: format!("notifications/burst/{idx}"),
            params: json!({}),
        }));
    }
    drop(tx.send(McpServerNotification::Other {
        method: "notifications/sentinel/after_lag".to_owned(),
        params: json!({}),
    }));

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match manager_events.recv().await {
                Ok(McpManagerEvent::Other {
                    server_id, method, ..
                }) if server_id == "lag-srv" && method == "notifications/sentinel/after_lag" => {
                    break;
                }
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => {
                    panic!("manager event stream closed before sentinel arrived");
                }
            }
        }
    })
    .await
    .expect("timed out waiting for lag-invalidation sentinel notification");

    // Next reads must reload fresh snapshots from the server rather than serving stale caches.
    let reloaded_res = manager.list_server_resources("lag-srv").await.unwrap();
    let reloaded_prompts = manager.list_server_prompts("lag-srv").await.unwrap();
    assert_eq!(reloaded_res[0].uri, "docs://v2");
    assert_eq!(reloaded_prompts[0].name, "prompt_v2");
}

struct PausableMockClient {
    principal: Arc<McpServerPrincipal>,
    info: McpServerInfo,
    caps: McpServerCapabilities,
    notifications: broadcast::Sender<McpServerNotification>,
    label: String,
    resources_revision: AtomicU64,
    prompts_revision: AtomicU64,
    resource_fetches: AtomicUsize,
    prompt_fetches: AtomicUsize,
    pause_first_resource_entered: Option<Arc<Notify>>,
    pause_first_resource_release: Option<Arc<Notify>>,
    pause_first_prompt_entered: Option<Arc<Notify>>,
    pause_first_prompt_release: Option<Arc<Notify>>,
}

#[async_trait]
impl McpTransportClient for PausableMockClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.info
    }

    fn server_capabilities(&self) -> McpServerCapabilities {
        self.caps.clone()
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn call_tool(&self, _name: &str, _arguments: Value) -> Result<McpCallResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn list_resources(&self) -> Result<Vec<McpResourceInfo>, McpError> {
        let seq = self.resource_fetches.fetch_add(1, Ordering::SeqCst) + 1;
        if seq == 1 {
            if let (Some(entered), Some(release)) = (
                self.pause_first_resource_entered.as_ref(),
                self.pause_first_resource_release.as_ref(),
            ) {
                entered.notify_one();
                release.notified().await;
            }
        }
        Ok(vec![McpResourceInfo {
            uri: format!("docs://{}/res-v{seq}", self.label),
            name: format!("{}-res-v{seq}", self.label),
            title: None,
            description: None,
            mime_type: None,
            size: None,
            annotations: None,
        }])
    }

    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn read_resource(&self, _uri: &str) -> Result<McpResourceReadResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        let seq = self.prompt_fetches.fetch_add(1, Ordering::SeqCst) + 1;
        if seq == 1 {
            if let (Some(entered), Some(release)) = (
                self.pause_first_prompt_entered.as_ref(),
                self.pause_first_prompt_release.as_ref(),
            ) {
                entered.notify_one();
                release.notified().await;
            }
        }
        Ok(vec![McpPromptInfo {
            name: format!("{}_prompt_v{seq}", self.label),
            title: None,
            description: None,
            arguments: Vec::new(),
        }])
    }

    async fn get_prompt(
        &self,
        _name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    fn resources_list_revision(&self) -> u64 {
        self.resources_revision.load(Ordering::SeqCst)
    }

    fn prompts_list_revision(&self) -> u64 {
        self.prompts_revision.load(Ordering::SeqCst)
    }

    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        Some(self.notifications.subscribe())
    }
}

#[tokio::test]
async fn in_flight_refresh_does_not_overwrite_cache_after_list_changed_or_reregister() {
    let session_id = SessionId::new(211);
    let caps = McpServerCapabilities {
        tools: None,
        resources: Some(McpResourcesCapability {
            subscribe: false,
            list_changed: true,
        }),
        prompts: Some(McpPromptsCapability { list_changed: true }),
    };

    // Case A: list_changed bumps revision while refresh_resources and refresh_prompts are in flight.
    let res_entered = Arc::new(Notify::new());
    let res_release = Arc::new(Notify::new());
    let prompt_entered = Arc::new(Notify::new());
    let prompt_release = Arc::new(Notify::new());
    let (rev_tx, _) = broadcast::channel(16);
    let rev_client = Arc::new(PausableMockClient {
        principal: make_http_principal("race-srv", session_id, "domain-race"),
        info: McpServerInfo {
            name: "race-mock".to_owned(),
            version: "1.0.0".to_owned(),
            protocol_version: "2025-03-26".to_owned(),
        },
        caps: caps.clone(),
        notifications: rev_tx.clone(),
        label: "rev".to_owned(),
        resources_revision: AtomicU64::new(0),
        prompts_revision: AtomicU64::new(0),
        resource_fetches: AtomicUsize::new(0),
        prompt_fetches: AtomicUsize::new(0),
        pause_first_resource_entered: Some(Arc::clone(&res_entered)),
        pause_first_resource_release: Some(Arc::clone(&res_release)),
        pause_first_prompt_entered: Some(Arc::clone(&prompt_entered)),
        pause_first_prompt_release: Some(Arc::clone(&prompt_release)),
    });

    let manager = Arc::new(McpManager::new(session_id));
    manager.register_server(rev_client.clone()).await.unwrap();

    // Start in-flight resources refresh and race a resources/list_changed revision bump.
    let res_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.refresh_resources("race-srv").await.unwrap() })
    };
    res_entered.notified().await;
    rev_client.resources_revision.fetch_add(1, Ordering::SeqCst);
    drop(rev_tx.send(McpServerNotification::ResourcesListChanged { revision: 1 }));
    res_release.notify_one();
    let stale_res = res_task.await.unwrap();
    assert_eq!(stale_res.resources[0].uri, "docs://rev/res-v1");

    // Cache must NOT have been populated with stale v1; next read must fetch fresh v2.
    let fresh_res = manager.list_server_resources("race-srv").await.unwrap();
    assert_eq!(fresh_res[0].uri, "docs://rev/res-v2");

    // Start in-flight prompts refresh and race a prompts/list_changed revision bump.
    let prompt_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.refresh_prompts("race-srv").await.unwrap() })
    };
    prompt_entered.notified().await;
    rev_client.prompts_revision.fetch_add(1, Ordering::SeqCst);
    drop(rev_tx.send(McpServerNotification::PromptsListChanged { revision: 1 }));
    prompt_release.notify_one();
    let stale_prompts = prompt_task.await.unwrap();
    assert_eq!(stale_prompts[0].name, "rev_prompt_v1");

    // Cache must NOT have been populated with stale v1; next read must fetch fresh v2.
    let fresh_prompts = manager.list_server_prompts("race-srv").await.unwrap();
    assert_eq!(fresh_prompts[0].name, "rev_prompt_v2");

    // Case B: register_server replaces the client while old refresh_resources & refresh_prompts are in flight.
    let old_res_entered = Arc::new(Notify::new());
    let old_res_release = Arc::new(Notify::new());
    let old_prompt_entered = Arc::new(Notify::new());
    let old_prompt_release = Arc::new(Notify::new());
    let (old_tx, _) = broadcast::channel(16);
    let old_client = Arc::new(PausableMockClient {
        principal: make_http_principal("swap-srv", session_id, "domain-swap"),
        info: McpServerInfo {
            name: "old-mock".to_owned(),
            version: "1.0.0".to_owned(),
            protocol_version: "2025-03-26".to_owned(),
        },
        caps: caps.clone(),
        notifications: old_tx,
        label: "old".to_owned(),
        resources_revision: AtomicU64::new(0),
        prompts_revision: AtomicU64::new(0),
        resource_fetches: AtomicUsize::new(0),
        prompt_fetches: AtomicUsize::new(0),
        pause_first_resource_entered: Some(Arc::clone(&old_res_entered)),
        pause_first_resource_release: Some(Arc::clone(&old_res_release)),
        pause_first_prompt_entered: Some(Arc::clone(&old_prompt_entered)),
        pause_first_prompt_release: Some(Arc::clone(&old_prompt_release)),
    });
    let (new_tx, _) = broadcast::channel(16);
    let new_client = Arc::new(PausableMockClient {
        principal: make_http_principal("swap-srv", session_id, "domain-swap"),
        info: McpServerInfo {
            name: "new-mock".to_owned(),
            version: "2.0.0".to_owned(),
            protocol_version: "2025-03-26".to_owned(),
        },
        caps,
        notifications: new_tx,
        label: "new".to_owned(),
        resources_revision: AtomicU64::new(0),
        prompts_revision: AtomicU64::new(0),
        resource_fetches: AtomicUsize::new(0),
        prompt_fetches: AtomicUsize::new(0),
        pause_first_resource_entered: None,
        pause_first_resource_release: None,
        pause_first_prompt_entered: None,
        pause_first_prompt_release: None,
    });

    manager.register_server(old_client).await.unwrap();
    let old_res_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.refresh_resources("swap-srv").await.unwrap() })
    };
    let old_prompt_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.refresh_prompts("swap-srv").await.unwrap() })
    };
    old_res_entered.notified().await;
    old_prompt_entered.notified().await;

    // Replace server entry with `new_client` before the old client's RPCs finish.
    manager.register_server(new_client).await.unwrap();
    old_res_release.notify_one();
    old_prompt_release.notify_one();
    let _ = old_res_task.await.unwrap();
    let _ = old_prompt_task.await.unwrap();

    // Subsequent reads must serve `new_client`'s snapshots, never `old_client`'s stale data.
    let swapped_res = manager.list_server_resources("swap-srv").await.unwrap();
    let swapped_prompts = manager.list_server_prompts("swap-srv").await.unwrap();
    assert_eq!(swapped_res[0].uri, "docs://new/res-v1");
    assert_eq!(swapped_prompts[0].name, "new_prompt_v1");
}

struct ExcessItemBroker;

#[async_trait]
impl HttpCredentialBroker for ExcessItemBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();
        let body = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "resources": {}, "prompts": {} },
                    "serverInfo": { "name": "excess-mock", "version": "1.0.0" }
                }
            }),
            "notifications/initialized" => json!({}),
            "resources/read" => {
                let items: Vec<Value> = (0..=MAX_RESOURCE_CONTENT_ITEMS)
                    .map(|idx| json!({ "uri": format!("docs://{idx}"), "text": "x" }))
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "contents": items }
                })
            }
            "prompts/get" => {
                let messages: Vec<Value> = (0..=MAX_PROMPT_MESSAGES)
                    .map(|_| json!({ "role": "user", "content": { "type": "text", "text": "x" } }))
                    .collect();
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "messages": messages }
                })
            }
            other => panic!("unexpected method `{other}`"),
        };
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
            final_url: req.url,
            redirect_count: 0,
        })
    }
}

#[tokio::test]
async fn item_and_message_count_limits_report_too_many_items_not_bytes() {
    let principal = make_http_principal("excess-srv", SessionId::new(210), "domain-excess");
    let client = StreamableHttpMcpClient::connect(
        principal,
        "https://mcp.example.test/rpc",
        Arc::new(ExcessItemBroker),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default(),
    )
    .await
    .unwrap();

    let res_err = client.read_resource("docs://many").await.unwrap_err();
    assert!(matches!(
        &res_err,
        McpError::TooManyItems {
            max_items,
            actual_items,
            ..
        } if *max_items == MAX_RESOURCE_CONTENT_ITEMS && *actual_items == MAX_RESOURCE_CONTENT_ITEMS + 1
    ));
    assert!(res_err.to_string().contains("items"));
    assert!(!res_err.to_string().contains("bytes"));

    let prompt_err = client
        .get_prompt("many_msgs", &BTreeMap::new())
        .await
        .unwrap_err();
    assert!(matches!(
        &prompt_err,
        McpError::TooManyItems {
            max_items,
            actual_items,
            ..
        } if *max_items == MAX_PROMPT_MESSAGES && *actual_items == MAX_PROMPT_MESSAGES + 1
    ));
    assert!(prompt_err.to_string().contains("items"));
    assert!(!prompt_err.to_string().contains("bytes"));
}

struct SubscriptionRaceMockClient {
    principal: Arc<McpServerPrincipal>,
    info: McpServerInfo,
    caps: McpServerCapabilities,
    notifications: broadcast::Sender<McpServerNotification>,
    subscribe_calls: AtomicUsize,
    unsubscribe_calls: AtomicUsize,
    first_subscribe_entered: Option<Arc<Notify>>,
    first_subscribe_release: Option<Arc<Notify>>,
    first_subscribe_result: Mutex<Option<Result<(), McpError>>>,
    first_unsubscribe_entered: Option<Arc<Notify>>,
    first_unsubscribe_release: Option<Arc<Notify>>,
}

#[async_trait]
impl McpTransportClient for SubscriptionRaceMockClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.info
    }

    fn server_capabilities(&self) -> McpServerCapabilities {
        self.caps.clone()
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn call_tool(&self, _name: &str, _arguments: Value) -> Result<McpCallResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn list_resources(&self) -> Result<Vec<McpResourceInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn list_resource_templates(&self) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn read_resource(&self, _uri: &str) -> Result<McpResourceReadResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    async fn subscribe_resource(&self, _uri: &str) -> Result<(), McpError> {
        let seq = self.subscribe_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if seq == 1 {
            if let (Some(entered), Some(release)) = (
                self.first_subscribe_entered.as_ref(),
                self.first_subscribe_release.as_ref(),
            ) {
                entered.notify_one();
                release.notified().await;
            }
            if let Some(outcome) = self.first_subscribe_result.lock().unwrap().take() {
                return outcome;
            }
        }
        Ok(())
    }

    async fn unsubscribe_resource(&self, _uri: &str) -> Result<(), McpError> {
        let seq = self.unsubscribe_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if seq == 1 {
            if let (Some(entered), Some(release)) = (
                self.first_unsubscribe_entered.as_ref(),
                self.first_unsubscribe_release.as_ref(),
            ) {
                entered.notify_one();
                release.notified().await;
            }
        }
        Ok(())
    }

    async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpError> {
        Ok(Vec::new())
    }

    async fn get_prompt(
        &self,
        _name: &str,
        _arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        Err(McpError::Protocol("unused".to_owned()))
    }

    fn subscribe_notifications(&self) -> Option<broadcast::Receiver<McpServerNotification>> {
        Some(self.notifications.subscribe())
    }
}

struct FirstSubscribeHook {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    result: Result<(), McpError>,
}

struct FirstUnsubscribeHook {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

struct SubscriptionMockHooks {
    first_subscribe: Option<FirstSubscribeHook>,
    first_unsubscribe: Option<FirstUnsubscribeHook>,
}

fn make_subscribable_mock_client(
    server_id: &str,
    session_id: SessionId,
    domain: &str,
    hooks: SubscriptionMockHooks,
) -> (
    Arc<SubscriptionRaceMockClient>,
    broadcast::Sender<McpServerNotification>,
) {
    let (tx, _) = broadcast::channel(16);
    let (first_subscribe_entered, first_subscribe_release, first_subscribe_result) =
        match hooks.first_subscribe {
            Some(hook) => (Some(hook.entered), Some(hook.release), Some(hook.result)),
            None => (None, None, None),
        };
    let (first_unsubscribe_entered, first_unsubscribe_release) = match hooks.first_unsubscribe {
        Some(hook) => (Some(hook.entered), Some(hook.release)),
        None => (None, None),
    };
    let client = Arc::new(SubscriptionRaceMockClient {
        principal: make_http_principal(server_id, session_id, domain),
        info: McpServerInfo {
            name: format!("{server_id}-mock"),
            version: "1.0.0".to_owned(),
            protocol_version: "2025-03-26".to_owned(),
        },
        caps: McpServerCapabilities {
            tools: None,
            resources: Some(McpResourcesCapability {
                subscribe: true,
                list_changed: true,
            }),
            prompts: None,
        },
        notifications: tx.clone(),
        subscribe_calls: AtomicUsize::new(0),
        unsubscribe_calls: AtomicUsize::new(0),
        first_subscribe_entered,
        first_subscribe_release,
        first_subscribe_result: Mutex::new(first_subscribe_result),
        first_unsubscribe_entered,
        first_unsubscribe_release,
    });
    (client, tx)
}

#[tokio::test]
async fn concurrent_failed_subscribe_resource_preserves_live_subscription() {
    let session_id = SessionId::new(212);
    let first_entered = Arc::new(Notify::new());
    let first_release = Arc::new(Notify::new());
    let (client, notif_tx) = make_subscribable_mock_client(
        "sub-race",
        session_id,
        "domain-sub-race",
        SubscriptionMockHooks {
            first_subscribe: Some(FirstSubscribeHook {
                entered: Arc::clone(&first_entered),
                release: Arc::clone(&first_release),
                result: Err(McpError::Protocol(
                    "transient subscribe RPC failure".to_owned(),
                )),
            }),
            first_unsubscribe: None,
        },
    );

    let manager = Arc::new(McpManager::new(session_id));
    manager.register_server(client).await.unwrap();
    let mut events = manager.subscribe_events();

    // Task 1 registers in-flight state and stalls in RPC before eventually failing.
    let task_one = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.subscribe_resource("sub-race", "file:///alpha").await })
    };
    first_entered.notified().await;

    // Concurrent Task 2 succeeds for the same URI while Task 1 is still stalled.
    manager
        .subscribe_resource("sub-race", "file:///alpha")
        .await
        .unwrap();
    assert_eq!(
        manager.subscribed_resources("sub-race").await,
        vec!["file:///alpha"]
    );

    // Release Task 1 to fail: it must NOT drop Task 2's confirmed subscription.
    first_release.notify_one();
    let err = task_one.await.unwrap().unwrap_err();
    assert!(matches!(err, McpError::Protocol(_)));
    assert_eq!(
        manager.subscribed_resources("sub-race").await,
        vec!["file:///alpha"],
        "failing concurrent subscribe_resource must not roll back a confirmed peer subscription"
    );

    // Subsequent ResourceUpdated notification must still report `subscribed == true`.
    drop(notif_tx.send(McpServerNotification::ResourceUpdated {
        uri: "file:///alpha".to_owned(),
    }));
    let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .expect("timed out waiting for ResourceUpdated event")
        .unwrap();
    assert_eq!(
        event,
        McpManagerEvent::ResourceUpdated {
            server_id: "sub-race".to_owned(),
            uri: "file:///alpha".to_owned(),
            subscribed: true,
        }
    );
}

#[tokio::test]
async fn pre_reconnect_subscribe_and_concurrent_unsubscribe_preserve_active_subscriptions() {
    let session_id = SessionId::new(213);
    let manager = Arc::new(McpManager::new(session_id));

    // Case A: Pre-reconnect failing subscribe on old client must not remove post-reconnect
    // subscription on new client.
    let old_err_entered = Arc::new(Notify::new());
    let old_err_release = Arc::new(Notify::new());
    let (old_client, _) = make_subscribable_mock_client(
        "recon-srv",
        session_id,
        "domain-recon",
        SubscriptionMockHooks {
            first_subscribe: Some(FirstSubscribeHook {
                entered: Arc::clone(&old_err_entered),
                release: Arc::clone(&old_err_release),
                result: Err(McpError::TransportClosed(
                    "old transport dropped".to_owned(),
                )),
            }),
            first_unsubscribe: None,
        },
    );
    let (new_client, _) = make_subscribable_mock_client(
        "recon-srv",
        session_id,
        "domain-recon",
        SubscriptionMockHooks {
            first_subscribe: None,
            first_unsubscribe: None,
        },
    );

    manager.register_server(old_client).await.unwrap();
    let stale_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.subscribe_resource("recon-srv", "file:///doc").await })
    };
    old_err_entered.notified().await;

    // Replace server with reconnected client and establish a fresh subscription.
    manager.register_server(new_client).await.unwrap();
    manager
        .subscribe_resource("recon-srv", "file:///doc")
        .await
        .unwrap();

    // Old client's delayed failure must leave the reconnected client's subscription intact.
    old_err_release.notify_one();
    assert!(stale_task.await.unwrap().is_err());
    assert_eq!(
        manager.subscribed_resources("recon-srv").await,
        vec!["file:///doc"],
        "pre-reconnect subscribe error must not remove a post-reconnect subscription"
    );

    // Case B: Concurrent unsubscribe must not be resurrected by a stalled subscribe completing
    // late, and a newer subscribe completing after an in-flight unsubscribe started must survive.
    let sub_entered = Arc::new(Notify::new());
    let sub_release = Arc::new(Notify::new());
    let unsub_entered = Arc::new(Notify::new());
    let unsub_release = Arc::new(Notify::new());
    let (race_client, _) = make_subscribable_mock_client(
        "unsub-srv",
        session_id,
        "domain-unsub",
        SubscriptionMockHooks {
            first_subscribe: Some(FirstSubscribeHook {
                entered: Arc::clone(&sub_entered),
                release: Arc::clone(&sub_release),
                result: Ok(()),
            }),
            first_unsubscribe: Some(FirstUnsubscribeHook {
                entered: Arc::clone(&unsub_entered),
                release: Arc::clone(&unsub_release),
            }),
        },
    );
    manager.register_server(race_client).await.unwrap();

    // Start subscribe (paused) -> complete unsubscribe while subscribe is still in flight.
    let stalled_sub = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.subscribe_resource("unsub-srv", "file:///temp").await })
    };
    sub_entered.notified().await;

    let unsub_task = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move { mgr.unsubscribe_resource("unsub-srv", "file:///temp").await })
    };
    unsub_entered.notified().await;
    unsub_release.notify_one();
    unsub_task.await.unwrap().unwrap();
    assert_eq!(
        manager.subscribed_resources("unsub-srv").await,
        Vec::<String>::new()
    );

    // Now release the stale subscribe: it must NOT resurrect the unsubscribed URI.
    sub_release.notify_one();
    stalled_sub.await.unwrap().unwrap();
    assert_eq!(
        manager.subscribed_resources("unsub-srv").await,
        Vec::<String>::new(),
        "stalled pre-unsubscribe subscribe_resource must not resurrect an unsubscribed URI"
    );

    // Reverse race: confirmed subscription -> slow unsubscribe starts -> fresh subscribe succeeds
    // -> slow unsubscribe finishes and must NOT clobber the newer confirmed subscription.
    let rev_unsub_entered = Arc::new(Notify::new());
    let rev_unsub_release = Arc::new(Notify::new());
    let (rev_client, _) = make_subscribable_mock_client(
        "rev-unsub-srv",
        session_id,
        "domain-rev-unsub",
        SubscriptionMockHooks {
            first_subscribe: None,
            first_unsubscribe: Some(FirstUnsubscribeHook {
                entered: Arc::clone(&rev_unsub_entered),
                release: Arc::clone(&rev_unsub_release),
            }),
        },
    );
    manager.register_server(rev_client).await.unwrap();
    manager
        .subscribe_resource("rev-unsub-srv", "file:///keep")
        .await
        .unwrap();

    let slow_unsub = {
        let mgr = Arc::clone(&manager);
        tokio::spawn(async move {
            mgr.unsubscribe_resource("rev-unsub-srv", "file:///keep")
                .await
        })
    };
    rev_unsub_entered.notified().await;

    manager
        .subscribe_resource("rev-unsub-srv", "file:///keep")
        .await
        .unwrap();

    rev_unsub_release.notify_one();
    slow_unsub.await.unwrap().unwrap();
    assert_eq!(
        manager.subscribed_resources("rev-unsub-srv").await,
        vec!["file:///keep"],
        "stale unsubscribe_resource must not drop a newer confirmed subscription"
    );
}
