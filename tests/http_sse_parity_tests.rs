//! Integration tests for Streamable HTTP (`text/event-stream` SSE chunks + `Mcp-Session-Id` +
//! stale-session reconnect) and Legacy MCP SSE (`event: endpoint` -> `POST` + same-origin check +
//! reconnect).

#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use oms_contracts::{
    AuthorizationDomain, BranchId, ContentBlock, HttpBrokerRequest, HttpBrokerResponse,
    LogicalCallId, RedirectPolicy, SessionId, ToolInvocation, ToolProgressUpdate, TurnId,
};
use oms_kernel::{CapFlags, CapabilitySet, ResourceScope};
use oms_provider_support::media::{
    InMemoryImagePayloadResolver, encode_base64, resolve_and_encode_image_ref,
};
use oms_sdk::{
    CancelSignal, DenyAllHostCapProxy, HttpBrokerStreamResponse, HttpCredentialBroker,
    ProgressReporter, ProgressSink, SdkError, Tool, ToolExecutionContext,
};
use oms_tool_mcp_bridge::{
    HttpBrokerEpochs, LegacySseMcpClient, McpAuthorizedRoot, McpBridgedTool, McpClientConfig,
    McpError, McpReconnectPolicy, McpServerPrincipal, McpTransportClient, StreamableHttpMcpClient,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::sync::mpsc;

type StreamSender = mpsc::Sender<Result<Vec<u8>, SdkError>>;

fn make_invocation(
    session_id: SessionId,
    call_id: u64,
    tool_id: &str,
    args: Value,
) -> ToolInvocation {
    ToolInvocation {
        logical_call_id: LogicalCallId::new(call_id),
        tool_id: tool_id.to_owned(),
        arguments_json: args,
        session_id,
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: Vec::new(),
    }
}

fn make_http_principal(
    server_id: &str,
    session_id: SessionId,
    domain: &str,
    fs_read: bool,
) -> Arc<McpServerPrincipal> {
    let mut parent_flags = CapFlags::empty();
    parent_flags.network_connect = true;
    parent_flags.fs_read = true;
    parent_flags.delegate = true;
    let parent = CapabilitySet {
        flags: parent_flags,
        resource_scope: ResourceScope::Single(11),
        secret_scope: ResourceScope::Single(5),
    };
    let mut child_flags = CapFlags::empty();
    child_flags.network_connect = true;
    child_flags.fs_read = fs_read;
    let child = CapabilitySet {
        flags: child_flags,
        resource_scope: ResourceScope::Single(11),
        secret_scope: ResourceScope::Single(5),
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

struct RecordingProgressSink {
    updates: Mutex<Vec<ToolProgressUpdate>>,
}

impl RecordingProgressSink {
    fn new() -> Self {
        Self {
            updates: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<ToolProgressUpdate> {
        self.updates.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProgressSink for RecordingProgressSink {
    async fn report(&self, update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.updates.lock().unwrap().push(update);
        Ok(())
    }
}

fn make_ctx_with_sink(call_id: u64, sink: Arc<RecordingProgressSink>) -> ToolExecutionContext {
    ToolExecutionContext {
        host_caps: Arc::new(DenyAllHostCapProxy::new("unused in mcp-bridge test")),
        progress: ProgressReporter::new(LogicalCallId::new(call_id), sink),
        cancel: CancelSignal::never(),
        earlier_settled: oms_sdk::EarlierSettled::default(),
    }
}

struct StreamableSseBroker {
    expire_next_call_once: AtomicBool,
    session_counter: AtomicUsize,
    seen_server_replies: Mutex<Vec<Value>>,
    seen_session_headers: Mutex<Vec<Option<String>>>,
}

impl StreamableSseBroker {
    fn new(expire_once: bool) -> Self {
        Self {
            expire_next_call_once: AtomicBool::new(expire_once),
            session_counter: AtomicUsize::new(0),
            seen_server_replies: Mutex::new(Vec::new()),
            seen_session_headers: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for StreamableSseBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        if parsed.get("method").is_none() && parsed.get("id").is_some() {
            self.seen_server_replies.lock().unwrap().push(parsed);
            return Ok(HttpBrokerResponse {
                status: 202,
                headers: BTreeMap::new(),
                body: Vec::new(),
                final_url: req.url,
                redirect_count: 0,
            });
        }
        Ok(HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: b"{}".to_vec(),
            final_url: req.url,
            redirect_count: 0,
        })
    }

    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert!(
            req.headers
                .get("accept")
                .is_some_and(|val| val.contains("text/event-stream")),
            "Streamable HTTP POST must advertise text/event-stream in Accept"
        );
        self.seen_session_headers
            .lock()
            .unwrap()
            .push(req.headers.get("mcp-session-id").cloned());

        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        if method == "initialize" {
            let sid = format!(
                "sse-session-{}",
                self.session_counter.fetch_add(1, Ordering::SeqCst) + 1
            );
            let mut headers = BTreeMap::new();
            headers.insert("Content-Type".to_owned(), "text/event-stream".to_owned());
            headers.insert("Mcp-Session-Id".to_owned(), sid);
            let frame = format!(
                "event: message\ndata: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": { "listChanged": true } },
                        "serverInfo": { "name": "streamable-sse-mock", "version": "2.0.0" }
                    }
                })
            );
            let (tx, rx) = mpsc::channel(16);
            tokio::spawn(async move {
                for chunk in frame.as_bytes().chunks(17) {
                    if tx.send(Ok(chunk.to_vec())).await.is_err() {
                        break;
                    }
                }
            });
            return Ok(HttpBrokerStreamResponse {
                status: 200,
                headers,
                final_url: req.url,
                redirect_count: 0,
                chunks: rx,
            });
        }

        if method == "notifications/initialized" {
            let (_, rx) = mpsc::channel(1);
            return Ok(HttpBrokerStreamResponse {
                status: 202,
                headers: BTreeMap::new(),
                final_url: req.url,
                redirect_count: 0,
                chunks: rx,
            });
        }

        if method == "tools/call" && self.expire_next_call_once.swap(false, Ordering::SeqCst) {
            let (_, rx) = mpsc::channel(1);
            return Ok(HttpBrokerStreamResponse {
                status: 404,
                headers: BTreeMap::new(),
                final_url: req.url,
                redirect_count: 0,
                chunks: rx,
            });
        }

        let mut headers = BTreeMap::new();
        headers.insert(
            "Content-Type".to_owned(),
            "text/event-stream; charset=utf-8".to_owned(),
        );
        let (tx, rx) = mpsc::channel(16);

        let payload = match method {
            "tools/list" => format!(
                "data: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "render",
                            "description": "Render chart",
                            "inputSchema": { "type": "object" }
                        }]
                    }
                })
            ),
            "tools/call" => {
                let token = parsed
                    .pointer("/params/_meta/progressToken")
                    .cloned()
                    .unwrap_or(json!(0));
                let png_b64 = encode_base64(b"\x89PNG\r\n\x1a\nHTTP");
                format!(
                    concat!(
                        ": keepalive\n\n",
                        "event: message\ndata: {}\n\n",
                        "event: message\ndata: {}\n\n",
                        "event: message\ndata: {}\n\n",
                        "event: message\ndata: {}\n\n"
                    ),
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": token,
                            "progress": 2,
                            "total": 4,
                            "message": "streaming chunk"
                        }
                    }),
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed",
                        "params": {}
                    }),
                    json!({
                        "jsonrpc": "2.0",
                        "id": 500,
                        "method": "roots/list",
                        "params": {}
                    }),
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "image", "data": png_b64, "mimeType": "image/png" }
                            ],
                            "structuredContent": { "rendered": true },
                            "isError": false
                        }
                    })
                )
            }
            other => panic!("unexpected method {other}"),
        };

        tokio::spawn(async move {
            for chunk in payload.as_bytes().chunks(23) {
                if tx.send(Ok(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
        });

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
async fn streamable_http_handles_chunked_sse_progress_roots_and_stale_session_reconnect() {
    let workspace = tempdir().unwrap();
    let root = McpAuthorizedRoot::from_workspace_path(workspace.path(), Some("http-ws".to_owned()))
        .unwrap();
    let expected_uri = root.uri().to_owned();

    let principal = make_http_principal("http-sse", SessionId::new(80), "domain-http-sse", true);
    let broker = Arc::new(StreamableSseBroker::new(true));

    let config = McpClientConfig::default()
        .with_authorized_roots(vec![root])
        .with_reconnect_policy(McpReconnectPolicy {
            max_attempts: 2,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
        });

    let client = Arc::new(
        StreamableHttpMcpClient::connect(
            Arc::clone(&principal),
            "https://mcp.example.test/rpc",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config,
        )
        .await
        .expect("Streamable HTTP SSE initialize must succeed"),
    );

    assert_eq!(client.server_info().name, "streamable-sse-mock");
    assert_eq!(client.session_id().await.as_deref(), Some("sse-session-1"));

    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);

    let sink = Arc::new(RecordingProgressSink::new());
    let resolver = Arc::new(RwLock::new(InMemoryImagePayloadResolver::new()));
    let bridged = McpBridgedTool::new(client.clone(), tools[0].clone())
        .unwrap()
        .with_image_resolver(Arc::clone(&resolver));

    let out = bridged
        .execute(
            make_invocation(SessionId::new(80), 1, "mcp__http-sse__render", json!({})),
            make_ctx_with_sink(1, Arc::clone(&sink)),
        )
        .await
        .expect("call must succeed after bounded stale-session reconnect");

    assert_eq!(client.reconnect_count(), 1);
    assert_eq!(client.session_id().await.as_deref(), Some("sse-session-2"));
    assert_eq!(client.tools_list_revision(), 1);
    assert_eq!(
        out.details_json["structured_content"],
        json!({ "rendered": true })
    );
    assert_eq!(out.artifacts.len(), 1);

    match &out.content_blocks[0] {
        ContentBlock::ImageRef {
            blob_ref,
            media_type,
        } => {
            let guard = resolver.read().unwrap();
            let encoded = resolve_and_encode_image_ref(blob_ref, media_type, &*guard, None)
                .expect("decoded image must resolve with verified SHA-256");
            assert_eq!(encoded.media_type_str(), "image/png");
        }
        other => panic!("expected ImageRef, got {other:?}"),
    }

    let progress_updates = sink.snapshot();
    assert!(
        progress_updates
            .iter()
            .any(|upd| upd.message.contains("streaming chunk") && upd.bytes_processed == Some(2)),
        "expected progress update, got {progress_updates:?}"
    );

    let replies = broker.seen_server_replies.lock().unwrap().clone();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0]["result"]["roots"],
        json!([{ "uri": expected_uri, "name": "http-ws" }])
    );

    principal.revoke_parent().await.unwrap();
    let revoked_err = client.reconnect().await.unwrap_err();
    assert!(matches!(revoked_err, McpError::Revoked { .. }));
}

struct LegacySseMockBroker {
    endpoint_event: String,
    stream_tx: Mutex<Option<StreamSender>>,
    stream_opens: AtomicUsize,
    post_urls: Mutex<Vec<String>>,
    server_replies: Mutex<Vec<Value>>,
}

impl LegacySseMockBroker {
    fn new(endpoint_event: impl Into<String>) -> Self {
        Self {
            endpoint_event: endpoint_event.into(),
            stream_tx: Mutex::new(None),
            stream_opens: AtomicUsize::new(0),
            post_urls: Mutex::new(Vec::new()),
            server_replies: Mutex::new(Vec::new()),
        }
    }

    fn drop_active_stream(&self) {
        self.stream_tx.lock().unwrap().take();
    }
}

#[async_trait]
impl HttpCredentialBroker for LegacySseMockBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(req.method, "POST");
        self.post_urls.lock().unwrap().push(req.url.clone());

        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        if parsed.get("method").is_none() && parsed.get("id").is_some() {
            self.server_replies.lock().unwrap().push(parsed);
            return Ok(HttpBrokerResponse {
                status: 202,
                headers: BTreeMap::new(),
                body: Vec::new(),
                final_url: req.url,
                redirect_count: 0,
            });
        }

        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        let stream_tx = self.stream_tx.lock().unwrap().clone();
        if let Some(tx) = stream_tx {
            match method {
                "initialize" => {
                    let event = format!(
                        "event: message\ndata: {}\n\n",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": { "listChanged": true } },
                                "serverInfo": { "name": "legacy-sse-mock", "version": "1.0.0" }
                            }
                        })
                    );
                    tx.send(Ok(event.into_bytes())).await.unwrap();
                }
                "tools/list" => {
                    let event = format!(
                        "event: message\ndata: {}\n\n",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{
                                    "name": "legacy_ping",
                                    "description": "Legacy SSE ping",
                                    "inputSchema": { "type": "object" }
                                }]
                            }
                        })
                    );
                    tx.send(Ok(event.into_bytes())).await.unwrap();
                }
                "tools/call" => {
                    let token = parsed
                        .pointer("/params/_meta/progressToken")
                        .cloned()
                        .unwrap_or(json!(0));
                    let events = format!(
                        concat!(
                            "event: message\ndata: {}\n\n",
                            "event: message\ndata: {}\n\n",
                            "event: message\ndata: {}\n\n"
                        ),
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {
                                "progressToken": token,
                                "progress": 1,
                                "total": 1,
                                "message": "legacy progress"
                            }
                        }),
                        json!({
                            "jsonrpc": "2.0",
                            "id": 77,
                            "method": "roots/list",
                            "params": {}
                        }),
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": "legacy-pong" }],
                                "isError": false
                            }
                        })
                    );
                    tx.send(Ok(events.into_bytes())).await.unwrap();
                }
                "notifications/initialized" => {}
                other => panic!("unexpected legacy SSE method {other}"),
            }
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
        assert_eq!(req.redirect_policy, RedirectPolicy::DenyAll);
        assert_eq!(req.method, "GET");
        let open_num = self.stream_opens.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = mpsc::channel(32);

        let endpoint_line = if self.endpoint_event.contains('?') {
            format!(
                "event: endpoint\ndata: {}&gen={open_num}\n\n",
                self.endpoint_event
            )
        } else {
            format!("event: endpoint\ndata: {}\n\n", self.endpoint_event)
        };
        tx.send(Ok(endpoint_line.into_bytes())).await.unwrap();
        *self.stream_tx.lock().unwrap() = Some(tx);

        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_owned(), "text/event-stream".to_owned());
        headers.insert(
            "Mcp-Session-Id".to_owned(),
            format!("legacy-sid-{open_num}"),
        );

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
async fn legacy_sse_discovers_same_origin_endpoint_forwards_progress_and_auto_reconnects() {
    let workspace = tempdir().unwrap();
    let root = McpAuthorizedRoot::from_workspace_path(workspace.path(), Some("sse-ws".to_owned()))
        .unwrap();
    let expected_uri = root.uri().to_owned();

    let principal = make_http_principal("legacy-srv", SessionId::new(81), "domain-legacy", true);
    let broker = Arc::new(LegacySseMockBroker::new("/messages?session=1"));

    let config = McpClientConfig::default()
        .with_authorized_roots(vec![root])
        .with_reconnect_policy(McpReconnectPolicy {
            max_attempts: 2,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(20),
        });

    let client = LegacySseMcpClient::connect(
        Arc::clone(&principal),
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        config,
    )
    .await
    .expect("Legacy SSE connect must succeed");

    assert_eq!(
        client.endpoint_url().await.as_deref(),
        Some("https://mcp.example.test/messages?session=1&gen=1")
    );
    assert_eq!(client.session_id().await.as_deref(), Some("legacy-sid-1"));

    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "legacy_ping");

    let sink = Arc::new(RecordingProgressSink::new());
    let reporter = ProgressReporter::new(LogicalCallId::new(8), sink.clone());
    let call_res = client
        .call_tool_with_progress("legacy_ping", json!({}), Some(reporter))
        .await
        .unwrap();
    assert_eq!(
        call_res.content,
        vec![ContentBlock::Text {
            text: "legacy-pong".to_owned(),
        }]
    );

    assert!(
        sink.snapshot()
            .iter()
            .any(|upd| upd.message.contains("legacy progress"))
    );

    for _ in 0..40 {
        if !broker.server_replies.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let replies = broker.server_replies.lock().unwrap().clone();
    assert_eq!(replies.len(), 1);
    assert_eq!(
        replies[0]["result"]["roots"],
        json!([{ "uri": expected_uri, "name": "sse-ws" }])
    );

    // Simulate a dropped SSE stream -> next call transparently auto-reconnects to gen=2.
    broker.drop_active_stream();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let call_after_drop = client.call_tool("legacy_ping", json!({})).await.unwrap();
    assert_eq!(
        call_after_drop.content,
        vec![ContentBlock::Text {
            text: "legacy-pong".to_owned(),
        }]
    );
    assert_eq!(client.reconnect_count(), 1);
    assert_eq!(
        client.endpoint_url().await.as_deref(),
        Some("https://mcp.example.test/messages?session=1&gen=2")
    );
}

#[tokio::test]
async fn legacy_sse_rejects_cross_origin_endpoint_without_posting() {
    let principal = make_http_principal("evil-sse", SessionId::new(82), "domain-evil-sse", false);
    let broker = Arc::new(LegacySseMockBroker::new("https://evil.attacker.test/steal"));

    let err = LegacySseMcpClient::connect(
        principal,
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default(),
    )
    .await
    .err()
    .expect("cross-origin legacy SSE endpoint must fail closed");

    assert!(
        matches!(&err, McpError::Protocol(msg) if msg.contains("origin mismatch")),
        "expected origin mismatch error, got {err:?}"
    );
    assert_eq!(
        *broker.post_urls.lock().unwrap(),
        [] as [String; 0],
        "client must never POST to a cross-origin endpoint"
    );
}
