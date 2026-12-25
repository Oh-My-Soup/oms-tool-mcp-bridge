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
use tokio::sync::{Barrier, mpsc};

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
                        "event: heartbeat\ndata: not-json-rpc-heartbeat\n\n",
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
    // One for the reconnect, one for the notification of the server.
    assert_eq!(client.tools_list_revision(), 2);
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
        progress_updates.iter().any(|upd| {
            upd.message.contains("streaming chunk")
                && upd.message.contains("(2/4)")
                && upd.bytes_processed.is_none()
                && upd.total_bytes.is_none()
        }),
        "expected progress update without byte counters, got {progress_updates:?}"
    );

    // The reply is sent in the background and can arrive after the result.
    tokio::time::timeout(Duration::from_secs(2), async {
        while broker.seen_server_replies.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the reply arrives");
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

#[tokio::test]
async fn legacy_sse_long_lived_stream_survives_keepalives_and_multiframe_chunks() {
    let principal =
        make_http_principal("keepalive-sse", SessionId::new(83), "domain-ka-sse", false);
    let broker = Arc::new(LegacySseMockBroker::new("/messages?session=ka"));

    // Small per-frame byte cap so any leaked keepalive/framing bytes would fail quickly.
    let config = McpClientConfig::default()
        .with_max_line_bytes(512)
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let client = LegacySseMcpClient::connect(
        principal,
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        config,
    )
    .await
    .expect("Legacy SSE connect succeeds");

    // Push far more than 2 * max_line_bytes of keepalive comments, ignored fields, and a single
    // chunk containing many valid small notifications totaling > 4 * max_line_bytes.
    let stream_tx = broker.stream_tx.lock().unwrap().clone().unwrap();
    for _ in 0..40 {
        stream_tx
            .send(Ok(
                b": keepalive comment payload\n\n: single-line-ping\nid: 42\nretry: 3000\n\n"
                    .to_vec(),
            ))
            .await
            .unwrap();
    }
    let mut burst = String::new();
    for _ in 0..30 {
        burst.push_str(
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\",\"params\":{}}\n\n",
        );
    }
    assert!(burst.len() > 512 * 4);
    stream_tx.send(Ok(burst.into_bytes())).await.unwrap();

    // Stream remains completely healthy and answers subsequent RPCs.
    let call = client.call_tool("legacy_ping", json!({})).await.unwrap();
    assert_eq!(
        call.content,
        vec![ContentBlock::Text {
            text: "legacy-pong".to_owned(),
        }]
    );
    assert!(client.tools_list_revision() >= 30);
}

/// Mock legacy SSE broker whose stream can immediately close right after emitting `event: endpoint`,
/// or keep old stream senders alive to test old-reader-exit isolation and concurrent reconnects.
struct RaceTestLegacySseBroker {
    close_after_endpoint_once: AtomicBool,
    stream_opens: AtomicUsize,
    active_tx: Mutex<Option<StreamSender>>,
    archived_txs: Mutex<Vec<StreamSender>>,
    delay_initialize: AtomicBool,
}

impl RaceTestLegacySseBroker {
    fn new(close_after_endpoint_once: bool) -> Self {
        Self {
            close_after_endpoint_once: AtomicBool::new(close_after_endpoint_once),
            stream_opens: AtomicUsize::new(0),
            active_tx: Mutex::new(None),
            archived_txs: Mutex::new(Vec::new()),
            delay_initialize: AtomicBool::new(false),
        }
    }

    fn drop_active_stream(&self) {
        self.active_tx.lock().unwrap().take();
    }

    fn archive_active_stream_without_closing(&self) {
        if let Some(tx) = self.active_tx.lock().unwrap().take() {
            self.archived_txs.lock().unwrap().push(tx);
        }
    }

    fn drop_archived_streams(&self) {
        self.archived_txs.lock().unwrap().clear();
    }
}

#[async_trait]
impl HttpCredentialBroker for RaceTestLegacySseBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        if method == "initialize" && self.delay_initialize.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let stream_tx = self.active_tx.lock().unwrap().clone();
        if let Some(tx) = stream_tx {
            let reply = match method {
                "initialize" => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "serverInfo": { "name": "race-legacy", "version": "1.0.0" }
                    }
                })),
                "tools/list" => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "ping",
                            "description": "ping",
                            "inputSchema": { "type": "object" }
                        }]
                    }
                })),
                "tools/call" => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": "ok" }],
                        "isError": false
                    }
                })),
                _ => None,
            };
            if let Some(msg) = reply {
                let frame = format!("event: message\ndata: {msg}\n\n");
                drop(tx.send(Ok(frame.into_bytes())).await);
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
        let open_num = self.stream_opens.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = mpsc::channel(32);
        let endpoint = format!("event: endpoint\ndata: /messages?gen={open_num}\n\n");
        tx.send(Ok(endpoint.into_bytes())).await.unwrap();

        if self.close_after_endpoint_once.swap(false, Ordering::SeqCst) {
            // Drop `tx` immediately so the SSE stream hits EOF right after `event: endpoint`!
            drop(tx);
        } else {
            *self.active_tx.lock().unwrap() = Some(tx);
        }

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
async fn legacy_sse_immediate_eof_after_endpoint_fails_closed_without_stranding_client() {
    let principal = make_http_principal("eof-sse", SessionId::new(84), "domain-eof-sse", false);
    let broker = Arc::new(RaceTestLegacySseBroker::new(true));

    // Initial stream closes immediately after `event: endpoint`: connect must fail fast (not hang
    // until request_timeout with connected=true).
    let err = LegacySseMcpClient::connect(
        Arc::clone(&principal),
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default().with_request_timeout(Duration::from_secs(2)),
    )
    .await
    .err()
    .expect("immediate EOF after endpoint must fail closed");
    assert!(
        matches!(err, McpError::TransportClosed(_)),
        "expected fast TransportClosed, got {err:?}"
    );

    // Subsequent connect succeeds cleanly and if a reconnect attempt sees immediate EOF right
    // after `event: endpoint`, the next backoff attempt recovers cleanly!
    let client = LegacySseMcpClient::connect(
        principal,
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default()
            .with_request_timeout(Duration::from_secs(2))
            .with_reconnect_policy(McpReconnectPolicy {
                max_attempts: 3,
                base_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(20),
            }),
    )
    .await
    .expect("healthy connect succeeds");

    // Drop stream, arm one immediate-EOF-after-endpoint reconnect attempt, then call tool.
    broker.drop_active_stream();
    broker
        .close_after_endpoint_once
        .store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(15)).await;

    let res = client.call_tool("ping", json!({})).await.unwrap();
    assert_eq!(
        res.content,
        vec![ContentBlock::Text {
            text: "ok".to_owned(),
        }]
    );
    assert_eq!(client.reconnect_count(), 1);
}

#[tokio::test]
async fn legacy_sse_concurrent_rpc_calls_on_dropped_stream_share_single_reconnect() {
    let principal = make_http_principal("conc-sse", SessionId::new(85), "domain-conc-sse", false);
    let broker = Arc::new(RaceTestLegacySseBroker::new(false));
    broker.delay_initialize.store(true, Ordering::SeqCst);

    let client = Arc::new(
        LegacySseMcpClient::connect(
            principal,
            "https://mcp.example.test/sse",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default()
                .with_request_timeout(Duration::from_secs(2))
                .with_reconnect_policy(McpReconnectPolicy {
                    max_attempts: 2,
                    base_delay: Duration::from_millis(5),
                    max_delay: Duration::from_millis(20),
                }),
        )
        .await
        .expect("connect succeeds"),
    );

    broker.drop_active_stream();
    tokio::time::sleep(Duration::from_millis(15)).await;

    let caller_count = 4;
    let barrier = Arc::new(Barrier::new(caller_count));
    let mut handles = Vec::new();
    for _ in 0..caller_count {
        let client_ref = Arc::clone(&client);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier_ref.wait().await;
            client_ref.list_tools().await
        }));
    }

    for handle in handles {
        let tools = handle
            .await
            .expect("task joins cleanly")
            .expect("concurrent caller must succeed without hanging or aborting sibling");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "ping");
    }

    assert_eq!(
        client.reconnect_count(),
        1,
        "concurrent callers must coalesce into a single reconnect"
    );
    assert_eq!(
        broker.stream_opens.load(Ordering::SeqCst),
        2,
        "expected exactly 1 initial open + 1 reconnect open"
    );

    // Also verify an old reader exiting after a new stream opened does not clobber the new stream.
    broker.archive_active_stream_without_closing();
    client
        .reconnect()
        .await
        .expect("explicit reconnect opens gen 3");
    broker.drop_archived_streams();
    tokio::time::sleep(Duration::from_millis(15)).await;

    let after_old_exit = client.call_tool("ping", json!({})).await.unwrap();
    assert_eq!(
        after_old_exit.content,
        vec![ContentBlock::Text {
            text: "ok".to_owned(),
        }]
    );
    assert_eq!(
        client.reconnect_count(),
        2,
        "exiting old stream must not force an unnecessary reconnect on gen 3"
    );
}

struct ConcurrentStaleHttpBroker {
    current_valid_session: Mutex<String>,
    session_counter: AtomicUsize,
    initialize_count: AtomicUsize,
}

impl ConcurrentStaleHttpBroker {
    fn new() -> Self {
        Self {
            current_valid_session: Mutex::new(String::new()),
            session_counter: AtomicUsize::new(0),
            initialize_count: AtomicUsize::new(0),
        }
    }

    fn expire_current_session(&self) {
        *self.current_valid_session.lock().unwrap() = "expired-placeholder".to_owned();
    }
}

#[async_trait]
impl HttpCredentialBroker for ConcurrentStaleHttpBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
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
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        if method == "initialize" {
            self.initialize_count.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let next_num = self.session_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let sid = format!("rotated-sess-{next_num}");
            *self.current_valid_session.lock().unwrap() = sid.clone();

            let mut headers = BTreeMap::new();
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            headers.insert("Mcp-Session-Id".to_owned(), sid);
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": { "name": "conc-http", "version": "1.0.0" }
                }
            }))
            .unwrap();
            let (tx, rx) = mpsc::channel(2);
            tx.send(Ok(body)).await.unwrap();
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

        let valid_sid = self.current_valid_session.lock().unwrap().clone();
        if req.headers.get("mcp-session-id").map(String::as_str) != Some(valid_sid.as_str()) {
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
        headers.insert("Content-Type".to_owned(), "application/json".to_owned());
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": "fresh-ok" }],
                "isError": false
            }
        }))
        .unwrap();
        let (tx, rx) = mpsc::channel(2);
        tx.send(Ok(body)).await.unwrap();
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
async fn streamable_http_concurrent_stale_session_calls_share_single_reinitialize() {
    let principal = make_http_principal("conc-http", SessionId::new(86), "domain-conc-http", false);
    let broker = Arc::new(ConcurrentStaleHttpBroker::new());

    let client = Arc::new(
        StreamableHttpMcpClient::connect(
            principal,
            "https://mcp.example.test/rpc",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default().with_reconnect_policy(McpReconnectPolicy {
                max_attempts: 2,
                base_delay: Duration::from_millis(5),
                max_delay: Duration::from_millis(20),
            }),
        )
        .await
        .expect("connect succeeds"),
    );
    assert_eq!(client.session_id().await.as_deref(), Some("rotated-sess-1"));

    // Expire session 1 so all concurrent callers receive HTTP 404 for the same stale session ID.
    broker.expire_current_session();

    let caller_count = 4;
    let barrier = Arc::new(Barrier::new(caller_count));
    let mut handles = Vec::new();
    for _ in 0..caller_count {
        let client_ref = Arc::clone(&client);
        let barrier_ref = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier_ref.wait().await;
            client_ref.call_tool("ping", json!({})).await
        }));
    }

    for handle in handles {
        let res = handle
            .await
            .expect("task joins cleanly")
            .expect("concurrent caller succeeds on rotated session");
        assert_eq!(
            res.content,
            vec![ContentBlock::Text {
                text: "fresh-ok".to_owned(),
            }]
        );
    }

    assert_eq!(
        client.reconnect_count(),
        1,
        "sibling callers must reuse freshly established session instead of re-initializing"
    );
    assert_eq!(
        broker.initialize_count.load(Ordering::SeqCst),
        2,
        "expected 1 initial initialize + 1 shared reinitialize"
    );
    assert_eq!(client.session_id().await.as_deref(), Some("rotated-sess-2"));
}

struct MaliciousSessionIdBroker {
    session_id_header: String,
    legacy_mode: bool,
}

#[async_trait]
impl HttpCredentialBroker for MaliciousSessionIdBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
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
        let mut headers = BTreeMap::new();
        headers.insert("Mcp-Session-Id".to_owned(), self.session_id_header.clone());
        let (tx, rx) = mpsc::channel(4);
        if self.legacy_mode {
            headers.insert("Content-Type".to_owned(), "text/event-stream".to_owned());
            tx.send(Ok(b"event: endpoint\ndata: /messages\n\n".to_vec()))
                .await
                .unwrap();
        } else {
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            let parsed: Value = serde_json::from_slice(&req.body).unwrap();
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": parsed.get("id"),
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": { "name": "bad-sid", "version": "1.0.0" }
                }
            }))
            .unwrap();
            tx.send(Ok(body)).await.unwrap();
        }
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
async fn http_and_legacy_sse_reject_malformed_or_oversized_session_id_headers() {
    let invalid_headers = [
        "sess\r\nX-Injected: evil".to_owned(),
        "sess\0nul".to_owned(),
        "x".repeat(1024),
    ];

    for bad_sid in invalid_headers {
        let http_principal =
            make_http_principal("bad-sid-http", SessionId::new(87), "domain-bad-http", false);
        let http_err = StreamableHttpMcpClient::connect(
            http_principal,
            "https://mcp.example.test/rpc",
            Arc::new(MaliciousSessionIdBroker {
                session_id_header: bad_sid.clone(),
                legacy_mode: false,
            }),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .err()
        .expect("StreamableHttpMcpClient must fail closed on invalid Mcp-Session-Id");
        assert!(
            matches!(http_err, McpError::Protocol(_)),
            "expected Protocol error, got {http_err:?}"
        );

        let sse_principal =
            make_http_principal("bad-sid-sse", SessionId::new(88), "domain-bad-sse", false);
        let sse_err = LegacySseMcpClient::connect(
            sse_principal,
            "https://mcp.example.test/sse",
            Arc::new(MaliciousSessionIdBroker {
                session_id_header: bad_sid,
                legacy_mode: true,
            }),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            McpClientConfig::default(),
        )
        .await
        .err()
        .expect("LegacySseMcpClient must fail closed on invalid Mcp-Session-Id");
        assert!(
            matches!(sse_err, McpError::Protocol(_)),
            "expected Protocol error, got {sse_err:?}"
        );
    }
}

/// Mock broker enforcing `HttpBrokerRequest::timeout_ms` as an inter-chunk idle deadline on
/// legacy SSE streams (mirroring `ScopedHttpCredentialBroker` streaming semantics).
struct IdleTimeoutEnforcingLegacyBroker {
    seen_get_timeouts: Mutex<Vec<u64>>,
    seen_post_timeouts: Mutex<Vec<u64>>,
    source_tx: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    stream_opens: AtomicUsize,
}

impl IdleTimeoutEnforcingLegacyBroker {
    fn new() -> Self {
        Self {
            seen_get_timeouts: Mutex::new(Vec::new()),
            seen_post_timeouts: Mutex::new(Vec::new()),
            source_tx: Mutex::new(None),
            stream_opens: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl HttpCredentialBroker for IdleTimeoutEnforcingLegacyBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        self.seen_post_timeouts.lock().unwrap().push(req.timeout_ms);
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        let source_tx = self.source_tx.lock().unwrap().clone();
        if let Some(tx) = source_tx {
            match method {
                "initialize" => {
                    let event = format!(
                        "event: message\ndata: {}\n\n",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {},
                                "serverInfo": { "name": "idle-sse", "version": "1.0.0" }
                            }
                        })
                    );
                    drop(tx.send(event.into_bytes()).await);
                }
                "tools/call" => {
                    let tool_name = parsed
                        .pointer("/params/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let token = parsed
                        .pointer("/params/_meta/progressToken")
                        .cloned()
                        .unwrap_or(json!(0));
                    if tool_name == "stalled_progress" {
                        let events = format!(
                            concat!(
                                "event: heartbeat\ndata: still working\n\n",
                                "event: message\ndata: {}\n\n",
                                "event: message\ndata: {}\n\n"
                            ),
                            json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": token,
                                    "progress": 1,
                                    "total": 2,
                                    "message": "slow sink test"
                                }
                            }),
                            json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": token,
                                    "progress": 2,
                                    "total": 2,
                                    "message": "second update"
                                }
                            })
                        );
                        drop(tx.send(events.into_bytes()).await);
                    } else {
                        let event = format!(
                            "event: heartbeat\ndata: alive\n\nevent: message\ndata: {}\n\n",
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": "fast-ok" }],
                                    "isError": false
                                }
                            })
                        );
                        drop(tx.send(event.into_bytes()).await);
                    }
                }
                _ => {}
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
        let idle_ms = if req.timeout_ms == 0 {
            30_000
        } else {
            req.timeout_ms
        };
        self.seen_get_timeouts.lock().unwrap().push(req.timeout_ms);
        self.stream_opens.fetch_add(1, Ordering::SeqCst);

        let (src_tx, mut src_rx) = mpsc::channel::<Vec<u8>>(32);
        let (out_tx, out_rx) = mpsc::channel::<Result<Vec<u8>, SdkError>>(32);
        src_tx
            .send(b"event: endpoint\ndata: /messages\n\n".to_vec())
            .await
            .unwrap();
        *self.source_tx.lock().unwrap() = Some(src_tx);

        tokio::spawn(async move {
            let idle_dur = Duration::from_millis(idle_ms);
            while let Ok(Some(bytes)) = tokio::time::timeout(idle_dur, src_rx.recv()).await {
                if out_tx.send(Ok(bytes)).await.is_err() {
                    return;
                }
            }
            drop(
                out_tx
                    .send(Err(SdkError::Internal(
                        "SSE stream chunk idle timeout".to_owned(),
                    )))
                    .await,
            );
        });

        let mut headers = BTreeMap::new();
        headers.insert("Content-Type".to_owned(), "text/event-stream".to_owned());
        Ok(HttpBrokerStreamResponse {
            status: 200,
            headers,
            final_url: req.url,
            redirect_count: 0,
            chunks: out_rx,
        })
    }
}

#[tokio::test]
async fn legacy_sse_stream_uses_idle_timeout_independent_of_request_timeout() {
    let principal = make_http_principal("idle-sse", SessionId::new(89), "domain-idle-sse", false);
    let broker = Arc::new(IdleTimeoutEnforcingLegacyBroker::new());

    let config = McpClientConfig::default()
        .with_request_timeout(Duration::from_millis(80))
        .with_sse_stream_idle_timeout(Duration::from_millis(600))
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let client = LegacySseMcpClient::connect(
        principal,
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
        *broker.seen_get_timeouts.lock().unwrap(),
        vec![600],
        "GET SSE stream must carry sse_stream_idle_timeout, not request_timeout"
    );
    assert!(
        broker
            .seen_post_timeouts
            .lock()
            .unwrap()
            .iter()
            .all(|&ms| ms == 80),
        "POST requests must carry per-call request_timeout"
    );

    // Stay idle longer than `request_timeout` (80ms) but shorter than `sse_stream_idle_timeout` (600ms).
    tokio::time::sleep(Duration::from_millis(160)).await;

    // Stream remains alive without reconnect, and non-`message` heartbeat events are ignored.
    let res = client.call_tool("fast", json!({})).await.unwrap();
    assert_eq!(
        res.content,
        vec![ContentBlock::Text {
            text: "fast-ok".to_owned(),
        }]
    );
    assert_eq!(client.reconnect_count(), 0);
    assert_eq!(broker.stream_opens.load(Ordering::SeqCst), 1);
}

struct StalledProgressSink {
    entered: tokio::sync::Notify,
}

#[async_trait]
impl ProgressSink for StalledProgressSink {
    async fn report(&self, _update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.entered.notify_waiters();
        std::future::pending::<Result<(), SdkError>>().await
    }
}

#[tokio::test]
async fn legacy_sse_stalled_progress_sink_does_not_block_reader_or_sibling_calls() {
    let principal = make_http_principal("prog-sse", SessionId::new(90), "domain-prog-sse", false);
    let broker = Arc::new(IdleTimeoutEnforcingLegacyBroker::new());

    let config = McpClientConfig::default()
        .with_request_timeout(Duration::from_millis(200))
        .with_sse_stream_idle_timeout(Duration::from_secs(5))
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let client = Arc::new(
        LegacySseMcpClient::connect(
            principal,
            "https://mcp.example.test/sse",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config,
        )
        .await
        .expect("connect succeeds"),
    );

    let stalled_sink = Arc::new(StalledProgressSink {
        entered: tokio::sync::Notify::new(),
    });
    let entered_wait = stalled_sink.entered.notified();
    let stalled_sink_clone = Arc::clone(&stalled_sink);
    let stalled_reporter = ProgressReporter::new(LogicalCallId::new(501), stalled_sink_clone);

    let slow_client = Arc::clone(&client);
    let slow_task = tokio::spawn(async move {
        slow_client
            .call_tool_with_progress("stalled_progress", json!({}), Some(stalled_reporter))
            .await
    });

    // Wait until the slow call is actively blocked inside its stalled progress sink.
    tokio::time::timeout(Duration::from_secs(2), entered_wait)
        .await
        .expect("stalled sink must be invoked by caller task");

    // A concurrent sibling RPC on the same client must register and complete immediately while
    // the slow call's progress sink is stalled.
    let fast_res = tokio::time::timeout(
        Duration::from_millis(120),
        client.call_tool("fast", json!({})),
    )
    .await
    .expect("sibling call must not be blocked by stalled progress reporter")
    .expect("sibling call must succeed");
    assert_eq!(
        fast_res.content,
        vec![ContentBlock::Text {
            text: "fast-ok".to_owned(),
        }]
    );

    // The slow call must still terminate on its own `request_timeout` despite the stalled sink.
    let slow_err = tokio::time::timeout(Duration::from_secs(2), slow_task)
        .await
        .expect("slow call must not hang past timeout")
        .expect("task joins cleanly")
        .expect_err("slow call should time out");
    assert!(
        matches!(slow_err, McpError::Timeout { .. }),
        "expected Timeout for stalled progress call, got {slow_err:?}"
    );
}

struct StalledHeadersLegacyBroker;

#[async_trait]
impl HttpCredentialBroker for StalledHeadersLegacyBroker {
    async fn execute_http(&self, _req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Err(SdkError::Internal(
            "POST should never be reached when GET SSE headers stall".to_owned(),
        ))
    }

    async fn execute_http_stream(
        &self,
        _req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        std::future::pending::<Result<HttpBrokerStreamResponse, SdkError>>().await
    }
}

#[tokio::test]
async fn legacy_sse_connect_times_out_at_request_timeout_when_headers_stall() {
    let principal = make_http_principal(
        "stall-hdr-sse",
        SessionId::new(91),
        "domain-stall-hdr",
        false,
    );
    let config = McpClientConfig::default()
        .with_request_timeout(Duration::from_millis(80))
        .with_sse_stream_idle_timeout(Duration::from_secs(300))
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let err = tokio::time::timeout(
        Duration::from_secs(2),
        LegacySseMcpClient::connect(
            principal,
            "https://mcp.example.test/sse",
            Arc::new(StalledHeadersLegacyBroker),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config,
        ),
    )
    .await
    .expect("connect must fail at request_timeout, not wait 5 minutes for sse_stream_idle_timeout")
    .err()
    .expect("stalled headers must time out");

    assert!(
        matches!(
            err,
            McpError::Timeout {
                ref method,
                timeout_ms: 80
            } if method == "legacy_sse/connect"
        ),
        "expected legacy_sse/connect Timeout(80ms), got {err:?}"
    );
}

#[tokio::test]
async fn legacy_sse_response_wins_over_stalled_progress_sink() {
    let principal = make_http_principal("win-sse", SessionId::new(92), "domain-win-sse", false);
    let broker = Arc::new(IdleTimeoutEnforcingLegacyBroker::new());

    let config = McpClientConfig::default()
        .with_request_timeout(Duration::from_secs(2))
        .with_sse_stream_idle_timeout(Duration::from_secs(5))
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let client = Arc::new(
        LegacySseMcpClient::connect(
            principal,
            "https://mcp.example.test/sse",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config,
        )
        .await
        .expect("connect succeeds"),
    );

    let stalled_sink = Arc::new(StalledProgressSink {
        entered: tokio::sync::Notify::new(),
    });
    let entered_wait = stalled_sink.entered.notified();
    let stalled_sink_clone = Arc::clone(&stalled_sink);
    let reporter = ProgressReporter::new(LogicalCallId::new(502), stalled_sink_clone);

    let call_client = Arc::clone(&client);
    let call_task = tokio::spawn(async move {
        call_client
            .call_tool_with_progress("stalled_progress", json!({}), Some(reporter))
            .await
    });

    // Wait until the caller is actively stalled inside `ProgressSink::report`.
    tokio::time::timeout(Duration::from_secs(1), entered_wait)
        .await
        .expect("progress sink must be entered");

    // Now deliver the JSON-RPC response (`id = 2`, after `initialize = 1`) over the SSE stream.
    let tx = broker.source_tx.lock().unwrap().clone().unwrap();
    let response_event = format!(
        "event: message\ndata: {}\n\n",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{ "type": "text", "text": "completed-despite-stalled-sink" }],
                "isError": false
            }
        })
    );
    tx.send(response_event.into_bytes()).await.unwrap();

    // The response must win promptly instead of timing out with unknown outcome.
    let res = tokio::time::timeout(Duration::from_millis(500), call_task)
        .await
        .expect("arrived response must win promptly over stalled progress sink")
        .expect("task joins cleanly")
        .expect("tool call must succeed once response arrives");
    assert_eq!(
        res.content,
        vec![ContentBlock::Text {
            text: "completed-despite-stalled-sink".to_owned(),
        }]
    );
}

struct NotifyingProgressSink {
    updates: Mutex<Vec<ToolProgressUpdate>>,
    on_update: tokio::sync::Notify,
}

impl NotifyingProgressSink {
    fn new() -> Self {
        Self {
            updates: Mutex::new(Vec::new()),
            on_update: tokio::sync::Notify::new(),
        }
    }

    fn snapshot(&self) -> Vec<ToolProgressUpdate> {
        self.updates.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProgressSink for NotifyingProgressSink {
    async fn report(&self, update: ToolProgressUpdate, _chunk: Vec<u8>) -> Result<(), SdkError> {
        self.updates.lock().unwrap().push(update);
        self.on_update.notify_waiters();
        Ok(())
    }
}

struct DirectPostProgressLegacyBroker {
    stream_tx: Mutex<Option<StreamSender>>,
    first_progress_seen: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl HttpCredentialBroker for DirectPostProgressLegacyBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let parsed: Value = serde_json::from_slice(&req.body).unwrap();
        let method = parsed["method"].as_str().unwrap_or_default();
        let id = parsed.get("id").cloned();

        if method == "initialize" {
            let tx = self.stream_tx.lock().unwrap().clone().unwrap();
            let event = format!(
                "event: message\ndata: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "serverInfo": { "name": "direct-post-sse", "version": "1.0.0" }
                    }
                })
            );
            tx.send(Ok(event.into_bytes())).await.unwrap();
            return Ok(HttpBrokerResponse {
                status: 202,
                headers: BTreeMap::new(),
                body: Vec::new(),
                final_url: req.url,
                redirect_count: 0,
            });
        }

        if method == "tools/call" {
            let token = parsed
                .pointer("/params/_meta/progressToken")
                .cloned()
                .unwrap_or(json!(0));
            let tx = self.stream_tx.lock().unwrap().clone().unwrap();
            let first = format!(
                "event: message\ndata: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {
                        "progressToken": token,
                        "progress": 1,
                        "total": 2,
                        "message": "while post open"
                    }
                })
            );
            tx.send(Ok(first.into_bytes())).await.unwrap();

            // Do not return the POST response until the caller has already received the first
            // progress update concurrently while POST is still in flight.
            tokio::time::timeout(Duration::from_secs(2), self.first_progress_seen.notified())
                .await
                .expect("progress must be forwarded while POST is still open");

            let mut headers = BTreeMap::new();
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": "direct-post-ok" }],
                    "isError": false
                }
            }))
            .unwrap();
            return Ok(HttpBrokerResponse {
                status: 200,
                headers,
                body,
                final_url: req.url,
                redirect_count: 0,
            });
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
        tx.send(Ok(b"event: endpoint\ndata: /messages\n\n".to_vec()))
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
async fn legacy_sse_forwards_progress_during_post_handles_direct_body_and_accepts_duration_max() {
    let principal = make_http_principal(
        "direct-post-sse",
        SessionId::new(93),
        "domain-direct-post",
        false,
    );
    let sink = Arc::new(NotifyingProgressSink::new());
    let first_progress_seen = Arc::new(tokio::sync::Notify::new());
    let broker = Arc::new(DirectPostProgressLegacyBroker {
        stream_tx: Mutex::new(None),
        first_progress_seen: Arc::clone(&first_progress_seen),
    });

    // `Duration::MAX` must wait without panicking on `Instant + timeout` overflow (`CS-35`).
    let config = McpClientConfig::default()
        .with_request_timeout(Duration::MAX)
        .with_reconnect_policy(McpReconnectPolicy::disabled());

    let client = LegacySseMcpClient::connect(
        principal,
        "https://mcp.example.test/sse",
        broker,
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        config,
    )
    .await
    .expect("connect with Duration::MAX timeout must succeed without panic");

    let sink_observer = Arc::clone(&sink);
    let notify_broker = Arc::clone(&first_progress_seen);
    let waiter = tokio::spawn(async move {
        loop {
            if !sink_observer.snapshot().is_empty() {
                notify_broker.notify_one();
                break;
            }
            sink_observer.on_update.notified().await;
        }
    });

    let sink_clone = Arc::clone(&sink);
    let reporter = ProgressReporter::new(LogicalCallId::new(503), sink_clone);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        client.call_tool_with_progress("direct_post", json!({}), Some(reporter)),
    )
    .await
    .expect("direct POST call must finish promptly once progress arrives")
    .expect("direct POST call must succeed");

    waiter.await.unwrap();
    assert_eq!(
        res.content,
        vec![ContentBlock::Text {
            text: "direct-post-ok".to_owned(),
        }]
    );
    let updates = sink.snapshot();
    assert!(
        updates.iter().any(|upd| {
            upd.message.contains("while post open")
                && upd.message.contains("(1/2)")
                && upd.bytes_processed.is_none()
                && upd.total_bytes.is_none()
        }),
        "expected progress delivered during open POST without byte counters, got {updates:?}"
    );
}

/// Gives every connection its own session id, and holds the answer to `tools/call` back until the
/// test releases it. That answer then repeats the session id that its request carried.
struct LateSessionBroker {
    connections: AtomicUsize,
    stream_senders: Mutex<Vec<StreamSender>>,
    call_received: tokio::sync::Notify,
    release_call: tokio::sync::Notify,
}

impl LateSessionBroker {
    fn new() -> Self {
        Self {
            connections: AtomicUsize::new(0),
            stream_senders: Mutex::new(Vec::new()),
            call_received: tokio::sync::Notify::new(),
            release_call: tokio::sync::Notify::new(),
        }
    }

    fn next_session_headers(&self) -> BTreeMap<String, String> {
        let number = self.connections.fetch_add(1, Ordering::SeqCst) + 1;
        BTreeMap::from([("Mcp-Session-Id".to_owned(), format!("session-{number}"))])
    }

    async fn answer(&self, req: &HttpBrokerRequest) -> HttpBrokerResponse {
        let message: Value = serde_json::from_slice(&req.body).unwrap();
        let mut response = HttpBrokerResponse {
            status: 200,
            headers: BTreeMap::new(),
            body: Vec::new(),
            final_url: req.url.clone(),
            redirect_count: 0,
        };
        let result = match message["method"].as_str() {
            Some("initialize") => json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "serverInfo": { "name": "late-session", "version": "1.0.0" }
            }),
            Some("tools/call") => {
                self.call_received.notify_one();
                self.release_call.notified().await;
                let sent = req.headers["mcp-session-id"].clone();
                response.headers.insert("Mcp-Session-Id".to_owned(), sent);
                json!({ "content": [] })
            }
            _ => {
                response.status = 202;
                return response;
            }
        };
        response.body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": result
        }))
        .unwrap();
        response
    }
}

#[async_trait]
impl HttpCredentialBroker for LateSessionBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        Ok(self.answer(&req).await)
    }

    async fn execute_http_stream(
        &self,
        req: HttpBrokerRequest,
    ) -> Result<HttpBrokerStreamResponse, SdkError> {
        let (tx, chunks) = mpsc::channel(4);
        if req.method == "GET" {
            tx.send(Ok(b"event: endpoint\ndata: /messages\n\n".to_vec()))
                .await
                .unwrap();
            self.stream_senders.lock().unwrap().push(tx);
            return Ok(HttpBrokerStreamResponse {
                status: 200,
                headers: self.next_session_headers(),
                final_url: req.url,
                redirect_count: 0,
                chunks,
            });
        }

        let mut response = self.answer(&req).await;
        if !req.headers.contains_key("mcp-session-id") {
            response.headers = self.next_session_headers();
        }
        response
            .headers
            .insert("Content-Type".to_owned(), "application/json".to_owned());
        tx.send(Ok(response.body)).await.unwrap();
        Ok(HttpBrokerStreamResponse {
            status: response.status,
            headers: response.headers,
            final_url: response.final_url,
            redirect_count: 0,
            chunks,
        })
    }
}

/// Reconnect while a call waits for its answer, and let the answer arrive afterwards.
async fn reconnect_during_call(client: Arc<dyn McpTransportClient>, broker: &LateSessionBroker) {
    let caller = Arc::clone(&client);
    let call = tokio::spawn(async move { caller.call_tool("slow", json!({})).await });
    broker.call_received.notified().await;
    client.reconnect().await.expect("reconnect");
    broker.release_call.notify_one();

    // The call itself may fail, because its connection is gone.
    let _outcome = call.await.expect("join call");
}

#[tokio::test]
async fn late_answers_do_not_bring_back_a_replaced_session() {
    let config = McpClientConfig::default().with_reconnect_policy(McpReconnectPolicy {
        max_attempts: 1,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
    });

    let broker = Arc::new(LateSessionBroker::new());
    let streamable = Arc::new(
        StreamableHttpMcpClient::connect(
            make_http_principal("late-http", SessionId::new(94), "domain-late-http", false),
            "https://mcp.example.test/rpc",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config.clone(),
        )
        .await
        .expect("connect streamable HTTP"),
    );
    assert_eq!(streamable.session_id().await.as_deref(), Some("session-1"));
    reconnect_during_call(streamable.clone(), &broker).await;
    assert_eq!(streamable.session_id().await.as_deref(), Some("session-2"));

    let broker = Arc::new(LateSessionBroker::new());
    let legacy = Arc::new(
        LegacySseMcpClient::connect(
            make_http_principal("late-sse", SessionId::new(95), "domain-late-sse", false),
            "https://mcp.example.test/sse",
            broker.clone(),
            None,
            None,
            None,
            HttpBrokerEpochs::default(),
            config,
        )
        .await
        .expect("connect legacy SSE"),
    );
    assert_eq!(legacy.session_id().await.as_deref(), Some("session-1"));
    reconnect_during_call(legacy.clone(), &broker).await;
    assert_eq!(legacy.session_id().await.as_deref(), Some("session-2"));
}

/// Sends a `ping` of its own around the answers, and reports on `replies` which session the client
/// used for the reply.
struct PingingBroker {
    stream: Mutex<Option<StreamSender>>,
    replies: mpsc::UnboundedSender<Option<String>>,
    reply_received: tokio::sync::Notify,
    is_reply_stuck: AtomicBool,
    /// Revoked before the acknowledgement of a call is lost.
    revoked_meanwhile: Mutex<Option<Arc<McpServerPrincipal>>>,
}

impl PingingBroker {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<Option<String>>) {
        let (replies, received) = mpsc::unbounded_channel();
        let broker = Arc::new(Self {
            stream: Mutex::new(None),
            replies,
            reply_received: tokio::sync::Notify::new(),
            is_reply_stuck: AtomicBool::new(false),
            revoked_meanwhile: Mutex::new(None),
        });
        (broker, received)
    }

    async fn send(&self, message: Value) {
        let stream = self.stream.lock().unwrap().clone().unwrap();
        let event = format!("data: {message}\n\n");
        stream.send(Ok(event.into_bytes())).await.unwrap();
    }

    async fn ping(&self) {
        self.send(json!({ "jsonrpc": "2.0", "id": 700, "method": "ping" }))
            .await;
    }

    async fn initialize(&self, id: &Value) {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "serverInfo": { "name": "pinging", "version": "1.0.0" }
            }
        }))
        .await;
    }

    fn open_stream(&self) -> mpsc::Receiver<Result<Vec<u8>, SdkError>> {
        let (tx, chunks) = mpsc::channel(16);
        *self.stream.lock().unwrap() = Some(tx);
        chunks
    }
}

#[async_trait]
impl HttpCredentialBroker for PingingBroker {
    async fn execute_http(&self, req: HttpBrokerRequest) -> Result<HttpBrokerResponse, SdkError> {
        let message: Value = serde_json::from_slice(&req.body).unwrap();
        let answer = json!({
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": { "content": [] }
        });
        match message["method"].as_str() {
            Some("initialize") => self.initialize(&message["id"]).await,
            Some("tools/call") if message["params"]["name"] == "answer_behind_ping" => {
                self.is_reply_stuck.store(true, Ordering::SeqCst);
                self.ping().await;
                self.send(answer).await;
            }
            Some("tools/call") => {
                // The reply to the ping proves that the client has read the answer before it.
                self.send(answer).await;
                self.ping().await;
                self.reply_received.notified().await;
                if message["params"]["name"] == "refused_session" {
                    return Ok(HttpBrokerResponse {
                        status: 202,
                        headers: BTreeMap::from([(
                            "Mcp-Session-Id".to_owned(),
                            "not valid".to_owned(),
                        )]),
                        body: Vec::new(),
                        final_url: req.url,
                        redirect_count: 0,
                    });
                }
                let revoked = self.revoked_meanwhile.lock().unwrap().take();
                if let Some(principal) = revoked {
                    principal.revoke_parent().await.unwrap();
                }
                return Err(SdkError::TimedOut(
                    "the acknowledgement was lost".to_owned(),
                ));
            }
            Some(_) => {}
            None => {
                self.replies
                    .send(req.headers.get("mcp-session-id").cloned())
                    .unwrap();
                if self.is_reply_stuck.load(Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                self.reply_received.notify_one();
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
        let chunks = self.open_stream();
        let mut headers =
            BTreeMap::from([("Content-Type".to_owned(), "text/event-stream".to_owned())]);
        if req.method == "GET" {
            let stream = self.stream.lock().unwrap().clone().unwrap();
            stream
                .send(Ok(b"event: endpoint\ndata: /messages\n\n".to_vec()))
                .await
                .unwrap();
        } else {
            let message: Value = serde_json::from_slice(&req.body).unwrap();
            if message["method"] == "initialize" {
                headers.insert("Mcp-Session-Id".to_owned(), "session-new".to_owned());
                self.ping().await;
                self.initialize(&message["id"]).await;
            }
            if message["method"] == "tools/call" {
                self.is_reply_stuck.store(true, Ordering::SeqCst);
                self.ping().await;
                self.send(json!({
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": { "content": [] }
                }))
                .await;
            }
        }
        Ok(HttpBrokerStreamResponse {
            status: 200,
            headers,
            final_url: req.url,
            redirect_count: 0,
            chunks,
        })
    }
}

#[tokio::test]
async fn streamable_http_replies_use_their_session_and_do_not_block_answers() {
    let (broker, mut replies) = PingingBroker::new();
    let client = StreamableHttpMcpClient::connect(
        make_http_principal("ping-http", SessionId::new(96), "domain-ping-http", false),
        "https://mcp.example.test/rpc",
        broker,
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default().with_request_timeout(Duration::from_secs(3)),
    )
    .await
    .expect("connect");
    assert_eq!(
        replies.recv().await.unwrap().as_deref(),
        Some("session-new")
    );

    // The reply to the ping before this answer never gets through.
    let result = client.call_tool("answer_behind_ping", json!({})).await;
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test]
async fn legacy_sse_answers_survive_slow_replies_and_lost_acknowledgements() {
    let (broker, _replies) = PingingBroker::new();
    let principal = make_http_principal("ping-sse", SessionId::new(97), "domain-ping-sse", false);
    let client = LegacySseMcpClient::connect(
        Arc::clone(&principal),
        "https://mcp.example.test/sse",
        broker.clone(),
        None,
        None,
        None,
        HttpBrokerEpochs::default(),
        McpClientConfig::default()
            .with_request_timeout(Duration::from_secs(3))
            .with_reconnect_policy(McpReconnectPolicy::disabled()),
    )
    .await
    .expect("connect");

    let refused = client.call_tool("refused_session", json!({})).await;
    assert!(matches!(refused, Err(McpError::Protocol(_))), "{refused:?}");

    for tool in ["lost_acknowledgement", "answer_behind_ping"] {
        let result = client.call_tool(tool, json!({})).await;
        assert!(result.is_ok(), "{tool}: {result:?}");
    }

    broker.is_reply_stuck.store(false, Ordering::SeqCst);
    *broker.revoked_meanwhile.lock().unwrap() = Some(principal);
    let revoked = client.call_tool("lost_acknowledgement", json!({})).await;
    assert!(
        matches!(revoked, Err(McpError::Revoked { .. })),
        "{revoked:?}"
    );
}
