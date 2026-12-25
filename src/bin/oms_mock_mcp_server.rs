//! Minimal confined-safe NDJSON JSON-RPC 2.0 mock MCP server binary for integration tests.
//!
//! Operates strictly over stdin/stdout with zero filesystem, network, or subprocess syscalls
//! so it runs cleanly inside `oms-confinement` (Landlock zero-FS + seccomp-BPF).

#![forbid(unsafe_code)]
#![expect(clippy::let_underscore_must_use, reason = "test code")]

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

struct ServerState {
    extended_tools: bool,
    dynamic_tool_added: bool,
    exit_after_requests: Option<u64>,
    handled_requests: u64,
    next_server_req_id: u64,
}

fn read_json_line(reader: &mut impl BufRead) -> Option<Value> {
    let mut buf = String::new();
    loop {
        buf.clear();
        let read = reader.read_line(&mut buf).ok()?;
        if read == 0 {
            return None;
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            return Some(parsed);
        }
    }
}

fn send_json(out: &mut impl Write, payload: &Value) -> bool {
    writeln!(out, "{payload}").is_ok() && out.flush().is_ok()
}

fn handle_request(
    msg: &Value,
    state: &mut ServerState,
    reader: &mut impl BufRead,
    out: &mut impl Write,
) -> Option<Value> {
    let method = msg.get("method")?.as_str()?;
    let id = msg.get("id").cloned();

    // Notifications (no `id`) receive no response per JSON-RPC 2.0.
    let id = id?;

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": { "listChanged": true }
                },
                "serverInfo": {
                    "name": "oms-mock-mcp-server",
                    "version": "0.1.0"
                }
            }
        }),
        "tools/list" => {
            let mut tools = vec![
                json!({
                    "name": "echo",
                    "description": "Echo back a text message.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "message": { "type": "string" }
                        },
                        "required": ["message"]
                    }
                }),
                json!({
                    "name": "add",
                    "description": "Add two 64-bit integers.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "a": { "type": "integer" },
                            "b": { "type": "integer" }
                        },
                        "required": ["a", "b"]
                    }
                }),
            ];
            if state.extended_tools {
                tools.push(json!({
                    "name": "rich_result",
                    "description": "Return image, embedded resource, and structuredContent.",
                    "inputSchema": { "type": "object" }
                }));
                tools.push(json!({
                    "name": "progress_work",
                    "description": "Emit bounded progress notifications before returning.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "steps": { "type": "integer" }
                        }
                    }
                }));
                tools.push(json!({
                    "name": "ask_roots",
                    "description": "Ask the client for roots/list and return the received roots.",
                    "inputSchema": { "type": "object" }
                }));
                tools.push(json!({
                    "name": "toggle_dynamic_tool",
                    "description": "Add a dynamic tool and emit notifications/tools/list_changed.",
                    "inputSchema": { "type": "object" }
                }));
                tools.push(json!({
                    "name": "inspect_process",
                    "description": "Return a requested env variable and current working directory.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "env_key": { "type": "string" }
                        }
                    }
                }));
            }
            if state.dynamic_tool_added {
                tools.push(json!({
                    "name": "dynamic_echo",
                    "description": "Dynamically registered tool after list_changed.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "message": { "type": "string" }
                        }
                    }
                }));
            }
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tools
                }
            })
        }
        "tools/call" => {
            let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match tool_name {
                "echo" | "dynamic_echo" => {
                    let message = args
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let prefix = if tool_name == "dynamic_echo" {
                        "dynamic"
                    } else {
                        "echo"
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": format!("{prefix}:{message}") }
                            ],
                            "isError": false
                        }
                    })
                }
                "add" => {
                    let lhs = args.get("a").and_then(Value::as_i64).unwrap_or(0);
                    let rhs = args.get("b").and_then(Value::as_i64).unwrap_or(0);
                    let sum = lhs.saturating_add(rhs);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": sum.to_string() }
                            ],
                            "isError": false
                        }
                    })
                }
                "rich_result" => {
                    // Valid small PNG header bytes base64-encoded: b"\x89PNG\r\n\x1a\nMOCK" -> "iVBORw0KGgoTU09DSw=="
                    let png_b64 = "iVBORw0KGgoNT0NL";
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "Chart generated" },
                                { "type": "image", "data": png_b64, "mimeType": "image/png" },
                                {
                                    "type": "resource",
                                    "resource": {
                                        "uri": "file:///workspace/summary.txt",
                                        "mimeType": "text/plain",
                                        "text": "summary body"
                                    }
                                }
                            ],
                            "structuredContent": {
                                "metric": "latency_ms",
                                "value": 42
                            },
                            "isError": false
                        }
                    })
                }
                "progress_work" => {
                    let steps = args
                        .get("steps")
                        .and_then(Value::as_u64)
                        .unwrap_or(3)
                        .min(1000);
                    if let Some(token) = params
                        .get("_meta")
                        .and_then(|meta| meta.get("progressToken"))
                    {
                        for step in 1..=steps {
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": token,
                                    "progress": step,
                                    "total": steps,
                                    "message": format!("working step {step}")
                                }
                            });
                            let _ = send_json(out, &notif);
                        }
                    }
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": format!("completed {steps} steps") }
                            ],
                            "isError": false
                        }
                    })
                }
                "ask_roots" => {
                    state.next_server_req_id = state.next_server_req_id.saturating_add(1);
                    let server_req_id = state.next_server_req_id;
                    let roots_req = json!({
                        "jsonrpc": "2.0",
                        "id": server_req_id,
                        "method": "roots/list",
                        "params": {}
                    });
                    let _ = send_json(out, &roots_req);
                    let reply = read_json_line(reader).unwrap_or_else(|| json!({}));
                    let roots = reply
                        .get("result")
                        .cloned()
                        .unwrap_or_else(|| json!({ "error": reply.get("error") }));
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "roots fetched" }
                            ],
                            "structuredContent": roots,
                            "isError": false
                        }
                    })
                }
                "toggle_dynamic_tool" => {
                    state.dynamic_tool_added = true;
                    let notif = json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed",
                        "params": {}
                    });
                    let _ = send_json(out, &notif);
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "dynamic tool enabled" }
                            ],
                            "isError": false
                        }
                    })
                }
                "inspect_process" => {
                    let env_val = args
                        .get("env_key")
                        .and_then(Value::as_str)
                        .and_then(|key| std::env::var(key).ok());
                    let cwd = std::env::current_dir()
                        .ok()
                        .map(|path| path.to_string_lossy().into_owned());
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": "process inspected" }
                            ],
                            "structuredContent": {
                                "env": env_val,
                                "cwd": cwd
                            },
                            "isError": false
                        }
                    })
                }
                other => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32601,
                        "message": format!("unknown mock tool `{other}`")
                    }
                }),
            }
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("unsupported method `{other}`")
            }
        }),
    };

    if method != "initialize" {
        state.handled_requests = state.handled_requests.saturating_add(1);
    }

    Some(response)
}

fn parse_exit_after_requests(args: &[String]) -> Option<u64> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--exit-after-requests" {
            return iter.next().and_then(|val| val.parse().ok());
        }
        if let Some(val) = arg.strip_prefix("--exit-after-requests=") {
            return val.parse().ok();
        }
    }
    None
}

fn main() {
    let cli_args: Vec<String> = std::env::args().collect();

    if cli_args.iter().any(|arg| arg == "--fill-stderr") {
        // More than any pipe holds.
        let log = vec![b'.'; 4 * 1024 * 1024];
        let _ = io::stderr().write_all(&log);
    }

    let mut state = ServerState {
        extended_tools: cli_args.iter().any(|arg| arg == "--extended-tools"),
        dynamic_tool_added: false,
        exit_after_requests: parse_exit_after_requests(&cli_args),
        handled_requests: 0,
        next_server_req_id: 9000,
    };

    let is_mute = cli_args.iter().any(|arg| arg == "--no-answers");

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    let mut line = String::new();

    loop {
        line.clear();
        let Ok(read) = reader.read_line(&mut line) else {
            break;
        };
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || is_mute {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            });
            let _ = send_json(&mut out, &err);
            continue;
        };
        if let Some(resp) = handle_request(&msg, &mut state, &mut reader, &mut out) {
            if !send_json(&mut out, &resp) {
                break;
            }
            if let Some(limit) = state.exit_after_requests {
                if state.handled_requests >= limit {
                    break;
                }
            }
        }
    }

    if cli_args.iter().any(|arg| arg == "--ignore-end-of-input") {
        std::thread::sleep(std::time::Duration::from_mins(5));
    }
}
