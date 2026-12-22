//! Minimal confined-safe NDJSON JSON-RPC 2.0 mock MCP server binary for integration tests.
//!
//! Operates strictly over stdin/stdout with zero filesystem, network, or subprocess syscalls
//! so it runs cleanly inside `oms-confinement` (Landlock zero-FS + seccomp-BPF).

#![forbid(unsafe_code)]
#![allow(clippy::let_underscore_must_use, reason = "test code")]

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

fn handle_request(msg: &Value) -> Option<Value> {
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
                    "tools": {}
                },
                "serverInfo": {
                    "name": "oms-mock-mcp-server",
                    "version": "0.1.0"
                }
            }
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo back a text message.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "message": { "type": "string" }
                            },
                            "required": ["message"]
                        }
                    },
                    {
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
                    }
                ]
            }
        }),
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
                "echo" => {
                    let message = args
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [
                                { "type": "text", "text": format!("echo:{message}") }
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

    Some(response)
}

fn main() {
    if std::env::args().any(|arg| arg == "--fill-stderr") {
        // More than any pipe holds.
        let log = vec![b'.'; 4 * 1024 * 1024];
        let _ = io::stderr().write_all(&log);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "parse error" }
            });
            let _ = writeln!(out, "{err}");
            let _ = out.flush();
            continue;
        };
        if let Some(resp) = handle_request(&msg) {
            if writeln!(out, "{resp}").is_err() || out.flush().is_err() {
                break;
            }
        }
    }

    if std::env::args().any(|arg| arg == "--ignore-end-of-input") {
        std::thread::sleep(std::time::Duration::from_mins(5));
    }
}
