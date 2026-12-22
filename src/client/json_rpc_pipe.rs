//! JSON-RPC 2.0 messages, one per line, over the two pipes of a server process.
//!
//! Every future here can be dropped at any await, because that is how a call is cancelled or times
//! out. The next request still finds the start of a line, or an error if there is none.

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use super::response::extract_jsonrpc_result;
use crate::error::McpError;

/// JSON-RPC error code for a method that the receiver does not have.
const METHOD_NOT_FOUND: i64 = -32601;

pub(super) struct JsonRpcPipe<W, R> {
    /// Taken for the time of a write. If the write is dropped or fails, half a line may be in the
    /// pipe, and the pipe is closed instead of put back.
    writer: Option<W>,
    reader: BufReader<R>,
    /// The start of a line that has not ended yet.
    partial_line: Vec<u8>,
    /// Whether the rest of the current line is skipped, because the line is too long.
    skips_line: bool,
    max_line_bytes: usize,
    last_id: u64,
}

impl<W: AsyncWrite + Unpin, R: AsyncRead + Unpin> JsonRpcPipe<W, R> {
    pub(super) fn new(writer: W, reader: R, max_line_bytes: usize) -> Self {
        Self {
            writer: Some(writer),
            reader: BufReader::new(reader),
            partial_line: Vec::new(),
            skips_line: false,
            max_line_bytes,
            last_id: 0,
        }
    }

    pub(super) async fn notify(&mut self, method: &str, params: Value) -> Result<(), McpError> {
        self.write_message(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
        .await
    }

    /// Send a request and wait for its answer. Requests that the server sends in the meantime are
    /// answered, and its notifications are ignored.
    pub(super) async fn request(&mut self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.last_id.saturating_add(1);
        self.last_id = id;
        self.write_message(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .await?;

        loop {
            let Some(line) = self.read_line().await? else {
                return Err(McpError::TransportClosed(format!(
                    "MCP server closed stdout while awaiting `{method}` response"
                )));
            };
            let line = line.trim_ascii();
            if line.is_empty() {
                continue;
            }
            let message: Value = serde_json::from_slice(line).map_err(|error| {
                McpError::Protocol(format!("invalid JSON-RPC response from server: {error}"))
            })?;
            let Some(message_id) = message.get("id") else {
                continue;
            };
            if let Some(server_method) = message.get("method") {
                self.write_message(&answer_to_server(message_id, server_method))
                    .await?;
                continue;
            }
            match message_id.as_u64() {
                Some(answered) if answered == id => return extract_jsonrpc_result(&message),
                // The late answer to a request that was cancelled or timed out.
                Some(answered) if answered < id => {}
                _ => {
                    return Err(McpError::Protocol(format!(
                        "mismatched JSON-RPC response id: expected {id}, got {message_id}"
                    )));
                }
            }
        }
    }

    async fn write_message(&mut self, message: &Value) -> Result<(), McpError> {
        let mut line = message.to_string();
        line.push('\n');
        let mut writer = self.writer.take().ok_or_else(|| {
            McpError::TransportClosed(
                "the connection was closed after a message that was sent only in part".to_owned(),
            )
        })?;
        writer
            .write_all(line.as_bytes())
            .await
            .map_err(|error| McpError::Io(format!("write to MCP server failed: {error}")))?;
        writer
            .flush()
            .await
            .map_err(|error| McpError::Io(format!("flush to MCP server failed: {error}")))?;
        self.writer = Some(writer);
        Ok(())
    }

    /// The next line without its line feed, or `None` at the end of the stream.
    ///
    /// A line that is longer than the limit is an error once. The call after that continues with
    /// the line behind it.
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, McpError> {
        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|error| McpError::Io(format!("failed reading MCP stdout: {error}")))?;
            if available.is_empty() {
                let last_line = std::mem::take(&mut self.partial_line);
                return Ok((!last_line.is_empty()).then_some(last_line));
            }

            let chunk = available
                .split_inclusive(|&byte| byte == b'\n')
                .next()
                .unwrap_or_default();
            let chunk_len = chunk.len();
            let ends_line = chunk.ends_with(b"\n");
            let was_skipped = self.skips_line;
            let is_too_long =
                self.partial_line.len().saturating_add(chunk_len) > self.max_line_bytes;
            if !was_skipped && !is_too_long {
                self.partial_line.extend_from_slice(chunk);
            }
            self.reader.consume(chunk_len);

            if was_skipped {
                self.skips_line = !ends_line;
            } else if is_too_long {
                self.partial_line.clear();
                self.skips_line = !ends_line;
                return Err(McpError::LineTooLong {
                    max_bytes: self.max_line_bytes,
                });
            } else if ends_line {
                return Ok(Some(std::mem::take(&mut self.partial_line)));
            }
        }
    }
}

/// The client offers no capabilities, so a server may only ask whether it is still there.
fn answer_to_server(id: &Value, method: &Value) -> Value {
    if method == "ping" {
        return json!({ "jsonrpc": "2.0", "id": id, "result": {} });
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": METHOD_NOT_FOUND, "message": format!("the client has no method {method}") },
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, DuplexStream, duplex},
        time::timeout,
    };

    use super::*;

    const MAX_LINE_BYTES: usize = 256;

    type TestPipe = JsonRpcPipe<DuplexStream, DuplexStream>;

    /// A client pipe, and what the server reads from and writes to.
    fn connected(request_buffer: usize) -> (TestPipe, DuplexStream, DuplexStream) {
        let (client_writer, server_reader) = duplex(request_buffer);
        let (server_writer, client_reader) = duplex(4096);
        let pipe = JsonRpcPipe::new(client_writer, client_reader, MAX_LINE_BYTES);
        (pipe, server_reader, server_writer)
    }

    /// Start a request and drop it when it has to wait, as a cancelled call does.
    async fn drop_while_waiting(pipe: &mut TestPipe, params: Value) {
        timeout(Duration::ZERO, pipe.request("tools/call", params))
            .await
            .expect_err("nothing answers yet");
    }

    fn answer(id: u64, text: &str) -> String {
        json!({ "jsonrpc": "2.0", "id": id, "result": text }).to_string()
    }

    #[tokio::test]
    async fn the_late_answer_to_a_dropped_request_is_skipped() {
        let (mut pipe, _requests, mut server) = connected(4096);
        drop_while_waiting(&mut pipe, json!({})).await;

        let answers = format!("{}\n{}\n", answer(1, "late"), answer(2, "second"));
        server.write_all(answers.as_bytes()).await.unwrap();
        assert_eq!(pipe.request("ping", json!({})).await.unwrap(), "second");
    }

    #[tokio::test]
    async fn a_line_that_arrives_in_two_requests_is_read_whole() {
        let (mut pipe, _requests, mut server) = connected(4096);
        let first = answer(1, "late");
        let (start, end) = first.split_at(12);
        server.write_all(start.as_bytes()).await.unwrap();
        drop_while_waiting(&mut pipe, json!({})).await;

        let rest = format!("{end}\r\n{}\n", answer(2, "second"));
        server.write_all(rest.as_bytes()).await.unwrap();
        assert_eq!(pipe.request("ping", json!({})).await.unwrap(), "second");
    }

    #[tokio::test]
    async fn a_line_that_is_too_long_fails_one_request_and_is_skipped() {
        let (mut pipe, _requests, mut server) = connected(4096);
        let long_line = answer(1, &"x".repeat(3 * MAX_LINE_BYTES));
        let answers = format!("{long_line}\n{}\n", answer(2, "second"));
        server.write_all(answers.as_bytes()).await.unwrap();

        let error = pipe.request("ping", json!({})).await.unwrap_err();
        assert!(matches!(error, McpError::LineTooLong { .. }), "{error:?}");
        assert_eq!(pipe.request("ping", json!({})).await.unwrap(), "second");
    }

    #[tokio::test]
    async fn nothing_is_sent_after_half_a_message() {
        let (mut pipe, mut requests, _server) = connected(16);
        drop_while_waiting(&mut pipe, json!({ "text": "longer than the buffer" })).await;

        let error = pipe.request("ping", json!({})).await.unwrap_err();
        assert!(matches!(error, McpError::TransportClosed(_)), "{error:?}");
        let mut received = String::new();
        requests.read_to_string(&mut received).await.unwrap();
        assert_eq!(received.len(), 16, "only the half message: {received}");
    }

    #[tokio::test]
    async fn requests_of_the_server_are_answered() {
        let (mut pipe, requests, mut server) = connected(4096);
        let messages = format!(
            "{}\n{}\n{}\n",
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": "a", "method": "roots/list" }),
            answer(1, "first")
        );
        server.write_all(messages.as_bytes()).await.unwrap();
        assert_eq!(
            pipe.request("tools/list", json!({})).await.unwrap(),
            "first"
        );

        drop(pipe);
        let mut lines = BufReader::new(requests).lines();
        lines.next_line().await.unwrap().expect("the request");
        let mut next_answer = async || -> Value {
            let line = lines.next_line().await.unwrap().expect("an answer");
            serde_json::from_str(&line).unwrap()
        };
        assert_eq!(
            next_answer().await,
            json!({ "jsonrpc": "2.0", "id": 1, "result": {} })
        );
        let refusal = next_answer().await;
        assert_eq!(refusal["id"], "a");
        assert_eq!(refusal["error"]["code"], METHOD_NOT_FOUND);
    }
}
