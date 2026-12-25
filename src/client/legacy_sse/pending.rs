//! Pending request tracking and deadline-bounded progress forwarding for [`super::LegacySseMcpClient`].

use std::time::Duration;

use oms_sdk::ProgressReporter;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use super::{LegacySseShared, RpcFailure};
use crate::{
    client::notifications::{McpProgressNotification, McpProgressToken, to_tool_progress_fields},
    error::McpError,
};

/// Bounded per-call progress queue capacity between the SSE reader and the calling task (`CS-37`).
pub(super) const MAX_PENDING_PROGRESS_QUEUE: usize = 64;

pub(super) struct PendingProgressSender {
    pub(super) token: McpProgressToken,
    pub(super) tx: mpsc::Sender<McpProgressNotification>,
}

pub(super) struct PendingEntry {
    pub(super) generation: u64,
    pub(super) sender: oneshot::Sender<Result<Value, McpError>>,
    pub(super) progress: Option<PendingProgressSender>,
}

/// Removes a pending RPC entry synchronously if the calling future exits early, times out, or is
/// cancelled by dropping the future.
pub(super) struct PendingGuard<'shared> {
    pub(super) shared: &'shared LegacySseShared,
    pub(super) id: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.shared.lock_pending().remove(&self.id);
    }
}

pub(super) struct ProgressConsumer {
    pub(super) reporter: ProgressReporter,
    pub(super) rx: mpsc::Receiver<McpProgressNotification>,
    pub(super) forwarded: usize,
    pub(super) max_updates: usize,
}

/// Wait for an in-flight legacy SSE JSON-RPC response while draining bounded progress updates
/// strictly under `timeout` so a slow host progress sink can neither stall the SSE reader nor
/// exceed the call's own deadline (`CS-37`).
#[expect(
    clippy::cast_possible_truncation,
    reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
)]
pub(super) async fn await_rpc_response_with_progress(
    method: &str,
    generation: u64,
    timeout: Duration,
    mut rx: oneshot::Receiver<Result<Value, McpError>>,
    mut progress_consumer: Option<ProgressConsumer>,
) -> Result<Value, RpcFailure> {
    let deadline = tokio::time::Instant::now() + timeout;
    let timeout_ms = timeout.as_millis() as u64;

    let response_result = loop {
        if let Some(consumer) = progress_consumer.as_mut() {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => {
                    return Err(RpcFailure::sent(
                        McpError::Timeout {
                            method: method.to_owned(),
                            timeout_ms,
                        },
                        generation,
                    ));
                }
                maybe_update = consumer.rx.recv() => {
                    if let Some(update) = maybe_update {
                        if consumer.forwarded < consumer.max_updates {
                            consumer.forwarded = consumer.forwarded.saturating_add(1);
                            let (msg, processed, total) = to_tool_progress_fields(&update);
                            if tokio::time::timeout_at(
                                deadline,
                                consumer.reporter.emit(msg, processed, total),
                            )
                            .await
                            .is_err()
                            {
                                return Err(RpcFailure::sent(
                                    McpError::Timeout {
                                        method: method.to_owned(),
                                        timeout_ms,
                                    },
                                    generation,
                                ));
                            }
                        }
                    } else {
                        // Reader dropped the pending entry; fall through to receive `rx`.
                        progress_consumer = None;
                    }
                }
                outcome = &mut rx => break outcome,
            }
        } else {
            match tokio::time::timeout_at(deadline, &mut rx).await {
                Ok(outcome) => break outcome,
                Err(_elapsed) => {
                    return Err(RpcFailure::sent(
                        McpError::Timeout {
                            method: method.to_owned(),
                            timeout_ms,
                        },
                        generation,
                    ));
                }
            }
        }
    };

    // Drain any progress frames already buffered before the response arrived, bounded by the
    // call's remaining deadline so a stalled sink cannot delay completion past timeout.
    if let Some(mut consumer) = progress_consumer {
        while consumer.forwarded < consumer.max_updates {
            let Ok(update) = consumer.rx.try_recv() else {
                break;
            };
            consumer.forwarded = consumer.forwarded.saturating_add(1);
            let (msg, processed, total) = to_tool_progress_fields(&update);
            if tokio::time::timeout_at(deadline, consumer.reporter.emit(msg, processed, total))
                .await
                .is_err()
            {
                break;
            }
        }
    }

    match response_result {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(error)) => Err(RpcFailure::sent(error, generation)),
        Err(_closed) => Err(RpcFailure::sent(
            McpError::TransportClosed(format!(
                "legacy SSE stream closed while awaiting `{method}` response"
            )),
            generation,
        )),
    }
}
