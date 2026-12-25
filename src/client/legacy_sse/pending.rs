//! Pending request tracking and deadline-bounded progress forwarding for [`super::LegacySseMcpClient`].

use std::{future::Future, time::Duration};

use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use super::{LegacySseShared, RpcFailure};
use crate::{
    client::notifications::{McpProgressBridge, McpProgressNotification, McpProgressToken},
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
    pub(super) bridge: McpProgressBridge,
    pub(super) rx: mpsc::Receiver<McpProgressNotification>,
}

/// Compute an optional deadline without overflowing `Instant` for `Duration::MAX` (`CS-35`).
pub(super) fn compute_deadline(timeout: Duration) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(timeout)
}

/// Await `fut` bounded by `timeout`, waiting indefinitely when `Instant + timeout` overflows
/// (e.g. `Duration::MAX`, `CS-35`).
pub(super) async fn timeout_opt<F: Future>(timeout: Duration, fut: F) -> Result<F::Output, ()> {
    match compute_deadline(timeout) {
        Some(deadline) => tokio::time::timeout_at(deadline, fut).await.map_err(|_| ()),
        None => Ok(fut.await),
    }
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

/// Drain already-queued progress notifications best-effort within `deadline` without ever
/// failing an already-completed RPC response.
async fn drain_buffered_progress(
    deadline: Option<tokio::time::Instant>,
    progress_consumer: &mut Option<ProgressConsumer>,
) {
    let Some(consumer) = progress_consumer.as_mut() else {
        return;
    };
    while let Ok(update) = consumer.rx.try_recv() {
        let forward_fut = consumer.bridge.forward_notification(&update);
        match deadline {
            Some(at) => {
                if tokio::time::timeout_at(at, forward_fut).await.is_err() {
                    break;
                }
            }
            None => forward_fut.await,
        }
    }
}

/// Await an in-flight legacy SSE POST request while concurrently forwarding queued progress
/// notifications delivered over the GET SSE stream, so progress is visible before the POST
/// returns and preserved even when a hybrid server responds directly in a `200 OK` POST body.
pub(super) async fn await_post_with_progress<F>(
    post_fut: F,
    deadline: Option<tokio::time::Instant>,
    progress_consumer: &mut Option<ProgressConsumer>,
) -> Result<Option<Value>, RpcFailure>
where
    F: Future<Output = Result<Option<Value>, RpcFailure>>,
{
    tokio::pin!(post_fut);

    let outcome = loop {
        let Some(consumer) = progress_consumer.as_mut() else {
            break post_fut.await;
        };
        let mut drop_consumer = false;
        let outcome = tokio::select! {
            biased;
            res = &mut post_fut => Some(res),
            maybe_update = consumer.rx.recv() => {
                if let Some(update) = maybe_update {
                    let forward_fut = consumer.bridge.forward_notification(&update);
                    tokio::pin!(forward_fut);
                    tokio::select! {
                        biased;
                        res = &mut post_fut => {
                            // Response arrived while forwarding progress; skip post-drain so a
                            // stalled sink cannot delay returning the direct POST result.
                            drop_consumer = true;
                            Some(res)
                        }
                        () = &mut forward_fut => None,
                        () = sleep_until_opt(deadline) => {
                            // Stop forwarding progress on deadline; let `post_fut` finish on its
                            // own broker timeout or return immediately if already ready.
                            drop_consumer = true;
                            None
                        }
                    }
                } else {
                    drop_consumer = true;
                    None
                }
            }
        };
        if drop_consumer {
            *progress_consumer = None;
        }
        if let Some(res) = outcome {
            break res;
        }
    };

    if matches!(outcome, Ok(Some(_))) {
        drain_buffered_progress(deadline, progress_consumer).await;
    }
    outcome
}

/// Wait for an in-flight legacy SSE JSON-RPC response while draining bounded progress updates
/// strictly under `deadline` so a slow host progress sink can neither stall the SSE reader,
/// exceed the call's own deadline (`CS-37`), nor turn an already-arrived response into a timeout.
pub(super) async fn await_rpc_response_with_progress(
    method: &str,
    generation: u64,
    timeout: Duration,
    deadline: Option<tokio::time::Instant>,
    mut rx: oneshot::Receiver<Result<Value, McpError>>,
    mut progress_consumer: Option<ProgressConsumer>,
) -> Result<Value, RpcFailure> {
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);

    let response_result = loop {
        if let Some(consumer) = progress_consumer.as_mut() {
            let mut drop_consumer = false;
            let step = tokio::select! {
                biased;
                outcome = &mut rx => Some(Ok(outcome)),
                () = sleep_until_opt(deadline) => Some(Err(RpcFailure::sent(
                    McpError::Timeout {
                        method: method.to_owned(),
                        timeout_ms,
                    },
                    generation,
                ))),
                maybe_update = consumer.rx.recv() => {
                    if let Some(update) = maybe_update {
                        let forward_fut = consumer.bridge.forward_notification(&update);
                        tokio::pin!(forward_fut);
                        tokio::select! {
                            biased;
                            outcome = &mut rx => {
                                // Response arrived while progress sink was still pending; return
                                // the response immediately instead of waiting on a stalled sink.
                                drop_consumer = true;
                                Some(Ok(outcome))
                            }
                            () = &mut forward_fut => None,
                            () = sleep_until_opt(deadline) => Some(Err(RpcFailure::sent(
                                McpError::Timeout {
                                    method: method.to_owned(),
                                    timeout_ms,
                                },
                                generation,
                            ))),
                        }
                    } else {
                        drop_consumer = true;
                        None
                    }
                }
            };
            if drop_consumer {
                progress_consumer = None;
            }
            match step {
                Some(Ok(outcome)) => break outcome,
                Some(Err(err)) => return Err(err),
                None => {}
            }
        } else {
            tokio::select! {
                biased;
                outcome = &mut rx => break outcome,
                () = sleep_until_opt(deadline) => {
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

    drain_buffered_progress(deadline, &mut progress_consumer).await;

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
