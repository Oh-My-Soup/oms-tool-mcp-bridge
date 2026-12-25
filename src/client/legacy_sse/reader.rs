//! Background SSE stream reader and frame dispatcher for [`super::LegacySseMcpClient`].

use std::sync::Arc;

use oms_sdk::HttpBrokerStreamResponse;
use tokio::{sync::oneshot, task::JoinSet};

use super::LegacySseShared;
use crate::{
    client::sse_framing::{
        BoundedSseDecoder, parse_sse_jsonrpc_messages, resolve_same_origin_endpoint,
    },
    error::McpError,
};

pub(super) async fn run_legacy_sse_reader(
    shared: Arc<LegacySseShared>,
    generation: u64,
    mut resp: HttpBrokerStreamResponse,
    endpoint_tx: oneshot::Sender<Result<String, McpError>>,
) {
    let mut endpoint_sender = Some(endpoint_tx);
    let mut decoder = BoundedSseDecoder::new(shared.config.max_line_bytes, None);
    let mut replies = JoinSet::new();

    let result: Result<(), McpError> = async {
        while let Some(chunk) = resp
            .chunks
            .recv()
            .await
            .transpose()
            .map_err(McpError::HttpRequest)?
        {
            if shared.principal.is_revoked() {
                return Err(McpError::Revoked {
                    server_id: shared.principal.server_id.clone(),
                    session_id: shared.principal.session_id,
                });
            }
            decoder.push(&chunk)?;
            while let Some(frame) = decoder.next_frame()? {
                handle_legacy_sse_frame(
                    &shared,
                    generation,
                    frame.event.as_deref(),
                    &frame.data,
                    &mut endpoint_sender,
                    &mut replies,
                )?;
            }
        }
        if let Some(frame) = decoder.finish()? {
            handle_legacy_sse_frame(
                &shared,
                generation,
                frame.event.as_deref(),
                &frame.data,
                &mut endpoint_sender,
                &mut replies,
            )?;
        }
        Ok(())
    }
    .await;

    // Only clear shared connection state if no newer stream generation has replaced us.
    {
        let mut state = shared.lock_stream_state();
        if state.active_generation == generation {
            state.connected_generation = None;
            state.post_endpoint_url = None;
        }
    }

    let close_reason = match result {
        Ok(()) => "legacy SSE stream closed".to_owned(),
        Err(err) => {
            if let Some(sender) = endpoint_sender.take() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "connect caller may have already timed out"
                )]
                let _ = sender.send(Err(err));
                shared.fail_pending_matching("legacy SSE connection failed", |entry_gen| {
                    entry_gen == generation
                });
                return;
            }
            format!("legacy SSE stream error: {err}")
        }
    };
    if let Some(sender) = endpoint_sender.take() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "connect caller may have already timed out"
        )]
        let _ = sender.send(Err(McpError::Protocol(
            "legacy SSE stream ended before receiving `endpoint` event".to_owned(),
        )));
    }
    shared.fail_pending_matching(&close_reason, |entry_gen| entry_gen == generation);
}

fn handle_legacy_sse_frame(
    shared: &LegacySseShared,
    generation: u64,
    event_name: Option<&str>,
    data: &str,
    endpoint_sender: &mut Option<oneshot::Sender<Result<String, McpError>>>,
    replies: &mut JoinSet<()>,
) -> Result<(), McpError> {
    if event_name == Some("endpoint") {
        if let Some(sender) = endpoint_sender.take() {
            let resolved = resolve_same_origin_endpoint(&shared.sse_url, data);
            if let Ok(ref endpoint_url) = resolved {
                let mut state = shared.lock_stream_state();
                if state.active_generation == generation {
                    state.post_endpoint_url = Some(endpoint_url.clone());
                    state.connected_generation = Some(generation);
                }
            }
            let is_err = resolved.is_err();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "connect caller may have already timed out"
            )]
            let _ = sender.send(resolved);
            if is_err {
                return Err(McpError::Protocol(
                    "legacy SSE endpoint validation failed".to_owned(),
                ));
            }
        }
        return Ok(());
    }

    if !matches!(event_name, None | Some("message")) {
        return Ok(());
    }

    let messages = parse_sse_jsonrpc_messages(data)?;
    for msg in messages {
        shared.dispatch_message(generation, &msg, replies);
    }
    Ok(())
}
