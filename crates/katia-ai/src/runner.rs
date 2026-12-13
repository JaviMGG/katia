//! Runs a provider call under cancellation and timeout. Dropping the inner future aborts the
//! HTTP request, so cancelling the token stops network work immediately.

use std::future::Future;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::AiError;
use crate::limits::RunLimits;
use crate::provider::{AiProvider, ChatRequest, ChatResponse};

async fn bounded<T, F>(
    limits: &RunLimits,
    cancel: &CancellationToken,
    future: F,
) -> Result<T, AiError>
where
    F: Future<Output = Result<T, AiError>>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(AiError::Cancelled),
        outcome = tokio::time::timeout(limits.timeout(), future) => match outcome {
            Ok(result) => result,
            Err(_) => Err(AiError::Timeout { millis: limits.timeout_secs.saturating_mul(1000) }),
        },
    }
}

pub async fn chat_with_limits(
    provider: &dyn AiProvider,
    request: &ChatRequest,
    limits: &RunLimits,
    cancel: &CancellationToken,
) -> Result<ChatResponse, AiError> {
    bounded(limits, cancel, provider.chat(request)).await
}

/// Streams deltas into `sink`. The sender is moved in, so the receiver ends when this returns.
pub async fn stream_with_limits(
    provider: &dyn AiProvider,
    request: &ChatRequest,
    limits: &RunLimits,
    cancel: &CancellationToken,
    sink: mpsc::Sender<String>,
) -> Result<ChatResponse, AiError> {
    bounded(limits, cancel, async move {
        provider.stream_text(request, &sink).await
    })
    .await
}

pub async fn ping_with_limits(
    provider: &dyn AiProvider,
    limits: &RunLimits,
    cancel: &CancellationToken,
) -> Result<(), AiError> {
    bounded(limits, cancel, provider.ping()).await
}
