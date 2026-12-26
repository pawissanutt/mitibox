//! Bounded active internal service stream tracking and async bidirectional bridge.
//!
//! Enforces per-environment (`ResourceProfile.max_service_streams`) and daemon-wide
//! (`DaemonConfig.max_total_service_streams`) stream caps via RAII permits, preserves
//! true bidirectional TCP half-close and flow-control backpressure, and immediately
//! tears down active container sockets upon environment stop, delete, or generation change.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use mitibox_protocol::{ApiError, EnvironmentId, ErrorCode, Frame};
use mitibox_runtime::{RuntimeServiceStreamHandle, RuntimeServiceTransport};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, watch, Notify};

use crate::access::{AccessLease, InvalidationReason};

/// Tracks active internal service streams per environment and across the daemon.
#[derive(Debug)]
pub struct ServiceStreamLimiter {
    inner: Mutex<LimiterState>,
}

#[derive(Debug)]
struct LimiterState {
    per_env: HashMap<EnvironmentId, u16>,
    total: usize,
    global_max: usize,
}

impl ServiceStreamLimiter {
    pub fn new(global_max: usize) -> Self {
        Self {
            inner: Mutex::new(LimiterState {
                per_env: HashMap::new(),
                total: 0,
                global_max: global_max.max(1),
            }),
        }
    }

    /// Atomically acquire one service stream slot against both per-environment and global limits.
    pub fn try_acquire(
        self: &Arc<Self>,
        env_id: EnvironmentId,
        env_max: u16,
    ) -> Result<ServiceStreamPermit, ApiError> {
        let mut state = self.inner.lock().expect("service stream limiter lock");
        if state.total >= state.global_max {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "daemon active service stream limit ({}) reached",
                    state.global_max
                ),
            )
            .with_detail("limit_scope", "global")
            .with_detail("limit", state.global_max.to_string()));
        }
        let current_env = state.per_env.get(&env_id).copied().unwrap_or(0);
        if current_env >= env_max {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "environment '{env_id}' active service stream limit ({env_max}) reached"
                ),
            )
            .with_detail("limit_scope", "environment")
            .with_detail("limit", env_max.to_string()));
        }
        state.total += 1;
        state.per_env.insert(env_id.clone(), current_env + 1);
        Ok(ServiceStreamPermit {
            limiter: self.clone(),
            env_id,
        })
    }

    pub fn active_count_for_env(&self, env_id: &EnvironmentId) -> u16 {
        self.inner
            .lock()
            .expect("service stream limiter lock")
            .per_env
            .get(env_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn total_active(&self) -> usize {
        self.inner
            .lock()
            .expect("service stream limiter lock")
            .total
    }
}

/// RAII permit releasing both per-environment and global stream slots on drop.
#[derive(Debug)]
pub struct ServiceStreamPermit {
    limiter: Arc<ServiceStreamLimiter>,
    env_id: EnvironmentId,
}

impl Drop for ServiceStreamPermit {
    fn drop(&mut self) {
        let mut state = self.limiter.inner.lock().expect("service stream limiter lock");
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_env.get_mut(&self.env_id) {
            if *count <= 1 {
                state.per_env.remove(&self.env_id);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Opened runtime service stream paired with its active access lease and capacity permit.
#[derive(Debug)]
pub struct OpenedServiceStream {
    pub handle: RuntimeServiceStreamHandle,
    pub lease: AccessLease,
    pub permit: ServiceStreamPermit,
    pub initial_window_bytes: u32,
}

/// Frame events forwarded from the connection reader loop to a stream bridge task.
#[derive(Debug)]
pub enum InboundStreamMsg {
    Data(Vec<u8>),
    HalfClose,
    Reset,
}

/// Shared per-stream ingress and flow-control state held by the connection reader loop.
#[derive(Debug)]
pub struct ServiceStreamIngress {
    pub inbound_tx: mpsc::UnboundedSender<InboundStreamMsg>,
    pub recv_window: Arc<AtomicU64>,
    pub send_window: Arc<AtomicU64>,
    pub send_window_notify: Arc<Notify>,
    pub client_half_closed: bool,
}

enum BackendReader {
    Tcp(tokio::net::tcp::OwnedReadHalf),
    Unix(tokio::net::unix::OwnedReadHalf),
}

enum BackendWriter {
    Tcp(tokio::net::tcp::OwnedWriteHalf),
    Unix(tokio::net::unix::OwnedWriteHalf),
}

impl AsyncRead for BackendReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(r) => Pin::new(r).poll_read(cx, buf),
            Self::Unix(r) => Pin::new(r).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BackendWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_write(cx, buf),
            Self::Unix(w) => Pin::new(w).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_flush(cx),
            Self::Unix(w) => Pin::new(w).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(w) => Pin::new(w).poll_shutdown(cx),
            Self::Unix(w) => Pin::new(w).poll_shutdown(cx),
        }
    }
}

fn split_transport(
    transport: RuntimeServiceTransport,
) -> Result<(BackendReader, BackendWriter), ApiError> {
    match transport {
        RuntimeServiceTransport::Tcp(std_tcp) => {
            std_tcp.set_nonblocking(true).map_err(|e| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("failed to configure container TCP stream: {e}"),
                )
            })?;
            let _ = std_tcp.set_nodelay(true);
            let tokio_tcp = tokio::net::TcpStream::from_std(std_tcp).map_err(|e| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("failed to register container TCP stream: {e}"),
                )
            })?;
            let (r, w) = tokio_tcp.into_split();
            Ok((BackendReader::Tcp(r), BackendWriter::Tcp(w)))
        }
        RuntimeServiceTransport::Unix(std_unix) => {
            std_unix.set_nonblocking(true).map_err(|e| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("failed to configure simulated service stream: {e}"),
                )
            })?;
            let tokio_unix = tokio::net::UnixStream::from_std(std_unix).map_err(|e| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("failed to register simulated service stream: {e}"),
                )
            })?;
            let (r, w) = tokio_unix.into_split();
            Ok((BackendReader::Unix(r), BackendWriter::Unix(w)))
        }
    }
}

fn invalidation_to_api_error(reason: InvalidationReason) -> ApiError {
    match reason {
        InvalidationReason::EnvironmentStopped => ApiError::new(
            ErrorCode::ServiceUnavailable,
            "environment stopped; active service stream invalidated",
        )
        .with_detail("reason", "environment_stopped"),
        InvalidationReason::GenerationChanged => ApiError::new(
            ErrorCode::StaleGeneration,
            "environment generation changed; active service stream invalidated",
        )
        .with_detail("reason", "generation_changed"),
        InvalidationReason::EnvironmentDeleted => ApiError::new(
            ErrorCode::ServiceUnavailable,
            "environment deleted; active service stream invalidated",
        )
        .with_detail("reason", "environment_deleted"),
    }
}

struct CloseGuard {
    stream_id: u32,
    on_closed: Arc<dyn Fn(u32) + Send + Sync>,
}

impl Drop for CloseGuard {
    fn drop(&mut self) {
        (self.on_closed)(self.stream_id);
    }
}

enum HalfOutcome {
    Done,
    ClientReset,
    WriterClosed,
    BackendError(String),
}

/// Bridge one multiplexed client wire stream to one connected container loopback socket.
///
/// The caller must send `Response::OpenServiceStream` on `writer_tx` BEFORE spawning this task
/// so clients never observe stream frames ahead of the open response.
#[allow(clippy::too_many_arguments)]
pub async fn run_service_stream_bridge(
    stream_id: u32,
    opened: OpenedServiceStream,
    max_chunk_bytes: u32,
    writer_tx: mpsc::Sender<Frame>,
    mut inbound_rx: mpsc::UnboundedReceiver<InboundStreamMsg>,
    recv_window: Arc<AtomicU64>,
    send_window: Arc<AtomicU64>,
    send_window_notify: Arc<Notify>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_closed: Arc<dyn Fn(u32) + Send + Sync>,
) {
    let _close_guard = CloseGuard {
        stream_id,
        on_closed,
    };
    let OpenedServiceStream {
        handle,
        mut lease,
        permit: _permit,
        initial_window_bytes,
    } = opened;

    let (mut backend_reader, mut backend_writer) = match split_transport(handle.transport) {
        Ok(pair) => pair,
        Err(err) => {
            if let Ok(reset) = Frame::stream_reset(stream_id, Some(&err)) {
                let _ = writer_tx.send(reset).await;
            }
            return;
        }
    };

    // Guard against invalidation occurring between open completion and bridge startup.
    if let Some(reason) = lease.invalidation_reason() {
        let err = invalidation_to_api_error(reason);
        if let Ok(reset) = Frame::stream_reset(stream_id, Some(&err)) {
            let _ = writer_tx.send(reset).await;
        }
        return;
    }

    let refill_threshold = (initial_window_bytes as u64 / 4).max(1);
    let in_writer_tx = writer_tx.clone();
    let mut inbound_task = tokio::spawn(async move {
        let mut consumed_since_update: u64 = 0;
        while let Some(msg) = inbound_rx.recv().await {
            match msg {
                InboundStreamMsg::Data(bytes) => {
                    if let Err(err) = backend_writer.write_all(&bytes).await {
                        return HalfOutcome::BackendError(format!(
                            "service write failed: {err}"
                        ));
                    }
                    consumed_since_update = consumed_since_update.saturating_add(bytes.len() as u64);
                    if consumed_since_update >= refill_threshold {
                        // Replenish recv_window BEFORE sending StreamWindowUpdate to the client.
                        let refill = consumed_since_update.min(u32::MAX as u64) as u32;
                        recv_window.fetch_add(refill as u64, Ordering::AcqRel);
                        consumed_since_update -= refill as u64;
                        if let Ok(win_frame) = Frame::stream_window_update(stream_id, refill) {
                            if in_writer_tx.send(win_frame).await.is_err() {
                                return HalfOutcome::WriterClosed;
                            }
                        }
                    }
                }
                InboundStreamMsg::HalfClose => {
                    if consumed_since_update > 0 {
                        let refill = consumed_since_update.min(u32::MAX as u64) as u32;
                        recv_window.fetch_add(refill as u64, Ordering::AcqRel);
                        if let Ok(win_frame) = Frame::stream_window_update(stream_id, refill) {
                            if in_writer_tx.send(win_frame).await.is_err() {
                                return HalfOutcome::WriterClosed;
                            }
                        }
                    }
                    // True TCP half-close: sends FIN to container while outbound keeps reading.
                    let _ = backend_writer.shutdown().await;
                    return HalfOutcome::Done;
                }
                InboundStreamMsg::Reset => {
                    return HalfOutcome::ClientReset;
                }
            }
        }
        HalfOutcome::Done
    });

    let out_writer_tx = writer_tx.clone();
    let max_chunk = (max_chunk_bytes as usize).max(1);
    let mut outbound_task = tokio::spawn(async move {
        let mut buf = vec![0u8; max_chunk];
        loop {
            let avail = loop {
                let notified = send_window_notify.notified();
                let w = send_window.load(Ordering::Acquire);
                if w > 0 {
                    break w;
                }
                notified.await;
            };
            let to_read = max_chunk.min(avail.min(usize::MAX as u64) as usize);
            match backend_reader.read(&mut buf[..to_read]).await {
                Ok(0) => {
                    if let Ok(eof) = Frame::stream_half_close(stream_id) {
                        if out_writer_tx.send(eof).await.is_err() {
                            return HalfOutcome::WriterClosed;
                        }
                    }
                    return HalfOutcome::Done;
                }
                Ok(n) => {
                    send_window.fetch_sub(n as u64, Ordering::AcqRel);
                    let Ok(frame) = Frame::stream_data(stream_id, buf[..n].to_vec()) else {
                        return HalfOutcome::BackendError("failed to frame service output".into());
                    };
                    if out_writer_tx.send(frame).await.is_err() {
                        return HalfOutcome::WriterClosed;
                    }
                }
                Err(err) => {
                    return HalfOutcome::BackendError(format!("service read failed: {err}"));
                }
            }
        }
    });

    let mut inbound_done = false;
    let mut outbound_done = false;
    let mut reset_to_send: Option<ApiError> = None;

    while !(inbound_done && outbound_done) {
        tokio::select! {
            reason = lease.wait_invalidated() => {
                let err = match reason {
                    Some(r) => invalidation_to_api_error(r),
                    None => ApiError::new(
                        ErrorCode::ServiceUnavailable,
                        "service access lease ended",
                    ),
                };
                reset_to_send = Some(err);
                break;
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = &mut inbound_task, if !inbound_done => {
                inbound_done = true;
                match res {
                    Ok(HalfOutcome::Done) => {}
                    Ok(HalfOutcome::ClientReset) | Ok(HalfOutcome::WriterClosed) => break,
                    Ok(HalfOutcome::BackendError(msg)) => {
                        reset_to_send = Some(ApiError::new(ErrorCode::ServiceUnavailable, msg));
                        break;
                    }
                    Err(_) => {
                        reset_to_send = Some(ApiError::new(ErrorCode::Internal, "service ingress task failed"));
                        break;
                    }
                }
            }
            res = &mut outbound_task, if !outbound_done => {
                outbound_done = true;
                match res {
                    Ok(HalfOutcome::Done) => {}
                    Ok(HalfOutcome::ClientReset) | Ok(HalfOutcome::WriterClosed) => break,
                    Ok(HalfOutcome::BackendError(msg)) => {
                        reset_to_send = Some(ApiError::new(ErrorCode::ServiceUnavailable, msg));
                        break;
                    }
                    Err(_) => {
                        reset_to_send = Some(ApiError::new(ErrorCode::Internal, "service egress task failed"));
                        break;
                    }
                }
            }
        }
    }

    if !inbound_done {
        inbound_task.abort();
        let _ = inbound_task.await;
    }
    if !outbound_done {
        outbound_task.abort();
        let _ = outbound_task.await;
    }

    if let Some(err) = reset_to_send {
        if let Ok(reset) = Frame::stream_reset(stream_id, Some(&err)) {
            let _ = writer_tx.send(reset).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_enforces_per_env_and_global_caps_and_releases_on_drop() {
        let limiter = Arc::new(ServiceStreamLimiter::new(3));
        let env_a = EnvironmentId::parse("env_1111111111111111").unwrap();
        let env_b = EnvironmentId::parse("env_2222222222222222").unwrap();

        let p_a1 = limiter.try_acquire(env_a.clone(), 2).unwrap();
        let p_a2 = limiter.try_acquire(env_a.clone(), 2).unwrap();
        assert_eq!(limiter.active_count_for_env(&env_a), 2);
        assert_eq!(limiter.total_active(), 2);

        let err_env = limiter.try_acquire(env_a.clone(), 2).unwrap_err();
        assert_eq!(err_env.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            err_env.details.get("limit_scope").map(String::as_str),
            Some("environment")
        );

        let p_b1 = limiter.try_acquire(env_b.clone(), 2).unwrap();
        assert_eq!(limiter.total_active(), 3);

        let err_global = limiter.try_acquire(env_b.clone(), 2).unwrap_err();
        assert_eq!(err_global.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            err_global.details.get("limit_scope").map(String::as_str),
            Some("global")
        );

        drop(p_a1);
        assert_eq!(limiter.active_count_for_env(&env_a), 1);
        assert_eq!(limiter.total_active(), 2);

        drop(p_a2);
        drop(p_b1);
        assert_eq!(limiter.active_count_for_env(&env_a), 0);
        assert_eq!(limiter.active_count_for_env(&env_b), 0);
        assert_eq!(limiter.total_active(), 0);
    }
}
