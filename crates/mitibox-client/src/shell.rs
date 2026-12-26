//! Client-side handle for an interactive container PTY shell stream.
//!
//! Intentionally performs no terminal rendering and carries no dependency on Kithyard or Podman.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use mitibox_protocol::{
    ApiError, EnvironmentId, ErrorCode, Frame, Request, Response, RunGeneration, ShellCloseReason,
    ShellId, ShellMode, ShellSignal,
};
use tokio::sync::mpsc;

use crate::stream::{ClientConn, StreamEvent, StreamInit, StreamSharedState};
use crate::ClientError;

/// Event received from an attached interactive shell session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    Output(Vec<u8>),
    Closed(ShellCloseReason),
}

/// Flow-control configuration for `MitiBoxClient::attach_shell_with_config`.
#[derive(Debug, Clone)]
pub struct ShellSessionConfig {
    /// Automatically replenish daemon send window credits as `next_event()` consumes output.
    /// Set to `false` when simulating a slow reader or driving window updates manually.
    pub auto_window_update: bool,
    /// Optional byte threshold before sending `StreamWindowUpdate`. Defaults to
    /// `max(1, initial_window_bytes / 4)`.
    pub window_update_threshold_bytes: Option<u32>,
}

impl Default for ShellSessionConfig {
    fn default() -> Self {
        Self {
            auto_window_update: true,
            window_update_threshold_bytes: None,
        }
    }
}

/// Live handle to one attached interactive PTY session bound to `(env_id, run_generation, shell_id)`.
pub struct ShellSession {
    conn: Arc<ClientConn>,
    env_id: EnvironmentId,
    run_generation: RunGeneration,
    shell_id: ShellId,
    stream_id: u32,
    mode: ShellMode,
    replay_truncated: bool,
    initial_window_bytes: u32,
    auto_window_update: bool,
    window_update_threshold: u32,
    unacked_read_bytes: u32,
    send_window: Arc<std::sync::atomic::AtomicU64>,
    send_window_notify: Arc<tokio::sync::Notify>,
    shared: Arc<std::sync::Mutex<StreamSharedState>>,
    events_rx: mpsc::UnboundedReceiver<StreamEvent>,
    closed: bool,
    emitted_close: bool,
}

impl ShellSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conn: Arc<ClientConn>,
        env_id: EnvironmentId,
        run_generation: RunGeneration,
        shell_id: ShellId,
        stream_id: u32,
        mode: ShellMode,
        replay_truncated: bool,
        config: ShellSessionConfig,
        init: StreamInit,
    ) -> Self {
        let initial_window_bytes = init.initial_window_bytes;
        let threshold = config
            .window_update_threshold_bytes
            .unwrap_or_else(|| (initial_window_bytes / 4).max(1))
            .max(1);
        Self {
            conn,
            env_id,
            run_generation,
            shell_id,
            stream_id,
            mode,
            replay_truncated,
            initial_window_bytes,
            auto_window_update: config.auto_window_update,
            window_update_threshold: threshold,
            unacked_read_bytes: 0,
            send_window: init.send_window,
            send_window_notify: init.send_window_notify,
            shared: init.shared,
            events_rx: init.events_rx,
            closed: false,
            emitted_close: false,
        }
    }

    pub fn env_id(&self) -> &EnvironmentId {
        &self.env_id
    }

    pub fn run_generation(&self) -> RunGeneration {
        self.run_generation
    }

    pub fn shell_id(&self) -> &ShellId {
        &self.shell_id
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn mode(&self) -> ShellMode {
        self.mode
    }

    pub fn replay_truncated(&self) -> bool {
        self.replay_truncated
    }

    pub fn initial_window_bytes(&self) -> u32 {
        self.initial_window_bytes
    }

    pub fn set_auto_window_update(&mut self, enabled: bool) {
        self.auto_window_update = enabled;
    }

    /// Manually replenish the daemon's outbound window credit for this shell stream.
    pub async fn send_window_update(&mut self, credit_bytes: u32) -> Result<(), ClientError> {
        if credit_bytes == 0 {
            return Ok(());
        }
        let frame = Frame::stream_window_update(self.stream_id, credit_bytes)?;
        self.conn.send_frame(frame).await?;
        self.unacked_read_bytes = self.unacked_read_bytes.saturating_sub(credit_bytes);
        Ok(())
    }

    /// Write raw input bytes to the interactive PTY respecting flow-control credits.
    ///
    /// Never retries or replays failed/uncertain writes.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), ClientError> {
        if self.mode == ShellMode::ReadOnly {
            return Err(ClientError::Api(ApiError::new(
                ErrorCode::WriterConflict,
                "cannot write to a read-only shell attachment",
            )));
        }
        self.write_raw_frame(data).await
    }

    /// Send raw `StreamData` bytes on this stream bypassing only the local `ReadOnly` guard
    /// (useful for verifying daemon-side enforcement against misbehaving clients).
    pub async fn write_raw_frame(&mut self, data: &[u8]) -> Result<(), ClientError> {
        if self.closed {
            return Err(ClientError::ConnectionClosed);
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let avail = loop {
                let notified = self.send_window_notify.notified();
                {
                    let sh = self.shared.lock().expect("stream shared state lock");
                    if sh.conn_closed || sh.cancelled || sh.reset_err.is_some() {
                        self.closed = true;
                        return Err(ClientError::ConnectionClosed);
                    }
                }
                let w = self.send_window.load(Ordering::Acquire);
                if w > 0 {
                    break w;
                }
                notified.await;
            };

            let grant = (data.len() - offset)
                .min(self.conn.max_chunk_bytes)
                .min(avail.min(usize::MAX as u64) as usize);
            self.send_window.fetch_sub(grant as u64, Ordering::AcqRel);
            let frame = Frame::stream_data(self.stream_id, data[offset..offset + grant].to_vec())?;
            if let Err(err) = self.conn.send_frame(frame).await {
                // Do not buffer or replay uncertain input after a failed send.
                self.closed = true;
                return Err(err);
            }
            offset += grant;
        }
        Ok(())
    }

    /// Receive the next output chunk or close notification for this shell attachment.
    pub async fn next_event(&mut self) -> Result<Option<ShellEvent>, ClientError> {
        if self.emitted_close {
            return Ok(None);
        }
        match self.events_rx.recv().await {
            Some(StreamEvent::Data(bytes)) => {
                if self.auto_window_update {
                    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                    self.unacked_read_bytes = self.unacked_read_bytes.saturating_add(len);
                    if self.unacked_read_bytes >= self.window_update_threshold {
                        let credit = self.unacked_read_bytes;
                        self.unacked_read_bytes = 0;
                        let frame = Frame::stream_window_update(self.stream_id, credit)?;
                        let _ = self.conn.send_frame(frame).await;
                    }
                }
                Ok(Some(ShellEvent::Output(bytes)))
            }
            Some(StreamEvent::Reset(api_err)) => {
                let reason = api_err
                    .as_ref()
                    .and_then(ShellCloseReason::from_api_error)
                    .unwrap_or(ShellCloseReason::Cancelled);
                self.closed = true;
                self.emitted_close = true;
                self.conn.unregister_stream(self.stream_id);
                Ok(Some(ShellEvent::Closed(reason)))
            }
            Some(StreamEvent::HalfClose) => {
                self.closed = true;
                self.emitted_close = true;
                self.conn.unregister_stream(self.stream_id);
                Ok(Some(ShellEvent::Closed(ShellCloseReason::Detached)))
            }
            Some(StreamEvent::ConnClosed) | None => {
                self.closed = true;
                self.emitted_close = true;
                self.conn.unregister_stream(self.stream_id);
                Err(ClientError::ConnectionClosed)
            }
        }
    }

    pub async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ClientError> {
        match self
            .conn
            .rpc(Request::ResizeShell {
                env_id: self.env_id.clone(),
                expected_generation: self.run_generation,
                shell_id: self.shell_id.clone(),
                cols,
                rows,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn signal(&mut self, signal: ShellSignal) -> Result<(), ClientError> {
        match self
            .conn
            .rpc(Request::SignalShell {
                env_id: self.env_id.clone(),
                expected_generation: self.run_generation,
                shell_id: self.shell_id.clone(),
                signal,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn interrupt(&mut self) -> Result<(), ClientError> {
        self.signal(ShellSignal::Interrupt).await
    }

    /// Explicitly detach from this shell while leaving the container PTY running.
    pub async fn detach(mut self) -> Result<(), ClientError> {
        self.closed = true;
        self.emitted_close = true;
        self.conn.unregister_stream(self.stream_id);
        match self
            .conn
            .rpc(Request::DetachShell {
                env_id: self.env_id.clone(),
                expected_generation: self.run_generation,
                shell_id: self.shell_id.clone(),
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    /// Cancel this attachment via `StreamReset` while leaving the container PTY running.
    pub async fn cancel(mut self) -> Result<(), ClientError> {
        self.closed = true;
        self.emitted_close = true;
        self.conn.unregister_stream(self.stream_id);
        let frame = Frame::stream_reset(self.stream_id, None)?;
        self.conn.send_frame(frame).await
    }

    /// Explicitly close the container shell session and terminate its process tree.
    pub async fn close(mut self) -> Result<(), ClientError> {
        self.closed = true;
        self.emitted_close = true;
        self.conn.unregister_stream(self.stream_id);
        match self
            .conn
            .rpc(Request::CloseShell {
                env_id: self.env_id.clone(),
                expected_generation: self.run_generation,
                shell_id: self.shell_id.clone(),
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }
}

impl Drop for ShellSession {
    fn drop(&mut self) {
        if !self.closed {
            self.closed = true;
            self.conn.unregister_stream(self.stream_id);
            if let Ok(frame) = Frame::stream_reset(self.stream_id, None) {
                self.conn.try_send_frame(frame);
            }
        }
    }
}
