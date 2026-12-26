//! Multiplexed client-side stream transport and typed `ServiceStream` handle.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use mitibox_protocol::{
    ApiError, EnvironmentId, ErrorCode, Frame, FrameType, Request, RequestEnvelope, Response,
    RunGeneration, ServiceStreamId,
};
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;

use crate::ClientError;

#[derive(Debug)]
pub(crate) enum StreamEvent {
    Data(Vec<u8>),
    HalfClose,
    Reset(Option<ApiError>),
    ConnClosed,
}

#[derive(Debug)]
pub(crate) struct StreamSharedState {
    pub(crate) reset_err: Option<ApiError>,
    pub(crate) conn_closed: bool,
    pub(crate) cancelled: bool,
    pub(crate) reader_done: bool,
    pub(crate) writer_done: bool,
}

impl StreamSharedState {
    fn new() -> Self {
        Self {
            reset_err: None,
            conn_closed: false,
            cancelled: false,
            reader_done: false,
            writer_done: false,
        }
    }
}

pub(crate) struct StreamSlot {
    pub(crate) events_tx: mpsc::UnboundedSender<StreamEvent>,
    pub(crate) send_window: Arc<AtomicU64>,
    pub(crate) send_window_notify: Arc<Notify>,
    pub(crate) shared: Arc<StdMutex<StreamSharedState>>,
}

pub(crate) struct StreamInit {
    pub(crate) events_rx: mpsc::UnboundedReceiver<StreamEvent>,
    pub(crate) send_window: Arc<AtomicU64>,
    pub(crate) send_window_notify: Arc<Notify>,
    pub(crate) shared: Arc<StdMutex<StreamSharedState>>,
    pub(crate) initial_window_bytes: u32,
}

impl StreamInit {
    pub(crate) fn new_pair(initial_window_bytes: u32) -> (StreamSlot, Self) {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let send_window = Arc::new(AtomicU64::new(initial_window_bytes as u64));
        let send_window_notify = Arc::new(Notify::new());
        let shared = Arc::new(StdMutex::new(StreamSharedState::new()));
        (
            StreamSlot {
                events_tx,
                send_window: send_window.clone(),
                send_window_notify: send_window_notify.clone(),
                shared: shared.clone(),
            },
            Self {
                events_rx,
                send_window,
                send_window_notify,
                shared,
                initial_window_bytes,
            },
        )
    }
}

pub(crate) struct ConnState {
    pub(crate) pending_rpcs: HashMap<u64, mpsc::UnboundedSender<Result<Response, ClientError>>>,
    pub(crate) streams: HashMap<u32, StreamSlot>,
    pub(crate) pending_stream_inits: HashMap<u32, StreamInit>,
    pub(crate) closed_err: Option<String>,
}

impl ConnState {
    pub(crate) fn new() -> Self {
        Self {
            pending_rpcs: HashMap::new(),
            streams: HashMap::new(),
            pending_stream_inits: HashMap::new(),
            closed_err: None,
        }
    }
}

pub(crate) struct ClientConn {
    pub(crate) writer_tx: mpsc::Sender<Frame>,
    pub(crate) next_request_id: AtomicU64,
    pub(crate) state: StdMutex<ConnState>,
    pub(crate) max_chunk_bytes: usize,
    pub(crate) reader_task: StdMutex<Option<JoinHandle<()>>>,
    pub(crate) writer_task: StdMutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for ClientConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientConn")
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .finish()
    }
}

impl ClientConn {
    pub(crate) fn route_stream_frame(&self, frame: Frame) {
        let mut guard = self.state.lock().expect("client conn state lock");
        let stream_id = frame.stream_id;
        match frame.frame_type {
            FrameType::StreamData => {
                if let Some(slot) = guard.streams.get(&stream_id) {
                    let _ = slot.events_tx.send(StreamEvent::Data(frame.payload));
                }
            }
            FrameType::StreamHalfClose => {
                if let Some(slot) = guard.streams.get(&stream_id) {
                    let _ = slot.events_tx.send(StreamEvent::HalfClose);
                }
            }
            FrameType::StreamReset => {
                let parsed_err = if frame.payload.is_empty() {
                    None
                } else {
                    serde_json::from_slice::<ApiError>(&frame.payload).ok()
                };
                if let Some(slot) = guard.streams.remove(&stream_id) {
                    {
                        let mut sh = slot.shared.lock().expect("stream shared state lock");
                        sh.reset_err = parsed_err.clone();
                    }
                    slot.send_window_notify.notify_waiters();
                    let _ = slot.events_tx.send(StreamEvent::Reset(parsed_err));
                }
                guard.pending_stream_inits.remove(&stream_id);
            }
            FrameType::StreamWindowUpdate => {
                if let Ok(credit) = frame.window_credit() {
                    if let Some(slot) = guard.streams.get(&stream_id) {
                        slot.send_window.fetch_add(credit as u64, Ordering::AcqRel);
                        slot.send_window_notify.notify_one();
                    }
                }
            }
            FrameType::ControlJson => {}
        }
    }

    pub(crate) fn fail_all(&self, reason: String) {
        let mut guard = self.state.lock().expect("client conn state lock");
        if guard.closed_err.is_none() {
            guard.closed_err = Some(reason);
        }
        for (_id, tx) in guard.pending_rpcs.drain() {
            let _ = tx.send(Err(ClientError::ConnectionClosed));
        }
        for (_sid, slot) in guard.streams.drain() {
            {
                let mut sh = slot.shared.lock().expect("stream shared state lock");
                sh.conn_closed = true;
            }
            slot.send_window_notify.notify_waiters();
            let _ = slot.events_tx.send(StreamEvent::ConnClosed);
        }
        guard.pending_stream_inits.clear();
    }

    pub(crate) fn unregister_stream(&self, stream_id: u32) {
        let mut guard = self.state.lock().expect("client conn state lock");
        guard.streams.remove(&stream_id);
        guard.pending_stream_inits.remove(&stream_id);
    }

    pub(crate) async fn send_frame(&self, frame: Frame) -> Result<(), ClientError> {
        self.writer_tx
            .send(frame)
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }

    pub(crate) fn try_send_frame(&self, frame: Frame) {
        let _ = self.write_tx_try_send(frame);
    }

    fn write_tx_try_send(&self, frame: Frame) -> Result<(), mpsc::error::TrySendError<Frame>> {
        self.writer_tx.try_send(frame)
    }

    pub(crate) async fn send_request(
        &self,
        request: Request,
    ) -> Result<(u64, mpsc::UnboundedReceiver<Result<Response, ClientError>>), ClientError> {
        let req_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut guard = self.state.lock().expect("client conn state lock");
            if guard.closed_err.is_some() {
                return Err(ClientError::ConnectionClosed);
            }
            guard.pending_rpcs.insert(req_id, tx);
        }
        let envelope = RequestEnvelope {
            request_id: req_id,
            request,
        };
        let frame = match Frame::control_json(&envelope) {
            Ok(f) => f,
            Err(err) => {
                self.remove_pending_rpc(req_id);
                return Err(ClientError::Frame(err));
            }
        };
        if self.writer_tx.send(frame).await.is_err() {
            self.remove_pending_rpc(req_id);
            return Err(ClientError::ConnectionClosed);
        }
        Ok((req_id, rx))
    }

    pub(crate) fn remove_pending_rpc(&self, req_id: u64) {
        self.state
            .lock()
            .expect("client conn state lock")
            .pending_rpcs
            .remove(&req_id);
    }

    pub(crate) fn take_stream_init(&self, stream_id: u32) -> Option<StreamInit> {
        self.state
            .lock()
            .expect("client conn state lock")
            .pending_stream_inits
            .remove(&stream_id)
    }

    pub(crate) async fn rpc(&self, request: Request) -> Result<Response, ClientError> {
        let (req_id, mut rx) = self.send_request(request).await?;
        let res = rx.recv().await.unwrap_or(Err(ClientError::ConnectionClosed));
        self.remove_pending_rpc(req_id);
        res
    }
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        if let Ok(mut rt) = self.reader_task.lock() {
            if let Some(handle) = rt.take() {
                handle.abort();
            }
        }
        if let Ok(mut wt) = self.writer_task.lock() {
            if let Some(handle) = wt.take() {
                handle.abort();
            }
        }
    }
}

/// Shared lifetime guard ensuring `StreamReset` is sent only when a stream is completely dropped
/// before finishing cleanly (so dropping just the write half after `half_close()` keeps reads alive).
struct StreamDropGuard {
    conn: Arc<ClientConn>,
    stream_id: u32,
    shared: Arc<StdMutex<StreamSharedState>>,
}

impl fmt::Debug for StreamDropGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamDropGuard")
            .field("stream_id", &self.stream_id)
            .finish()
    }
}

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        let should_reset = {
            let sh = self.shared.lock().expect("stream shared state lock");
            !sh.cancelled
                && !sh.conn_closed
                && sh.reset_err.is_none()
                && !(sh.reader_done && sh.writer_done)
        };
        if should_reset {
            if let Ok(frame) = Frame::stream_reset(self.stream_id, None) {
                let _ = self.conn.writer_tx.try_send(frame);
            }
        }
        self.conn.unregister_stream(self.stream_id);
    }
}

/// Immutable target metadata binding a stream strictly to one environment, generation, and port.
#[derive(Debug, Clone)]
struct StreamMeta {
    service_stream_id: ServiceStreamId,
    env_id: EnvironmentId,
    run_generation: RunGeneration,
    internal_port: u16,
    stream_id: u32,
}

/// Bidirectional byte stream connected strictly to `127.0.0.1:<internal_port>` inside one
/// environment's private offline network namespace.
#[derive(Debug)]
pub struct ServiceStream {
    reader: ServiceStreamReader,
    writer: ServiceStreamWriter,
}

impl ServiceStream {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        conn: Arc<ClientConn>,
        service_stream_id: ServiceStreamId,
        env_id: EnvironmentId,
        run_generation: RunGeneration,
        internal_port: u16,
        stream_id: u32,
        init: StreamInit,
    ) -> Self {
        let meta = StreamMeta {
            service_stream_id,
            env_id,
            run_generation,
            internal_port,
            stream_id,
        };
        let guard = Arc::new(StreamDropGuard {
            conn: conn.clone(),
            stream_id,
            shared: init.shared.clone(),
        });
        let refill_threshold = (init.initial_window_bytes as u64 / 4).max(1);
        let reader = ServiceStreamReader {
            conn: conn.clone(),
            meta: meta.clone(),
            events_rx: init.events_rx,
            shared: init.shared.clone(),
            guard: guard.clone(),
            pending: VecDeque::new(),
            consumed_since_update: 0,
            refill_threshold,
            eof: false,
        };
        let writer = ServiceStreamWriter {
            conn,
            meta,
            send_window: init.send_window,
            send_window_notify: init.send_window_notify,
            shared: init.shared,
            guard,
            half_closed: false,
        };
        Self { reader, writer }
    }

    pub fn service_stream_id(&self) -> &ServiceStreamId {
        &self.reader.meta.service_stream_id
    }

    pub fn env_id(&self) -> &EnvironmentId {
        &self.reader.meta.env_id
    }

    pub fn run_generation(&self) -> RunGeneration {
        self.reader.meta.run_generation
    }

    pub fn internal_port(&self) -> u16 {
        self.reader.meta.internal_port
    }

    pub fn stream_id(&self) -> u32 {
        self.reader.meta.stream_id
    }

    pub fn split(self) -> (ServiceStreamReader, ServiceStreamWriter) {
        (self.reader, self.writer)
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ClientError> {
        self.reader.read(buf).await
    }

    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        self.reader.read_chunk().await
    }

    pub async fn read_to_end(&mut self) -> Result<Vec<u8>, ClientError> {
        self.reader.read_to_end().await
    }

    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, ClientError> {
        self.writer.write(buf).await
    }

    pub async fn write_all(&mut self, buf: &[u8]) -> Result<(), ClientError> {
        self.writer.write_all(buf).await
    }

    pub async fn half_close(&mut self) -> Result<(), ClientError> {
        self.writer.half_close().await
    }

    pub async fn cancel(self) -> Result<(), ClientError> {
        let already = {
            let mut sh = self.reader.shared.lock().expect("stream shared state lock");
            let already = sh.cancelled || sh.conn_closed || sh.reset_err.is_some();
            sh.cancelled = true;
            already
        };
        self.reader.conn.unregister_stream(self.reader.meta.stream_id);
        if !already {
            let frame = Frame::stream_reset(self.reader.meta.stream_id, None)?;
            self.reader
                .conn
                .writer_tx
                .send(frame)
                .await
                .map_err(|_| ClientError::ConnectionClosed)?;
        }
        Ok(())
    }
}

/// Read half of a `ServiceStream`.
#[derive(Debug)]
pub struct ServiceStreamReader {
    conn: Arc<ClientConn>,
    meta: StreamMeta,
    events_rx: mpsc::UnboundedReceiver<StreamEvent>,
    shared: Arc<StdMutex<StreamSharedState>>,
    #[allow(dead_code)]
    guard: Arc<StreamDropGuard>,
    pending: VecDeque<u8>,
    consumed_since_update: u64,
    refill_threshold: u64,
    eof: bool,
}

impl ServiceStreamReader {
    pub fn service_stream_id(&self) -> &ServiceStreamId {
        &self.meta.service_stream_id
    }

    pub fn env_id(&self) -> &EnvironmentId {
        &self.meta.env_id
    }

    pub fn run_generation(&self) -> RunGeneration {
        self.meta.run_generation
    }

    pub fn internal_port(&self) -> u16 {
        self.meta.internal_port
    }

    pub fn stream_id(&self) -> u32 {
        self.meta.stream_id
    }

    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ClientError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.pending.is_empty() {
            let Some(chunk) = self.read_chunk_raw().await? else {
                return Ok(0);
            };
            self.pending.extend(chunk);
        }
        let n = buf.len().min(self.pending.len());
        for slot in &mut buf[..n] {
            *slot = self.pending.pop_front().expect("checked pending len");
        }
        self.credit_consumed(n as u64).await?;
        Ok(n)
    }

    pub async fn read_chunk(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if !self.pending.is_empty() {
            let out: Vec<u8> = self.pending.drain(..).collect();
            self.credit_consumed(out.len() as u64).await?;
            return Ok(Some(out));
        }
        let Some(chunk) = self.read_chunk_raw().await? else {
            return Ok(None);
        };
        self.credit_consumed(chunk.len() as u64).await?;
        Ok(Some(chunk))
    }

    pub async fn read_to_end(&mut self) -> Result<Vec<u8>, ClientError> {
        let mut out = Vec::new();
        while let Some(chunk) = self.read_chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    async fn read_chunk_raw(&mut self) -> Result<Option<Vec<u8>>, ClientError> {
        if self.eof {
            return Ok(None);
        }
        match self.events_rx.recv().await {
            Some(StreamEvent::Data(bytes)) => Ok(Some(bytes)),
            Some(StreamEvent::HalfClose) => {
                self.eof = true;
                self.shared.lock().expect("stream shared state lock").reader_done = true;
                Ok(None)
            }
            Some(StreamEvent::Reset(Some(err))) => {
                self.eof = true;
                self.shared.lock().expect("stream shared state lock").reader_done = true;
                Err(ClientError::Api(err))
            }
            Some(StreamEvent::Reset(None)) => {
                self.eof = true;
                self.shared.lock().expect("stream shared state lock").reader_done = true;
                Err(ClientError::Api(ApiError::new(
                    ErrorCode::Cancelled,
                    "service stream was reset by daemon",
                )))
            }
            Some(StreamEvent::ConnClosed) | None => {
                self.eof = true;
                self.shared.lock().expect("stream shared state lock").reader_done = true;
                let reset_err = self
                    .shared
                    .lock()
                    .expect("stream shared state lock")
                    .reset_err
                    .clone();
                if let Some(err) = reset_err {
                    Err(ClientError::Api(err))
                } else {
                    Err(ClientError::ConnectionClosed)
                }
            }
        }
    }

    async fn credit_consumed(&mut self, bytes: u64) -> Result<(), ClientError> {
        self.consumed_since_update = self.consumed_since_update.saturating_add(bytes);
        if self.consumed_since_update >= self.refill_threshold {
            let refill = self.consumed_since_update.min(u32::MAX as u64) as u32;
            self.consumed_since_update -= refill as u64;
            let frame = Frame::stream_window_update(self.meta.stream_id, refill)?;
            let _ = self.conn.writer_tx.send(frame).await;
        }
        Ok(())
    }
}

/// Write half of a `ServiceStream`.
#[derive(Debug)]
pub struct ServiceStreamWriter {
    conn: Arc<ClientConn>,
    meta: StreamMeta,
    send_window: Arc<AtomicU64>,
    send_window_notify: Arc<Notify>,
    shared: Arc<StdMutex<StreamSharedState>>,
    #[allow(dead_code)]
    guard: Arc<StreamDropGuard>,
    half_closed: bool,
}

impl ServiceStreamWriter {
    pub fn service_stream_id(&self) -> &ServiceStreamId {
        &self.meta.service_stream_id
    }

    pub fn env_id(&self) -> &EnvironmentId {
        &self.meta.env_id
    }

    pub fn run_generation(&self) -> RunGeneration {
        self.meta.run_generation
    }

    pub fn internal_port(&self) -> u16 {
        self.meta.internal_port
    }

    pub fn stream_id(&self) -> u32 {
        self.meta.stream_id
    }

    pub async fn write(&mut self, buf: &[u8]) -> Result<usize, ClientError> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.half_closed {
            return Err(ClientError::Api(ApiError::new(
                ErrorCode::InvalidRequest,
                "cannot write to a half-closed service stream",
            )));
        }

        let avail = loop {
            let notified = self.send_window_notify.notified();
            {
                let sh = self.shared.lock().expect("stream shared state lock");
                if let Some(ref err) = sh.reset_err {
                    return Err(ClientError::Api(err.clone()));
                }
                if sh.cancelled {
                    return Err(ClientError::Api(ApiError::new(
                        ErrorCode::Cancelled,
                        "service stream cancelled",
                    )));
                }
                if sh.conn_closed {
                    return Err(ClientError::ConnectionClosed);
                }
            }
            let w = self.send_window.load(Ordering::Acquire);
            if w > 0 {
                break w;
            }
            notified.await;
        };

        let to_send = buf
            .len()
            .min(self.conn.max_chunk_bytes)
            .min(avail.min(usize::MAX as u64) as usize);
        self.send_window.fetch_sub(to_send as u64, Ordering::AcqRel);
        let frame = Frame::stream_data(self.meta.stream_id, buf[..to_send].to_vec())?;
        self.conn
            .writer_tx
            .send(frame)
            .await
            .map_err(|_| ClientError::ConnectionClosed)?;
        Ok(to_send)
    }

    pub async fn write_all(&mut self, mut buf: &[u8]) -> Result<(), ClientError> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            buf = &buf[n..];
        }
        Ok(())
    }

    pub async fn half_close(&mut self) -> Result<(), ClientError> {
        if self.half_closed {
            return Ok(());
        }
        self.half_closed = true;
        self.shared
            .lock()
            .expect("stream shared state lock")
            .writer_done = true;
        let frame = Frame::stream_half_close(self.meta.stream_id)?;
        self.conn
            .writer_tx
            .send(frame)
            .await
            .map_err(|_| ClientError::ConnectionClosed)?;
        Ok(())
    }

    pub async fn cancel(&mut self) -> Result<(), ClientError> {
        let already = {
            let mut sh = self.shared.lock().expect("stream shared state lock");
            let already = sh.cancelled || sh.conn_closed || sh.reset_err.is_some();
            sh.cancelled = true;
            self.half_closed = true;
            already
        };
        self.send_window_notify.notify_waiters();
        self.conn.unregister_stream(self.meta.stream_id);
        if !already {
            let frame = Frame::stream_reset(self.meta.stream_id, None)?;
            self.conn
                .writer_tx
                .send(frame)
                .await
                .map_err(|_| ClientError::ConnectionClosed)?;
        }
        Ok(())
    }
}
