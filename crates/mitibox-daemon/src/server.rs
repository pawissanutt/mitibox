use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::{ImportSnapshotUploadReady, ResponseOutcome};
use mitibox_protocol::{
    negotiate_version, ApiError, CancelOperationResponse, Capability, EnvironmentId, ErrorCode,
    Frame, FrameLimits, FrameType, ImportSnapshotRequest, OpenServiceStreamRequest,
    OpenServiceStreamResponse, Request, RequestEnvelope, Response, ResponseEnvelope, RunGeneration,
    ServerHello, CONTROL_STREAM_ID, MAX_FRAME_PAYLOAD_BYTES, MIN_SUPPORTED_MINOR, PROTOCOL_VERSION,
};
use mitibox_runtime::{
    RuntimeAdapter, RuntimeImportSnapshot, RuntimeInstanceId, RuntimeOpenServiceStream,
    RuntimeOpenShell,
};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::access::AccessLease;
use crate::capacity::{CapacityUsage, HostCapacityLimits};
use crate::lifecycle::{DaemonError, LifecycleManager};
use crate::services::{run_service_stream_bridge, InboundStreamMsg, ServiceStreamIngress};
use crate::socket::{current_euid, verify_peer_uid, PrivateUnixSocket};

const RECENTLY_CLOSED_CAP: usize = 256;
const WRITER_QUEUE_CAP: usize = 256;

/// Configuration for `MitiBoxDaemon`.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub daemon_version: String,
    pub max_connections: usize,
    pub max_total_service_streams: usize,
    pub handshake_timeout: Duration,
    pub max_operation_journal_entries: usize,
    /// Optional private `0700` state directory for durable daemon state.
    /// Defaults to `runtime.state_dir()` when `None` (or ephemeral in-memory mode if both are `None`).
    pub state_dir: Option<PathBuf>,
    /// Bounded host-level capacity reservation limits across running/uncertain environments.
    pub host_capacity: HostCapacityLimits,
    /// Expected Unix UID of connecting clients. Defaults to the daemon's own effective UID.
    pub expected_uid: Option<u32>,
}

impl DaemonConfig {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            max_connections: 64,
            max_total_service_streams: 256,
            handshake_timeout: Duration::from_secs(5),
            max_operation_journal_entries: 4_096,
            state_dir: None,
            host_capacity: HostCapacityLimits::default(),
            expected_uid: None,
        }
    }
}

/// Handle to a running local MitiBox daemon instance.
pub struct DaemonHandle {
    socket_path: PathBuf,
    lifecycle: Arc<LifecycleManager>,
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl DaemonHandle {
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    pub fn instance_id(&self) -> &RuntimeInstanceId {
        self.lifecycle.instance_id()
    }

    pub async fn reserved_capacity(&self) -> CapacityUsage {
        self.lifecycle.reserved_capacity().await
    }

    pub async fn reconciliation_warnings(&self) -> Vec<String> {
        self.lifecycle.reconciliation_warnings().await
    }

    pub fn subscribe_generation_access(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
    ) -> Option<AccessLease> {
        self.lifecycle.subscribe_generation_access(env_id, generation)
    }

    /// Signal graceful shutdown, drain active connection handlers, and release the socket and
    /// state-directory lockfile.
    ///
    /// Running environments intentionally survive daemon shutdown.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
        drop(self.lifecycle);
    }
}

struct SharedState {
    expected_uid: u32,
    handshake_timeout: Duration,
    lifecycle: Arc<LifecycleManager>,
    connection_permits: Arc<Semaphore>,
}

/// Local Unix-socket daemon speaking the versioned MitiBox protocol.
pub struct MitiBoxDaemon;

impl MitiBoxDaemon {
    /// Lock durable state, bind the private Unix socket, reconcile runtime ownership, and start
    /// accepting same-user local clients.
    ///
    /// Never opens a TCP listener.
    pub async fn start(
        config: DaemonConfig,
        runtime: Arc<dyn RuntimeAdapter>,
    ) -> Result<DaemonHandle, DaemonError> {
        let effective_state_dir = config
            .state_dir
            .clone()
            .or_else(|| runtime.state_dir().map(PathBuf::from));
        let daemon_version = config.daemon_version.clone();
        let lifecycle = Arc::new(LifecycleManager::open(
            daemon_version,
            effective_state_dir.as_deref(),
            config.host_capacity,
            config.max_operation_journal_entries,
            config.max_total_service_streams,
            runtime,
        )?);

        let socket = PrivateUnixSocket::bind(&config.socket_path)?;
        let socket_path = socket.path().to_path_buf();
        let expected_uid = config.expected_uid.unwrap_or_else(current_euid);

        lifecycle.reconcile_on_startup().await?;

        let shared = Arc::new(SharedState {
            expected_uid,
            handshake_timeout: config.handshake_timeout,
            lifecycle: lifecycle.clone(),
            connection_permits: Arc::new(Semaphore::new(config.max_connections.max(1))),
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let join_handle = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                while connections.try_join_next().is_some() {}
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = socket.listener().accept() => {
                        match accepted {
                            Ok((stream, _addr)) => {
                                let Ok(permit) = shared.connection_permits.clone().try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let state = shared.clone();
                                let conn_shutdown = shutdown_rx.clone();
                                connections.spawn(async move {
                                    let _permit = permit;
                                    handle_connection(stream, state, conn_shutdown).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
            drop(socket);
            while connections.join_next().await.is_some() {}
        });

        Ok(DaemonHandle {
            socket_path,
            lifecycle,
            shutdown_tx,
            join_handle,
        })
    }
}

struct UploadIngress {
    inbound_tx: mpsc::UnboundedSender<InboundStreamMsg>,
    recv_window: Arc<AtomicU64>,
    client_half_closed: bool,
}

enum ActiveConnStream {
    Service(ServiceStreamIngress),
    Upload(UploadIngress),
}

#[derive(Default)]
struct ConnectionStreams {
    next_stream_id: u32,
    active: HashMap<u32, ActiveConnStream>,
    recently_closed: VecDeque<u32>,
}

impl ConnectionStreams {
    fn new() -> Self {
        Self {
            next_stream_id: 1,
            active: HashMap::new(),
            recently_closed: VecDeque::new(),
        }
    }

    fn allocate_stream_id(&mut self, max_streams: usize) -> Result<u32, ApiError> {
        if self.active.len() >= max_streams {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!("connection active stream limit ({max_streams}) reached"),
            )
            .with_detail("limit_scope", "connection")
            .with_detail("limit", max_streams.to_string()));
        }
        for _ in 0..1024 {
            let id = self.next_stream_id;
            self.next_stream_id = if id == u32::MAX { 1 } else { id + 1 };
            if id != CONTROL_STREAM_ID
                && !self.active.contains_key(&id)
                && !self.recently_closed.contains(&id)
            {
                return Ok(id);
            }
        }
        Err(ApiError::new(
            ErrorCode::ResourceLimitExceeded,
            "no stream identifiers available on this connection",
        ))
    }

    fn mark_closed(&mut self, stream_id: u32) {
        self.active.remove(&stream_id);
        if !self.recently_closed.contains(&stream_id) {
            if self.recently_closed.len() >= RECENTLY_CLOSED_CAP {
                self.recently_closed.pop_front();
            }
            self.recently_closed.push_back(stream_id);
        }
    }

    fn is_recently_closed(&self, stream_id: u32) -> bool {
        self.recently_closed.contains(&stream_id)
    }
}

struct UploadCloseGuard {
    stream_id: u32,
    streams: Arc<StdMutex<ConnectionStreams>>,
}

impl Drop for UploadCloseGuard {
    fn drop(&mut self) {
        self.streams
            .lock()
            .expect("connection streams lock")
            .mark_closed(self.stream_id);
    }
}

async fn queue_ok(writer_tx: &mpsc::Sender<Frame>, request_id: u64, response: Response) -> Result<(), ()> {
    let envelope = ResponseEnvelope {
        request_id,
        outcome: ResponseOutcome::Ok { response },
    };
    let frame = Frame::control_json(&envelope).map_err(|_| ())?;
    writer_tx.send(frame).await.map_err(|_| ())
}

async fn queue_error(writer_tx: &mpsc::Sender<Frame>, request_id: u64, error: ApiError) -> Result<(), ()> {
    let envelope = ResponseEnvelope::err(request_id, error);
    let frame = Frame::control_json(&envelope).map_err(|_| ())?;
    writer_tx.send(frame).await.map_err(|_| ())
}

async fn handle_connection(
    mut stream: UnixStream,
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // 1. Kernel-authenticated same-user peer check (SO_PEERCRED) BEFORE reading any bytes.
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if verify_peer_uid(state.expected_uid, cred.uid()).is_err() {
        return;
    }

    let rt_limits = state.lifecycle.runtime().info().limits;
    let frame_limits = FrameLimits {
        max_payload_bytes: rt_limits
            .max_frame_payload_bytes
            .min(MAX_FRAME_PAYLOAD_BYTES),
    };
    let max_streams_per_conn = (rt_limits.max_streams_per_connection as usize).max(1);

    // 2. Enforce handshake-first within `handshake_timeout`.
    let hello_frame = tokio::select! {
        _ = shutdown_rx.changed() => return,
        res = timeout(
            state.handshake_timeout,
            read_frame(&mut stream, frame_limits),
        ) => match res {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => return,
            Ok(Err(err)) => {
                let _ = send_error(&mut stream, 0, err.to_api_error()).await;
                return;
            }
            Err(_) => {
                let _ = send_error(
                    &mut stream,
                    0,
                    ApiError::new(ErrorCode::Timeout, "handshake timed out"),
                )
                .await;
                return;
            }
        }
    };

    let Some(hello_env) = decode_control_request(&mut stream, hello_frame).await else {
        return;
    };

    match hello_env.request {
        Request::Hello(hello) => {
            if let Err(err) = hello.validate() {
                let _ = send_error(&mut stream, hello_env.request_id, err.into()).await;
                return;
            }
            let negotiated =
                match negotiate_version(hello.client_version, PROTOCOL_VERSION, MIN_SUPPORTED_MINOR)
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = send_error(&mut stream, hello_env.request_id, err).await;
                        return;
                    }
                };
            let rt_info = state.lifecycle.runtime().info();
            for req_cap in &hello.required_capabilities {
                if !rt_info.capabilities.supports(*req_cap) {
                    let reason = rt_info
                        .capabilities
                        .unsupported_reason(*req_cap)
                        .unwrap_or("not supported by active runtime");
                    let _ = send_error(
                        &mut stream,
                        hello_env.request_id,
                        ApiError::unsupported_capability(*req_cap, reason),
                    )
                    .await;
                    return;
                }
            }
            let status = match state.lifecycle.status().await {
                Ok(s) => s,
                Err(err) => {
                    let _ = send_error(&mut stream, hello_env.request_id, err).await;
                    return;
                }
            };
            let server_hello = ServerHello {
                negotiated_version: negotiated,
                server_version: PROTOCOL_VERSION,
                daemon_version: status.daemon_version,
                runtime: rt_info.health,
                capabilities: rt_info.capabilities,
                limits: rt_info.limits,
            };
            if send_ok(&mut stream, hello_env.request_id, Response::Hello(server_hello))
                .await
                .is_err()
            {
                return;
            }
        }
        _ => {
            let _ = send_error(
                &mut stream,
                hello_env.request_id,
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    "first control message must be 'hello' handshake",
                ),
            )
            .await;
            return;
        }
    }

    // 3. Split socket for multiplexed control RPCs, snapshot uploads, and service streams.
    let (mut read_half, mut write_half) = stream.into_split();
    let (writer_tx, mut writer_rx) = mpsc::channel::<Frame>(WRITER_QUEUE_CAP);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = writer_rx.recv().await {
            if write_frame(&mut write_half, &frame).await.is_err() {
                break;
            }
        }
    });

    let conn_streams = Arc::new(StdMutex::new(ConnectionStreams::new()));
    let mut stream_tasks = tokio::task::JoinSet::new();
    let mut fatal_err: Option<ApiError> = None;

    loop {
        while stream_tasks.try_join_next().is_some() {}
        if *shutdown_rx.borrow() {
            break;
        }
        let frame = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = read_frame(&mut read_half, frame_limits) => match res {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                Err(err) => {
                    fatal_err = Some(err.to_api_error());
                    break;
                }
            }
        };

        if frame.stream_id != CONTROL_STREAM_ID {
            if let Some(err) = route_stream_frame(&conn_streams, frame) {
                fatal_err = Some(err);
                break;
            }
            continue;
        }

        if frame.frame_type != FrameType::ControlJson {
            fatal_err = Some(ApiError::new(
                ErrorCode::MalformedFrame,
                format!(
                    "expected ControlJson on stream 0, received {:?}",
                    frame.frame_type
                ),
            ));
            break;
        }

        let env = match serde_json::from_slice::<RequestEnvelope>(&frame.payload) {
            Ok(env) => env,
            Err(err) => {
                fatal_err = Some(ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("malformed control request JSON: {err}"),
                ));
                break;
            }
        };

        if env.request_id == 0 {
            if queue_error(
                &writer_tx,
                0,
                ApiError::new(ErrorCode::InvalidRequest, "request_id must be >= 1"),
            )
            .await
            .is_err()
            {
                break;
            }
            continue;
        }

        match env.request {
            Request::ImportSnapshot(req) => {
                let fingerprint = Request::ImportSnapshot(req.clone()).canonical_fingerprint();
                if handle_import_snapshot_mux(
                    &writer_tx,
                    &state,
                    &conn_streams,
                    &mut stream_tasks,
                    env.request_id,
                    req,
                    fingerprint,
                    frame_limits,
                    max_streams_per_conn,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            Request::OpenServiceStream(req) => {
                if handle_open_service_stream_mux(
                    &writer_tx,
                    &state,
                    &conn_streams,
                    &mut stream_tasks,
                    &shutdown_rx,
                    env.request_id,
                    req,
                    frame_limits,
                    max_streams_per_conn,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            Request::CreateEnvironment(_)
            | Request::StartEnvironment { .. }
            | Request::StopEnvironment { .. }
            | Request::DeleteEnvironment { .. } => {
                // Spawn mutating lifecycle operations detached so client disconnects leave work
                // running AND concurrent service streams on the same socket stay responsive.
                let state_cl = state.clone();
                let wtx = writer_tx.clone();
                let req_id = env.request_id;
                let req = env.request;
                tokio::spawn(async move {
                    match dispatch_request(&state_cl, req).await {
                        Ok(resp) => {
                            let _ = queue_ok(&wtx, req_id, resp).await;
                        }
                        Err(err) => {
                            let _ = queue_error(&wtx, req_id, err).await;
                        }
                    }
                });
            }
            other => {
                let send_res = match dispatch_request(&state, other).await {
                    Ok(resp) => queue_ok(&writer_tx, env.request_id, resp).await,
                    Err(err) => queue_error(&writer_tx, env.request_id, err).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
        }
    }

    // Abort connection-scoped stream tasks first so all container sockets and permits release
    // immediately without stopping running environments.
    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}

    if let Some(err) = fatal_err {
        let _ = queue_error(&writer_tx, 0, err).await;
    }
    drop(writer_tx);
    let _ = timeout(Duration::from_secs(2), writer_task).await;
}

fn atomic_try_sub(target: &AtomicU64, amount: u64) -> bool {
    let mut cur = target.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_sub(amount) else {
            return false;
        };
        match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn atomic_try_add_bounded(target: &AtomicU64, amount: u64, max: u64) -> bool {
    let mut cur = target.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(amount) else {
            return false;
        };
        if next > max {
            return false;
        }
        match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn route_stream_frame(conn_streams: &Arc<StdMutex<ConnectionStreams>>, frame: Frame) -> Option<ApiError> {
    let mut guard = conn_streams.lock().expect("connection streams lock");
    let stream_id = frame.stream_id;
    let Some(entry) = guard.active.get_mut(&stream_id) else {
        if guard.is_recently_closed(stream_id) {
            return None;
        }
        return Some(ApiError::new(
            ErrorCode::MalformedFrame,
            format!("received frame for unknown stream {stream_id}"),
        ));
    };

    match entry {
        ActiveConnStream::Service(ingress) => match frame.frame_type {
            FrameType::StreamData => {
                if ingress.client_half_closed {
                    return Some(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client sent StreamData after StreamHalfClose",
                    ));
                }
                let chunk_len = frame.payload.len() as u64;
                if !atomic_try_sub(&ingress.recv_window, chunk_len) {
                    return Some(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client exceeded stream flow-control window",
                    ));
                }
                let _ = ingress
                    .inbound_tx
                    .send(InboundStreamMsg::Data(frame.payload));
                None
            }
            FrameType::StreamHalfClose => {
                if !ingress.client_half_closed {
                    ingress.client_half_closed = true;
                    let _ = ingress.inbound_tx.send(InboundStreamMsg::HalfClose);
                }
                None
            }
            FrameType::StreamReset => {
                let _ = ingress.inbound_tx.send(InboundStreamMsg::Reset);
                guard.mark_closed(stream_id);
                None
            }
            FrameType::StreamWindowUpdate => {
                let credit = match frame.window_credit() {
                    Ok(c) => c as u64,
                    Err(err) => return Some(err.to_api_error()),
                };
                if !atomic_try_add_bounded(&ingress.send_window, credit, i64::MAX as u64) {
                    return Some(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "stream flow-control window overflow",
                    ));
                }
                ingress.send_window_notify.notify_one();
                None
            }
            other => Some(ApiError::new(
                ErrorCode::MalformedFrame,
                format!("unexpected frame type {other:?} on service stream {stream_id}"),
            )),
        },
        ActiveConnStream::Upload(ingress) => match frame.frame_type {
            FrameType::StreamData => {
                if ingress.client_half_closed {
                    return Some(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client sent StreamData after StreamHalfClose on upload",
                    ));
                }
                let chunk_len = frame.payload.len() as u64;
                if !atomic_try_sub(&ingress.recv_window, chunk_len) {
                    return Some(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client exceeded stream flow-control window",
                    ));
                }
                let _ = ingress
                    .inbound_tx
                    .send(InboundStreamMsg::Data(frame.payload));
                None
            }
            FrameType::StreamHalfClose => {
                if !ingress.client_half_closed {
                    ingress.client_half_closed = true;
                    let _ = ingress.inbound_tx.send(InboundStreamMsg::HalfClose);
                }
                None
            }
            FrameType::StreamReset => {
                let _ = ingress.inbound_tx.send(InboundStreamMsg::Reset);
                guard.mark_closed(stream_id);
                None
            }
            other => Some(ApiError::new(
                ErrorCode::MalformedFrame,
                format!("unexpected frame type {other:?} during snapshot upload"),
            )),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_open_service_stream_mux(
    writer_tx: &mpsc::Sender<Frame>,
    state: &Arc<SharedState>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    stream_tasks: &mut tokio::task::JoinSet<()>,
    shutdown_rx: &watch::Receiver<bool>,
    request_id: u64,
    req: OpenServiceStreamRequest,
    frame_limits: FrameLimits,
    max_streams_per_conn: usize,
) -> Result<(), ()> {
    if let Err(err) = req.validate() {
        return queue_error(writer_tx, request_id, err.into()).await;
    }

    // Reserve a connection stream ID slot check before dialing container loopback.
    let at_capacity = {
        let guard = conn_streams.lock().expect("connection streams lock");
        guard.active.len() >= max_streams_per_conn
    };
    if at_capacity {
        return queue_error(
            writer_tx,
            request_id,
            ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!("connection active stream limit ({max_streams_per_conn}) reached"),
            )
            .with_detail("limit_scope", "connection")
            .with_detail("limit", max_streams_per_conn.to_string()),
        )
        .await;
    }

    let opened = match state
        .lifecycle
        .open_service_stream(RuntimeOpenServiceStream {
            env_id: req.env_id,
            expected_generation: req.expected_generation,
            internal_port: req.internal_port,
        })
        .await
    {
        Ok(opened) => opened,
        Err(err) => return queue_error(writer_tx, request_id, err).await,
    };

    let initial_window_bytes = opened.initial_window_bytes;
    let max_chunk_bytes = frame_limits.max_payload_bytes.min(64 * 1024);
    let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
    let recv_window = Arc::new(AtomicU64::new(initial_window_bytes as u64));
    let send_window = Arc::new(AtomicU64::new(initial_window_bytes as u64));
    let send_window_notify = Arc::new(Notify::new());

    let alloc_res = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        guard.allocate_stream_id(max_streams_per_conn).inspect(|&id| {
            guard.active.insert(
                id,
                ActiveConnStream::Service(ServiceStreamIngress {
                    inbound_tx,
                    recv_window: recv_window.clone(),
                    send_window: send_window.clone(),
                    send_window_notify: send_window_notify.clone(),
                    client_half_closed: false,
                }),
            );
        })
    };
    let stream_id = match alloc_res {
        Ok(id) => id,
        Err(err) => {
            drop(opened);
            return queue_error(writer_tx, request_id, err).await;
        }
    };

    let resp = OpenServiceStreamResponse {
        service_stream_id: opened.handle.service_stream_id.clone(),
        stream_id,
        run_generation: opened.handle.run_generation,
        internal_port: opened.handle.internal_port,
        initial_window_bytes,
    };

    // Send OpenServiceStream response BEFORE spawning bridge so the client never observes
    // stream frames before the open response arrives on stream 0.
    if queue_ok(writer_tx, request_id, Response::OpenServiceStream(resp))
        .await
        .is_err()
    {
        conn_streams
            .lock()
            .expect("connection streams lock")
            .mark_closed(stream_id);
        drop(opened);
        return Err(());
    }

    let streams_for_close = conn_streams.clone();
    let on_closed: Arc<dyn Fn(u32) + Send + Sync> = Arc::new(move |id| {
        streams_for_close
            .lock()
            .expect("connection streams lock")
            .mark_closed(id);
    });
    let wtx = writer_tx.clone();
    let shutdown_sub = shutdown_rx.clone();
    stream_tasks.spawn(async move {
        run_service_stream_bridge(
            stream_id,
            opened,
            max_chunk_bytes,
            wtx,
            inbound_rx,
            recv_window,
            send_window,
            send_window_notify,
            shutdown_sub,
            on_closed,
        )
        .await;
    });
    Ok(())
}

async fn decode_control_request(
    stream: &mut UnixStream,
    frame: Frame,
) -> Option<RequestEnvelope> {
    if frame.frame_type != FrameType::ControlJson || frame.stream_id != CONTROL_STREAM_ID {
        let _ = send_error(
            stream,
            0,
            ApiError::new(
                ErrorCode::MalformedFrame,
                format!(
                    "expected ControlJson on stream 0, received {:?} on stream {}",
                    frame.frame_type, frame.stream_id
                ),
            ),
        )
        .await;
        return None;
    }

    match serde_json::from_slice::<RequestEnvelope>(&frame.payload) {
        Ok(env) => Some(env),
        Err(err) => {
            let _ = send_error(
                stream,
                0,
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("malformed control request JSON: {err}"),
                ),
            )
            .await;
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_import_snapshot_mux(
    writer_tx: &mpsc::Sender<Frame>,
    state: &Arc<SharedState>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    stream_tasks: &mut tokio::task::JoinSet<()>,
    request_id: u64,
    req: ImportSnapshotRequest,
    fingerprint: String,
    frame_limits: FrameLimits,
    max_streams_per_conn: usize,
) -> Result<(), ()> {
    let rt_info = state.lifecycle.runtime().info();
    if !rt_info.capabilities.supports(Capability::SnapshotImportV1) {
        let reason = rt_info
            .capabilities
            .unsupported_reason(Capability::SnapshotImportV1)
            .unwrap_or("snapshot import not supported");
        return queue_error(
            writer_tx,
            request_id,
            ApiError::unsupported_capability(Capability::SnapshotImportV1, reason)
                .with_operation_id(req.operation_id),
        )
        .await;
    }

    match state
        .lifecycle
        .check_duplicate_before_upload(&req.operation_id, &fingerprint)
        .await
    {
        Ok(Some(replayed)) => return queue_ok(writer_tx, request_id, replayed).await,
        Ok(None) => {}
        Err(err) => return queue_error(writer_tx, request_id, err).await,
    }

    if req.declared_bytes == 0 || req.declared_bytes > rt_info.limits.snapshot.max_archive_bytes {
        return queue_error(
            writer_tx,
            request_id,
            ApiError::new(
                ErrorCode::SnapshotInvalid,
                format!(
                    "declared_bytes {} must be in 1..={}",
                    req.declared_bytes, rt_info.limits.snapshot.max_archive_bytes
                ),
            )
            .with_operation_id(req.operation_id),
        )
        .await;
    }

    let max_chunk_bytes = frame_limits.max_payload_bytes.min(64 * 1024);
    let initial_window_bytes = rt_info
        .limits
        .default_stream_window_bytes
        .max(max_chunk_bytes);
    let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
    let recv_window = Arc::new(AtomicU64::new(initial_window_bytes as u64));

    let alloc_res = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        guard.allocate_stream_id(max_streams_per_conn).inspect(|&id| {
            guard.active.insert(
                id,
                ActiveConnStream::Upload(UploadIngress {
                    inbound_tx,
                    recv_window: recv_window.clone(),
                    client_half_closed: false,
                }),
            );
        })
    };
    let stream_id = match alloc_res {
        Ok(id) => id,
        Err(err) => {
            return queue_error(writer_tx, request_id, err).await;
        }
    };

    if queue_ok(
        writer_tx,
        request_id,
        Response::ImportSnapshotUploadReady(ImportSnapshotUploadReady {
            stream_id,
            max_chunk_bytes,
            initial_window_bytes,
        }),
    )
    .await
    .is_err()
    {
        conn_streams
            .lock()
            .expect("connection streams lock")
            .mark_closed(stream_id);
        return Err(());
    }

    let lifecycle = state.lifecycle.clone();
    let wtx = writer_tx.clone();
    let streams_for_guard = conn_streams.clone();
    stream_tasks.spawn(async move {
        let _guard = UploadCloseGuard {
            stream_id,
            streams: streams_for_guard,
        };
        let mut archive_bytes = Vec::with_capacity(
            usize::try_from(req.declared_bytes.min(1024 * 1024)).unwrap_or(1024 * 1024),
        );
        let mut consumed_since_update: u64 = 0;
        let refill_threshold = (initial_window_bytes as u64 / 2).max(1);
        let mut got_eof = false;

        while let Some(msg) = inbound_rx.recv().await {
            match msg {
                InboundStreamMsg::Data(chunk) => {
                    let new_total = archive_bytes.len() as u64 + chunk.len() as u64;
                    if new_total > req.declared_bytes {
                        let _ = queue_error(
                            &wtx,
                            request_id,
                            ApiError::new(
                                ErrorCode::SnapshotInvalid,
                                format!(
                                    "uploaded bytes ({new_total}) exceed declared_bytes ({})",
                                    req.declared_bytes
                                ),
                            )
                            .with_operation_id(req.operation_id),
                        )
                        .await;
                        return;
                    }
                    archive_bytes.extend_from_slice(&chunk);
                    consumed_since_update = consumed_since_update.saturating_add(chunk.len() as u64);

                    if consumed_since_update >= refill_threshold
                        && (archive_bytes.len() as u64) < req.declared_bytes
                    {
                        let refill = consumed_since_update.min(u32::MAX as u64) as u32;
                        recv_window.fetch_add(refill as u64, Ordering::AcqRel);
                        consumed_since_update -= refill as u64;
                        if let Ok(win_frame) = Frame::stream_window_update(stream_id, refill) {
                            if wtx.send(win_frame).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                InboundStreamMsg::HalfClose => {
                    got_eof = true;
                    break;
                }
                InboundStreamMsg::Reset => {
                    let _ = queue_error(
                        &wtx,
                        request_id,
                        ApiError::new(
                            ErrorCode::Cancelled,
                            "snapshot upload cancelled by client via StreamReset",
                        )
                        .with_operation_id(req.operation_id),
                    )
                    .await;
                    return;
                }
            }
        }

        if !got_eof {
            return;
        }
        if archive_bytes.len() as u64 != req.declared_bytes {
            let _ = queue_error(
                &wtx,
                request_id,
                ApiError::new(
                    ErrorCode::SnapshotInvalid,
                    format!(
                        "truncated snapshot upload: received {} bytes, expected {}",
                        archive_bytes.len(),
                        req.declared_bytes
                    ),
                )
                .with_operation_id(req.operation_id),
            )
            .await;
            return;
        }

        let op_id = req.operation_id;
        let res = lifecycle
            .import_snapshot(
                op_id,
                fingerprint,
                RuntimeImportSnapshot {
                    format: req.format,
                    declared_digest: req.declared_digest,
                    archive_bytes,
                },
            )
            .await;
        match res {
            Ok(response) => {
                let _ = queue_ok(&wtx, request_id, response).await;
            }
            Err(err) => {
                let _ = queue_error(&wtx, request_id, err).await;
            }
        }
    });
    Ok(())
}

async fn dispatch_request(state: &SharedState, request: Request) -> Result<Response, ApiError> {
    let fingerprint = request.canonical_fingerprint();
    let lifecycle = state.lifecycle.clone();

    match request {
        Request::Hello(_) => Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "handshake already completed on this connection",
        )),
        Request::Status => lifecycle.status().await.map(Response::Status),
        Request::ImportSnapshot(_) => unreachable!("handled in streaming path"),
        Request::CreateEnvironment(req) => tokio::spawn(async move {
            lifecycle.create_environment(req, fingerprint).await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
        Request::ListEnvironments => lifecycle
            .list_environments()
            .await
            .map(|environments| Response::ListEnvironments { environments }),
        Request::InspectEnvironment { env_id } => lifecycle
            .inspect_environment(&env_id)
            .await
            .map(|environment| Response::InspectEnvironment { environment }),
        Request::StartEnvironment {
            operation_id,
            env_id,
        } => tokio::spawn(async move {
            lifecycle
                .start_environment(operation_id, env_id, fingerprint)
                .await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
        Request::StopEnvironment {
            operation_id,
            env_id,
            expected_generation,
        } => tokio::spawn(async move {
            lifecycle
                .stop_environment(operation_id, env_id, expected_generation, fingerprint)
                .await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
        Request::DeleteEnvironment {
            operation_id,
            env_id,
            confirm_env_id,
            expected_generation,
        } => tokio::spawn(async move {
            lifecycle
                .delete_environment(
                    operation_id,
                    env_id,
                    confirm_env_id,
                    expected_generation,
                    fingerprint,
                )
                .await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
        Request::OpenShell(req) => {
            req.validate()?;
            let handle = lifecycle
                .open_shell(RuntimeOpenShell {
                    env_id: req.env_id,
                    expected_generation: req.expected_generation,
                    shell_id: req.shell_id,
                    mode: req.mode,
                    cols: req.cols,
                    rows: req.rows,
                    replay_bytes: req.replay_bytes,
                })
                .await?;
            Ok(Response::OpenShell(mitibox_protocol::OpenShellResponse {
                shell_id: handle.shell_id,
                stream_id: 0,
                run_generation: handle.run_generation,
                initial_window_bytes: lifecycle.runtime().info().limits.default_stream_window_bytes,
                replay_truncated: handle.replay_truncated,
            }))
        }
        Request::ResizeShell {
            env_id,
            expected_generation,
            shell_id,
            cols,
            rows,
        } => {
            if cols == 0 || cols > 1000 || rows == 0 || rows > 500 {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "cols must be 1..=1000 and rows must be 1..=500",
                ));
            }
            lifecycle
                .runtime()
                .resize_shell(&env_id, expected_generation, &shell_id, cols, rows)?;
            Ok(Response::Ack)
        }
        Request::SignalShell {
            env_id,
            expected_generation,
            shell_id,
            signal,
        } => {
            lifecycle
                .runtime()
                .signal_shell(&env_id, expected_generation, &shell_id, signal)?;
            Ok(Response::Ack)
        }
        Request::DetachShell {
            env_id,
            expected_generation,
            shell_id,
        } => {
            lifecycle
                .runtime()
                .detach_shell(&env_id, expected_generation, &shell_id)?;
            Ok(Response::Ack)
        }
        Request::CloseShell {
            env_id,
            expected_generation,
            shell_id,
        } => {
            lifecycle
                .runtime()
                .close_shell(&env_id, expected_generation, &shell_id)?;
            Ok(Response::Ack)
        }
        Request::ListServices {
            env_id,
            expected_generation,
        } => {
            if !expected_generation.is_started() {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    "expected_generation must be >= 1",
                ));
            }
            let services = lifecycle
                .list_services(&env_id, expected_generation)
                .await?;
            Ok(Response::ListServices { services })
        }
        Request::OpenServiceStream(req) => {
            unreachable!("handled in multiplexed stream path: {req:?}")
        }
        Request::CancelOperation { operation_id } => {
            let rt_info = lifecycle.runtime().info();
            if !rt_info
                .capabilities
                .supports(Capability::StreamCancellationV1)
            {
                let reason = rt_info
                    .capabilities
                    .unsupported_reason(Capability::StreamCancellationV1)
                    .unwrap_or("stream cancellation not supported");
                return Err(ApiError::unsupported_capability(
                    Capability::StreamCancellationV1,
                    reason,
                ));
            }
            Ok(Response::CancelOperation(CancelOperationResponse {
                operation_id,
                cancelled: false,
            }))
        }
    }
}

async fn send_ok(stream: &mut UnixStream, request_id: u64, response: Response) -> Result<(), ()> {
    let envelope = ResponseEnvelope {
        request_id,
        outcome: ResponseOutcome::Ok { response },
    };
    let frame = Frame::control_json(&envelope).map_err(|_| ())?;
    write_frame(stream, &frame).await.map_err(|_| ())
}

async fn send_error(stream: &mut UnixStream, request_id: u64, error: ApiError) -> Result<(), ()> {
    let envelope = ResponseEnvelope::err(request_id, error);
    let frame = Frame::control_json(&envelope).map_err(|_| ())?;
    write_frame(stream, &frame).await.map_err(|_| ())
}
