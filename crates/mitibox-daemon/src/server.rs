use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::{ImportSnapshotUploadReady, ResponseOutcome};
use mitibox_protocol::{
    negotiate_version, ApiError, CancelOperationResponse, Capability, EnvironmentId, ErrorCode,
    Frame, FrameLimits, FrameType, ImportSnapshotRequest, OpenServiceStreamRequest,
    OpenServiceStreamResponse, OpenShellRequest, OpenShellResponse, ProtocolVersion, Request,
    RequestEnvelope, Response, ResponseEnvelope, RunGeneration, ServerHello, ShellCloseReason,
    ShellId, ShellMode, ShellSignal, CONTROL_STREAM_ID, MAX_FRAME_PAYLOAD_BYTES,
    MIN_SUPPORTED_MINOR, PROTOCOL_VERSION,
};
use mitibox_runtime::{
    RuntimeAdapter, RuntimeImportSnapshot, RuntimeInstanceId, RuntimeOpenServiceStream,
    RuntimeSpawnPty,
};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::access::AccessLease;
use crate::capacity::{CapacityUsage, HostCapacityLimits};
use crate::lifecycle::{DaemonError, LifecycleManager};
use crate::pty::{AttachedShell, AttachmentItem, ShellLimits};
use crate::services::{run_service_stream_bridge, InboundStreamMsg, ServiceStreamIngress};
use crate::socket::{current_euid, verify_peer_uid, PrivateUnixSocket};

const RECENTLY_CLOSED_CAP: usize = 256;
const WRITER_QUEUE_CAP: usize = 256;
const MAX_OUTBOUND_SHELL_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// Configuration for `MitiBoxDaemon`.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub daemon_version: String,
    pub max_connections: usize,
    pub max_total_service_streams: usize,
    pub shell_limits: ShellLimits,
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
            shell_limits: ShellLimits::default(),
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
        self.lifecycle.shutdown().await;
        drop(self.lifecycle);
    }
}

struct SharedState {
    expected_uid: u32,
    handshake_timeout: Duration,
    lifecycle: Arc<LifecycleManager>,
    connection_permits: Arc<Semaphore>,
    next_conn_id: AtomicU64,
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
        let lifecycle = Arc::new(LifecycleManager::open_with_shell_limits(
            daemon_version,
            effective_state_dir.as_deref(),
            config.host_capacity,
            config.max_operation_journal_entries,
            config.max_total_service_streams,
            config.shell_limits,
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
            next_conn_id: AtomicU64::new(1),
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

struct ShellStreamIngress {
    env_id: EnvironmentId,
    generation: RunGeneration,
    shell_id: ShellId,
    attachment_id: u64,
    mode: ShellMode,
    inbound_window: Arc<AtomicU64>,
    outbound_window: Arc<AtomicU64>,
    outbound_window_notify: Arc<Notify>,
    input_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    pump_handle: JoinHandle<()>,
    input_handle: Option<JoinHandle<()>>,
}

impl ShellStreamIngress {
    fn abort_tasks(self) {
        self.pump_handle.abort();
        if let Some(h) = self.input_handle {
            h.abort();
        }
    }
}

enum ActiveConnStream {
    Service(ServiceStreamIngress),
    Upload(UploadIngress),
    Shell(ShellStreamIngress),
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
    let frame = match Frame::control_json(&envelope) {
        Ok(f) => f,
        Err(err) => {
            return queue_error(
                writer_tx,
                request_id,
                ApiError::new(
                    ErrorCode::Internal,
                    format!("response exceeded wire frame size limit: {err}"),
                ),
            )
            .await;
        }
    };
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

    let negotiated = match hello_env.request {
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
            let mut capabilities = rt_info.capabilities;
            capabilities.retain_for_version(negotiated);
            for req_cap in &hello.required_capabilities {
                if !capabilities.supports(*req_cap) {
                    let reason = if req_cap.is_defined_in(negotiated) {
                        capabilities
                            .unsupported_reason(*req_cap)
                            .unwrap_or("not supported by active runtime")
                    } else {
                        "not defined in the negotiated protocol version"
                    };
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
                capabilities,
                limits: rt_info.limits,
            };
            if send_ok(&mut stream, hello_env.request_id, Response::Hello(server_hello))
                .await
                .is_err()
            {
                return;
            }
            negotiated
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
    };

    // 3. Split socket for multiplexed control RPCs, snapshot uploads, service streams, and shells.
    // Control frames (RPC responses, StreamReset, StreamWindowUpdate) have strict priority over
    // bulk stream data so PTY bursts cannot head-of-line block control or invalidation signals.
    let conn_id = state.next_conn_id.fetch_add(1, Ordering::Relaxed);
    let default_window_bytes = rt_limits.default_stream_window_bytes.max(1024);
    let (mut read_half, mut write_half) = stream.into_split();
    let (control_tx, mut control_rx) = mpsc::channel::<Frame>(WRITER_QUEUE_CAP);
    let (data_tx, mut data_rx) = mpsc::channel::<Frame>(WRITER_QUEUE_CAP);
    let writer_tx = control_tx.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                maybe_ctrl = control_rx.recv() => match maybe_ctrl {
                    Some(f) => f,
                    None => match data_rx.recv().await {
                        Some(f) => f,
                        None => break,
                    },
                },
                maybe_data = data_rx.recv() => match maybe_data {
                    Some(f) => f,
                    None => match control_rx.recv().await {
                        Some(f) => f,
                        None => break,
                    },
                },
            };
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
            match route_stream_frame(&state, &conn_streams, frame) {
                RouteOutcome::Ok => {}
                RouteOutcome::SendControl(ctrl_frame) => {
                    if control_tx.send(ctrl_frame).await.is_err() {
                        break;
                    }
                }
                RouteOutcome::Fatal(err) => {
                    fatal_err = Some(err);
                    break;
                }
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
                    &control_tx,
                    &data_tx,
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
            Request::OpenShell(req) => {
                if handle_open_shell_mux(
                    conn_id,
                    &control_tx,
                    &data_tx,
                    &state,
                    &conn_streams,
                    env.request_id,
                    req,
                    frame_limits,
                    max_streams_per_conn,
                    default_window_bytes,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            Request::ResizeShell {
                env_id,
                expected_generation,
                shell_id,
                cols,
                rows,
            } => {
                let res = handle_resize_shell(
                    conn_id,
                    &state,
                    &env_id,
                    expected_generation,
                    &shell_id,
                    cols,
                    rows,
                )
                .await;
                let send_res = match res {
                    Ok(resp) => queue_ok(&control_tx, env.request_id, resp).await,
                    Err(err) => queue_error(&control_tx, env.request_id, err).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
            Request::SignalShell {
                env_id,
                expected_generation,
                shell_id,
                signal,
            } => {
                let res = handle_signal_shell(
                    conn_id,
                    &state,
                    &env_id,
                    expected_generation,
                    &shell_id,
                    signal,
                )
                .await;
                let send_res = match res {
                    Ok(resp) => queue_ok(&control_tx, env.request_id, resp).await,
                    Err(err) => queue_error(&control_tx, env.request_id, err).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
            Request::DetachShell {
                env_id,
                expected_generation,
                shell_id,
            } => {
                let res = handle_detach_shell(
                    conn_id,
                    &state,
                    &control_tx,
                    &conn_streams,
                    &env_id,
                    expected_generation,
                    &shell_id,
                )
                .await;
                let send_res = match res {
                    Ok(resp) => queue_ok(&control_tx, env.request_id, resp).await,
                    Err(err) => queue_error(&control_tx, env.request_id, err).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
            Request::CloseShell {
                env_id,
                expected_generation,
                shell_id,
            } => {
                let res = handle_close_shell(
                    conn_id,
                    &state,
                    &conn_streams,
                    &env_id,
                    expected_generation,
                    &shell_id,
                )
                .await;
                let send_res = match res {
                    Ok(resp) => queue_ok(&control_tx, env.request_id, resp).await,
                    Err(err) => queue_error(&control_tx, env.request_id, err).await,
                };
                if send_res.is_err() {
                    break;
                }
            }
            Request::CreateEnvironment(_)
            | Request::CreateDevelopmentEnvironment(_)
            | Request::StartEnvironment { .. }
            | Request::StopEnvironment { .. }
            | Request::DeleteEnvironment { .. }
            | Request::ListSnapshots { .. }
            | Request::SnapshotCleanup(_)
            | Request::RustCacheCleanup(_) => {
                // Spawn mutating lifecycle operations detached so client disconnects leave work
                // running AND concurrent service streams on the same socket stay responsive.
                let state_cl = state.clone();
                let wtx = writer_tx.clone();
                let req_id = env.request_id;
                let req = env.request;
                tokio::spawn(async move {
                    match dispatch_request(&state_cl, req, negotiated).await {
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
                let send_res = match dispatch_request(&state, other, negotiated).await {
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
    let remaining_shells: Vec<ShellStreamIngress> = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        let shell_ids: Vec<u32> = guard
            .active
            .iter()
            .filter_map(|(&id, entry)| matches!(entry, ActiveConnStream::Shell(_)).then_some(id))
            .collect();
        shell_ids
            .into_iter()
            .filter_map(|id| match guard.active.remove(&id) {
                Some(ActiveConnStream::Shell(s)) => Some(s),
                _ => None,
            })
            .collect()
    };
    for shell in remaining_shells {
        shell.abort_tasks();
    }
    state.lifecycle.shells().detach_all_for_connection(conn_id);

    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}

    if let Some(err) = fatal_err {
        let _ = queue_error(&control_tx, 0, err).await;
    }
    drop(control_tx);
    drop(writer_tx);
    drop(data_tx);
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

enum RouteOutcome {
    Ok,
    SendControl(Frame),
    Fatal(ApiError),
}

fn route_stream_frame(
    state: &Arc<SharedState>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    frame: Frame,
) -> RouteOutcome {
    let mut guard = conn_streams.lock().expect("connection streams lock");
    let stream_id = frame.stream_id;
    let Some(entry) = guard.active.get_mut(&stream_id) else {
        if guard.is_recently_closed(stream_id) {
            return RouteOutcome::Ok;
        }
        return RouteOutcome::Fatal(ApiError::new(
            ErrorCode::MalformedFrame,
            format!("received frame for unknown stream {stream_id}"),
        ));
    };

    match entry {
        ActiveConnStream::Service(ingress) => match frame.frame_type {
            FrameType::StreamData => {
                if ingress.client_half_closed {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client sent StreamData after StreamHalfClose",
                    ));
                }
                let chunk_len = frame.payload.len() as u64;
                if !atomic_try_sub(&ingress.recv_window, chunk_len) {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client exceeded stream flow-control window",
                    ));
                }
                let _ = ingress
                    .inbound_tx
                    .send(InboundStreamMsg::Data(frame.payload));
                RouteOutcome::Ok
            }
            FrameType::StreamHalfClose => {
                if !ingress.client_half_closed {
                    ingress.client_half_closed = true;
                    let _ = ingress.inbound_tx.send(InboundStreamMsg::HalfClose);
                }
                RouteOutcome::Ok
            }
            FrameType::StreamReset => {
                let _ = ingress.inbound_tx.send(InboundStreamMsg::Reset);
                guard.mark_closed(stream_id);
                RouteOutcome::Ok
            }
            FrameType::StreamWindowUpdate => {
                let credit = match frame.window_credit() {
                    Ok(c) => c as u64,
                    Err(err) => return RouteOutcome::Fatal(err.to_api_error()),
                };
                if !atomic_try_add_bounded(&ingress.send_window, credit, i64::MAX as u64) {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "stream flow-control window overflow",
                    ));
                }
                ingress.send_window_notify.notify_one();
                RouteOutcome::Ok
            }
            other => RouteOutcome::Fatal(ApiError::new(
                ErrorCode::MalformedFrame,
                format!("unexpected frame type {other:?} on service stream {stream_id}"),
            )),
        },
        ActiveConnStream::Upload(ingress) => match frame.frame_type {
            FrameType::StreamData => {
                if ingress.client_half_closed {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client sent StreamData after StreamHalfClose on upload",
                    ));
                }
                let chunk_len = frame.payload.len() as u64;
                if !atomic_try_sub(&ingress.recv_window, chunk_len) {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client exceeded stream flow-control window",
                    ));
                }
                let _ = ingress
                    .inbound_tx
                    .send(InboundStreamMsg::Data(frame.payload));
                RouteOutcome::Ok
            }
            FrameType::StreamHalfClose => {
                if !ingress.client_half_closed {
                    ingress.client_half_closed = true;
                    let _ = ingress.inbound_tx.send(InboundStreamMsg::HalfClose);
                }
                RouteOutcome::Ok
            }
            FrameType::StreamReset => {
                let _ = ingress.inbound_tx.send(InboundStreamMsg::Reset);
                guard.mark_closed(stream_id);
                RouteOutcome::Ok
            }
            other => RouteOutcome::Fatal(ApiError::new(
                ErrorCode::MalformedFrame,
                format!("unexpected frame type {other:?} during snapshot upload"),
            )),
        },
        ActiveConnStream::Shell(shell) => match frame.frame_type {
            FrameType::StreamData => {
                if shell.mode == ShellMode::ReadOnly {
                    let removed = guard.active.remove(&stream_id);
                    guard.mark_closed(stream_id);
                    drop(guard);
                    if let Some(ActiveConnStream::Shell(s)) = removed {
                        state.lifecycle.shells().detach_attachment(
                            &s.env_id,
                            s.generation,
                            &s.shell_id,
                            s.attachment_id,
                            ShellCloseReason::Cancelled,
                        );
                        s.abort_tasks();
                    }
                    let err = ApiError::new(
                        ErrorCode::WriterConflict,
                        "read-only shell attachment cannot write input",
                    );
                    return match Frame::stream_reset(stream_id, Some(&err)) {
                        Ok(reset) => RouteOutcome::SendControl(reset),
                        Err(_) => RouteOutcome::Ok,
                    };
                }
                let chunk_len = frame.payload.len() as u64;
                if !atomic_try_sub(&shell.inbound_window, chunk_len) {
                    return RouteOutcome::Fatal(ApiError::new(
                        ErrorCode::MalformedFrame,
                        "client exceeded shell stream flow-control window",
                    ));
                }
                if let Some(ref tx) = shell.input_tx {
                    let _ = tx.send(frame.payload);
                }
                RouteOutcome::Ok
            }
            FrameType::StreamWindowUpdate => {
                let credit = match frame.window_credit() {
                    Ok(c) => c as u64,
                    Err(err) => return RouteOutcome::Fatal(err.to_api_error()),
                };
                let prev = shell.outbound_window.load(Ordering::Acquire);
                let next = prev.saturating_add(credit).min(MAX_OUTBOUND_SHELL_WINDOW_BYTES);
                shell.outbound_window.store(next, Ordering::Release);
                shell.outbound_window_notify.notify_waiters();
                RouteOutcome::Ok
            }
            FrameType::StreamHalfClose => {
                shell.input_tx.take();
                RouteOutcome::Ok
            }
            FrameType::StreamReset => {
                let removed = guard.active.remove(&stream_id);
                guard.mark_closed(stream_id);
                drop(guard);
                if let Some(ActiveConnStream::Shell(s)) = removed {
                    state.lifecycle.shells().detach_attachment(
                        &s.env_id,
                        s.generation,
                        &s.shell_id,
                        s.attachment_id,
                        ShellCloseReason::Cancelled,
                    );
                    s.abort_tasks();
                }
                RouteOutcome::Ok
            }
            FrameType::ControlJson => RouteOutcome::Fatal(ApiError::new(
                ErrorCode::MalformedFrame,
                "ControlJson frame received on non-zero stream",
            )),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_open_service_stream_mux(
    writer_tx: &mpsc::Sender<Frame>,
    data_tx: &mpsc::Sender<Frame>,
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
    let wtx = data_tx.clone();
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

    let upload_pin = state.lifecycle.pin_upload(req.declared_digest.clone()).await;
    match state
        .lifecycle
        .check_duplicate_before_work(&req.operation_id, &fingerprint)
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
        let _upload_pin = upload_pin;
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

async fn dispatch_request(
    state: &SharedState,
    request: Request,
    negotiated: ProtocolVersion,
) -> Result<Response, ApiError> {
    request.check_version(negotiated)?;
    let fingerprint = request.canonical_fingerprint();
    let lifecycle = state.lifecycle.clone();
    if matches!(request, Request::ListSnapshots { .. } | Request::SnapshotCleanup(_)) {
        let capability = Capability::SnapshotManagementV1;
        if !capability.is_defined_in(negotiated) || !lifecycle.runtime().info().capabilities.supports(capability) {
            return Err(ApiError::unsupported_capability(capability,
                "snapshot management requires protocol 1.4 and runtime support"));
        }
    }

    let mut response = match request {
        Request::Hello(_) => Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "handshake already completed on this connection",
        )),
        Request::Status => lifecycle.status().await.map(Response::Status),
        Request::ImportSnapshot(_) => unreachable!("handled in streaming path"),
        Request::ListSnapshots { after } => lifecycle.list_snapshots(after).await,
        Request::SnapshotCleanup(req) => lifecycle.snapshot_cleanup(req, fingerprint).await,
        Request::CreateEnvironment(req) => tokio::spawn(async move {
            lifecycle.create_environment(req, fingerprint).await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
        Request::CreateDevelopmentEnvironment(req) => {
            let capability = Capability::TrustedDevelopmentV1;
            if !capability.is_defined_in(negotiated) {
                return Err(ApiError::unsupported_capability(
                    capability,
                    "requires negotiated protocol version 1.1 or later",
                )
                .with_operation_id(req.create.operation_id));
            }
            tokio::spawn(async move {
                lifecycle
                    .create_development_environment(req.create, req.project_id, fingerprint)
                    .await
            })
            .await
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?
        }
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
        Request::OpenShell(_)
        | Request::ResizeShell { .. }
        | Request::SignalShell { .. }
        | Request::DetachShell { .. }
        | Request::CloseShell { .. } => {
            unreachable!("handled in multiplexed control dispatcher")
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
        Request::RustCacheStatus(req) => lifecycle
            .rust_cache_status(req)
            .await
            .map(|r| Response::RustCacheStatus(Box::new(r))),
        Request::RustStoragePreflight(req) => lifecycle
            .rust_storage_preflight(req)
            .await
            .map(|r| Response::RustStoragePreflight(Box::new(r))),
        Request::RustCacheCleanup(req) => tokio::spawn(async move {
            lifecycle.rust_cache_cleanup(req, fingerprint).await
        })
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("task join error: {e}")))?,
    }?;

    // Strip newer fields only from the reply, so the operation journal retains full replay data.
    if let Response::Status(status) = &mut response {
        status.capabilities.retain_for_version(negotiated);
    }
    let detail = match &mut response {
        Response::CreateEnvironment(result) => &mut result.environment,
        Response::StartEnvironment(result) | Response::StopEnvironment(result) => {
            &mut result.environment
        }
        Response::InspectEnvironment { environment } => environment,
        _ => return Ok(response),
    };
    if !Capability::TrustedDevelopmentV1.is_defined_in(negotiated) {
        detail.development = None;
    }
    if negotiated.minor < 3 {
        if let Some(seed) = detail.rust.as_mut().and_then(|r| r.warm_seed.as_mut()) {
            seed.restore_us = None;
            seed.incremental = None;
        }
    }
    if !Capability::RustBuildBackendV1.is_defined_in(negotiated) {
        if let Some(rust) = &mut detail.rust {
            rust.backend = None;
        }
    }
    Ok(response)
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


#[allow(clippy::too_many_arguments)]
async fn handle_open_shell_mux(
    conn_id: u64,
    control_tx: &mpsc::Sender<Frame>,
    data_tx: &mpsc::Sender<Frame>,
    state: &Arc<SharedState>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    request_id: u64,
    req: OpenShellRequest,
    frame_limits: FrameLimits,
    max_streams_per_conn: usize,
    default_window_bytes: u32,
) -> Result<(), ()> {
    if let Err(err) = req.validate() {
        return queue_error(control_tx, request_id, err.into()).await;
    }

    let at_capacity = {
        let guard = conn_streams.lock().expect("connection streams lock");
        guard.active.len() >= max_streams_per_conn
    };
    if at_capacity {
        return queue_error(
            control_tx,
            request_id,
            ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!("maximum streams per connection ({max_streams_per_conn}) reached"),
            ),
        )
        .await;
    }

    let target = match state
        .lifecycle
        .authorize_shell_target(&req.env_id, req.expected_generation)
        .await
    {
        Ok(t) => t,
        Err(err) => return queue_error(control_tx, request_id, err).await,
    };

    let stream_id_res = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        guard.allocate_stream_id(max_streams_per_conn)
    };
    let stream_id = match stream_id_res {
        Ok(id) => id,
        Err(err) => return queue_error(control_tx, request_id, err).await,
    };

    let shells = state.lifecycle.shells().clone();
    let attached: AttachedShell = match req.shell_id {
        None => {
            let slot_guard = match shells.reserve_slot(&req.env_id, target.max_shells) {
                Ok(g) => g,
                Err(err) => return queue_error(control_tx, request_id, err).await,
            };
            let rt = state.lifecycle.runtime().clone();
            let spawn_req = RuntimeSpawnPty {
                ownership: target.ownership,
                cols: req.cols,
                rows: req.rows,
            };
            let spawn_started = Instant::now();
            let pty = match tokio::task::spawn_blocking(move || rt.spawn_pty(spawn_req)).await {
                Ok(Ok(pty)) => pty,
                Ok(Err(err)) => return queue_error(control_tx, request_id, err).await,
                Err(e) => {
                    return queue_error(
                        control_tx,
                        request_id,
                        ApiError::new(ErrorCode::Internal, format!("PTY spawn panicked: {e}")),
                    )
                    .await;
                }
            };
            let spawn_us = spawn_started.elapsed().as_micros() as u64;
            let attached = shells.register_new_session(
                slot_guard,
                req.env_id,
                req.expected_generation,
                pty,
                target.lease,
                req.cols,
                req.rows,
                conn_id,
                stream_id,
                req.mode,
            );
            state
                .lifecycle
                .record_first_shell(&attached.env_id, attached.generation, spawn_us)
                .await;
            attached
        }
        Some(ref existing_shell_id) => {
            let (att, resize_target) = match shells.attach_existing(
                &req.env_id,
                req.expected_generation,
                existing_shell_id,
                conn_id,
                stream_id,
                req.mode,
                req.cols,
                req.rows,
                req.replay_bytes,
            ) {
                Ok(pair) => pair,
                Err(err) => return queue_error(control_tx, request_id, err).await,
            };
            if let Some((pty, c, r)) = resize_target {
                let _ = tokio::task::spawn_blocking(move || pty.resize(c, r)).await;
            }
            att
        }
    };

    // Enqueue OpenShell response BEFORE starting the outbound pump so replay frames never precede it.
    let resp = Response::OpenShell(OpenShellResponse {
        shell_id: attached.shell_id.clone(),
        stream_id,
        run_generation: attached.generation,
        initial_window_bytes: default_window_bytes,
        replay_truncated: attached.replay_truncated,
    });
    if queue_ok(control_tx, request_id, resp).await.is_err() {
        shells.detach_attachment(
            &attached.env_id,
            attached.generation,
            &attached.shell_id,
            attached.attachment_id,
            ShellCloseReason::Detached,
        );
        return Err(());
    }

    let inbound_window = Arc::new(AtomicU64::new(default_window_bytes as u64));
    let outbound_window = Arc::new(AtomicU64::new(default_window_bytes as u64));
    let outbound_window_notify = Arc::new(Notify::new());
    let max_chunk_bytes = (frame_limits.max_payload_bytes as usize).clamp(1, 64 * 1024);
    let stall_timeout = shells.limits().slow_reader_stall_timeout;

    // Spawn a sequential FIFO input worker strictly for ReadWrite attachments.
    let (input_tx, input_handle) = if attached.mode == ShellMode::ReadWrite {
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let in_shells = shells.clone();
        let in_control = control_tx.clone();
        let in_inbound_window = inbound_window.clone();
        let in_env = attached.env_id.clone();
        let in_gen = attached.generation;
        let in_sh = attached.shell_id.clone();
        let in_att_id = attached.attachment_id;
        let refill_threshold = (default_window_bytes / 2).max(1);
        let handle = tokio::spawn(async move {
            let mut consumed_since_refill: u32 = 0;
            while let Some(chunk) = rx.recv().await {
                let pty = match in_shells.authorize_write(&in_env, in_gen, &in_sh, in_att_id) {
                    Ok(pty) => pty,
                    Err(_) => break, // Discard uncertain input; never buffer or replay.
                };
                let chunk_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                let write_res = tokio::task::spawn_blocking(move || pty.write_input(&chunk)).await;
                if !matches!(write_res, Ok(Ok(()))) {
                    break;
                }
                consumed_since_refill = consumed_since_refill.saturating_add(chunk_len);
                if consumed_since_refill >= refill_threshold {
                    in_inbound_window.fetch_add(consumed_since_refill as u64, Ordering::AcqRel);
                    if let Ok(win) = Frame::stream_window_update(stream_id, consumed_since_refill) {
                        if in_control.send(win).await.is_err() {
                            break;
                        }
                    }
                    consumed_since_refill = 0;
                }
            }
        });
        (Some(tx), Some(handle))
    } else {
        (None, None)
    };

    let pump_control = control_tx.clone();
    let pump_data = data_tx.clone();
    let pump_shells = shells;
    let pump_streams = conn_streams.clone();
    let pump_window = outbound_window.clone();
    let pump_notify = outbound_window_notify.clone();
    let pump_env = attached.env_id.clone();
    let pump_gen = attached.generation;
    let pump_sh = attached.shell_id.clone();
    let pump_att_id = attached.attachment_id;
    let mut pump_lease = attached.lease;
    let pump_channel = attached.channel;
    let initial_replay = attached.replay;
    let input_abort = input_handle.as_ref().map(JoinHandle::abort_handle);

    let pump_handle = tokio::spawn(async move {
        let mut close_reason: Option<ShellCloseReason> = None;

        if !initial_replay.is_empty() {
            if let Err(reason) = send_shell_output_flow_controlled(
                stream_id,
                &initial_replay,
                max_chunk_bytes,
                stall_timeout,
                &pump_data,
                &pump_window,
                &pump_notify,
                &mut pump_lease,
            )
            .await
            {
                close_reason = Some(reason);
            }
        }

        while close_reason.is_none() {
            let item = tokio::select! {
                inv = pump_lease.wait_invalidated() => {
                    let reason = match inv {
                        Some(crate::access::InvalidationReason::EnvironmentStopped)
                        | Some(crate::access::InvalidationReason::EnvironmentDeleted) => {
                            ShellCloseReason::EnvironmentStopped
                        }
                        Some(crate::access::InvalidationReason::GenerationChanged) => {
                            ShellCloseReason::GenerationChanged
                        }
                        None => ShellCloseReason::Cancelled,
                    };
                    close_reason = Some(reason);
                    continue;
                }
                item = pump_channel.next_item() => item,
            };

            match item {
                AttachmentItem::Data(bytes) => {
                    if let Err(reason) = send_shell_output_flow_controlled(
                        stream_id,
                        &bytes,
                        max_chunk_bytes,
                        stall_timeout,
                        &pump_data,
                        &pump_window,
                        &pump_notify,
                        &mut pump_lease,
                    )
                    .await
                    {
                        close_reason = Some(reason);
                    }
                }
                AttachmentItem::Closed(reason) => {
                    close_reason = Some(reason);
                }
            }
        }

        let final_reason = close_reason.unwrap_or(ShellCloseReason::Cancelled);
        if let Some(ah) = input_abort {
            ah.abort();
        }
        pump_shells.detach_attachment(
            &pump_env,
            pump_gen,
            &pump_sh,
            pump_att_id,
            final_reason.clone(),
        );
        {
            let mut guard = pump_streams.lock().expect("connection streams lock");
            let matches = matches!(
                guard.active.get(&stream_id),
                Some(ActiveConnStream::Shell(s)) if s.attachment_id == pump_att_id
            );
            if matches {
                guard.mark_closed(stream_id);
            }
        }
        if let Ok(reset) = Frame::stream_reset(stream_id, Some(&final_reason.to_api_error())) {
            let _ = pump_control.send(reset).await;
        }
    });

    conn_streams
        .lock()
        .expect("connection streams lock")
        .active
        .insert(
            stream_id,
            ActiveConnStream::Shell(ShellStreamIngress {
                env_id: attached.env_id,
                generation: attached.generation,
                shell_id: attached.shell_id,
                attachment_id: attached.attachment_id,
                mode: attached.mode,
                inbound_window,
                outbound_window,
                outbound_window_notify,
                input_tx,
                pump_handle,
                input_handle,
            }),
        );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_shell_output_flow_controlled(
    stream_id: u32,
    bytes: &[u8],
    max_chunk_bytes: usize,
    stall_timeout: Duration,
    data_tx: &mpsc::Sender<Frame>,
    outbound_window: &Arc<AtomicU64>,
    outbound_window_notify: &Arc<Notify>,
    lease: &mut AccessLease,
) -> Result<(), ShellCloseReason> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let avail = outbound_window.load(Ordering::Acquire);
        if avail == 0 {
            let deadline = tokio::time::Instant::now() + stall_timeout;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ShellCloseReason::SlowReaderDropped);
                }
                let notified = outbound_window_notify.notified();
                if outbound_window.load(Ordering::Acquire) > 0 {
                    break;
                }
                tokio::select! {
                    inv = lease.wait_invalidated() => {
                        return Err(match inv {
                            Some(crate::access::InvalidationReason::EnvironmentStopped)
                            | Some(crate::access::InvalidationReason::EnvironmentDeleted) => {
                                ShellCloseReason::EnvironmentStopped
                            }
                            Some(crate::access::InvalidationReason::GenerationChanged) => {
                                ShellCloseReason::GenerationChanged
                            }
                            None => ShellCloseReason::Cancelled,
                        });
                    }
                    res = timeout(remaining, notified) => {
                        if res.is_err() {
                            return Err(ShellCloseReason::SlowReaderDropped);
                        }
                    }
                }
            }
            continue;
        }

        let current_avail = outbound_window.load(Ordering::Acquire) as usize;
        let to_send = (bytes.len() - offset)
            .min(max_chunk_bytes)
            .min(current_avail);
        let frame = Frame::stream_data(stream_id, bytes[offset..offset + to_send].to_vec())
            .map_err(|_| ShellCloseReason::Cancelled)?;
        match timeout(stall_timeout, data_tx.send(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(ShellCloseReason::Detached),
            Err(_) => return Err(ShellCloseReason::SlowReaderDropped),
        }
        outbound_window.fetch_sub(to_send as u64, Ordering::AcqRel);
        offset += to_send;
    }
    Ok(())
}

async fn handle_resize_shell(
    conn_id: u64,
    state: &Arc<SharedState>,
    env_id: &EnvironmentId,
    expected_generation: RunGeneration,
    shell_id: &ShellId,
    cols: u16,
    rows: u16,
) -> Result<Response, ApiError> {
    if cols == 0 || cols > 1000 || rows == 0 || rows > 500 {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "cols must be 1..=1000 and rows must be 1..=500",
        ));
    }
    state
        .lifecycle
        .authorize_shell_target(env_id, expected_generation)
        .await?;
    let pty = state.lifecycle.shells().prepare_resize(
        conn_id,
        env_id,
        expected_generation,
        shell_id,
        cols,
        rows,
    )?;
    tokio::task::spawn_blocking(move || pty.resize(cols, rows))
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("resize task panicked: {e}")))??;
    Ok(Response::Ack)
}

async fn handle_signal_shell(
    conn_id: u64,
    state: &Arc<SharedState>,
    env_id: &EnvironmentId,
    expected_generation: RunGeneration,
    shell_id: &ShellId,
    signal: ShellSignal,
) -> Result<Response, ApiError> {
    state
        .lifecycle
        .authorize_shell_target(env_id, expected_generation)
        .await?;
    let pty = state
        .lifecycle
        .shells()
        .prepare_signal(conn_id, env_id, expected_generation, shell_id)?;
    tokio::task::spawn_blocking(move || pty.signal(signal))
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("signal task panicked: {e}")))??;
    Ok(Response::Ack)
}

async fn handle_detach_shell(
    conn_id: u64,
    state: &Arc<SharedState>,
    control_tx: &mpsc::Sender<Frame>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    env_id: &EnvironmentId,
    expected_generation: RunGeneration,
    shell_id: &ShellId,
) -> Result<Response, ApiError> {
    state
        .lifecycle
        .authorize_shell_target(env_id, expected_generation)
        .await?;
    let detached_sids = state.lifecycle.shells().detach_connection_from_shell(
        conn_id,
        env_id,
        expected_generation,
        shell_id,
    )?;
    let removed_shells: Vec<(u32, ShellStreamIngress)> = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        detached_sids
            .into_iter()
            .filter_map(|sid| {
                let entry = guard.active.remove(&sid);
                guard.mark_closed(sid);
                match entry {
                    Some(ActiveConnStream::Shell(s)) => Some((sid, s)),
                    _ => None,
                }
            })
            .collect()
    };
    for (sid, s) in removed_shells {
        s.abort_tasks();
        if let Ok(reset) = Frame::stream_reset(sid, Some(&ShellCloseReason::Detached.to_api_error()))
        {
            let _ = control_tx.send(reset).await;
        }
    }
    Ok(Response::Ack)
}

async fn handle_close_shell(
    conn_id: u64,
    state: &Arc<SharedState>,
    conn_streams: &Arc<StdMutex<ConnectionStreams>>,
    env_id: &EnvironmentId,
    expected_generation: RunGeneration,
    shell_id: &ShellId,
) -> Result<Response, ApiError> {
    state
        .lifecycle
        .authorize_shell_target(env_id, expected_generation)
        .await?;
    let pty = state
        .lifecycle
        .shells()
        .close_shell(conn_id, env_id, expected_generation, shell_id)?;
    let removed_shells: Vec<ShellStreamIngress> = {
        let mut guard = conn_streams.lock().expect("connection streams lock");
        let matching_sids: Vec<u32> = guard
            .active
            .iter()
            .filter_map(|(&sid, entry)| match entry {
                ActiveConnStream::Shell(s)
                    if &s.env_id == env_id
                        && s.generation == expected_generation
                        && &s.shell_id == shell_id =>
                {
                    Some(sid)
                }
                _ => None,
            })
            .collect();
        matching_sids
            .into_iter()
            .filter_map(|sid| {
                let entry = guard.active.remove(&sid);
                guard.mark_closed(sid);
                match entry {
                    Some(ActiveConnStream::Shell(s)) => Some(s),
                    _ => None,
                }
            })
            .collect()
    };
    for s in removed_shells {
        s.abort_tasks();
    }
    tokio::task::spawn_blocking(move || pty.close())
        .await
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("close task panicked: {e}")))??;
    Ok(Response::Ack)
}
