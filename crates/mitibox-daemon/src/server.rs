use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::{ImportSnapshotUploadReady, ResponseOutcome};
use mitibox_protocol::{
    negotiate_version, ApiError, CancelOperationResponse, Capability, EnvironmentId, ErrorCode,
    Frame, FrameLimits, FrameType, ImportSnapshotRequest, Request, RequestEnvelope, Response,
    ResponseEnvelope, RunGeneration, ServerHello, CONTROL_STREAM_ID, MAX_FRAME_PAYLOAD_BYTES,
    MIN_SUPPORTED_MINOR, PROTOCOL_VERSION,
};
use mitibox_runtime::{
    RuntimeAdapter, RuntimeImportSnapshot, RuntimeInstanceId, RuntimeOpenServiceStream,
    RuntimeOpenShell,
};
use tokio::net::UnixStream;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::access::AccessLease;
use crate::capacity::{CapacityUsage, HostCapacityLimits};
use crate::lifecycle::{DaemonError, LifecycleManager};
use crate::socket::{current_euid, verify_peer_uid, PrivateUnixSocket};

/// Configuration for `MitiBoxDaemon`.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub daemon_version: String,
    pub max_connections: usize,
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

    let frame_limits = FrameLimits {
        max_payload_bytes: state
            .lifecycle
            .runtime()
            .info()
            .limits
            .max_frame_payload_bytes
            .min(MAX_FRAME_PAYLOAD_BYTES),
    };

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

    // 3. Process post-handshake RPCs and streams sequentially on this connection.
    let mut next_stream_id: u32 = 1;
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let frame = tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = read_frame(&mut stream, frame_limits) => match res {
                Ok(Some(frame)) => frame,
                Ok(None) => return,
                Err(err) => {
                    let _ = send_error(&mut stream, 0, err.to_api_error()).await;
                    return;
                }
            }
        };

        let Some(env) = decode_control_request(&mut stream, frame).await else {
            return;
        };

        if env.request_id == 0 {
            let _ = send_error(
                &mut stream,
                0,
                ApiError::new(ErrorCode::InvalidRequest, "request_id must be >= 1"),
            )
            .await;
            continue;
        }

        if let Request::ImportSnapshot(req) = env.request {
            let fingerprint = Request::ImportSnapshot(req.clone()).canonical_fingerprint();
            if handle_import_snapshot(
                &mut stream,
                &state,
                env.request_id,
                req,
                fingerprint,
                &mut next_stream_id,
                frame_limits,
            )
            .await
            .is_err()
            {
                return;
            }
            continue;
        }

        let response = dispatch_request(&state, env.request).await;
        let send_res = match response {
            Ok(resp) => send_ok(&mut stream, env.request_id, resp).await,
            Err(err) => send_error(&mut stream, env.request_id, err).await,
        };
        if send_res.is_err() {
            return;
        }
    }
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

async fn handle_import_snapshot(
    stream: &mut UnixStream,
    state: &SharedState,
    request_id: u64,
    req: ImportSnapshotRequest,
    fingerprint: String,
    next_stream_id: &mut u32,
    frame_limits: FrameLimits,
) -> Result<(), ()> {
    let rt_info = state.lifecycle.runtime().info();
    if !rt_info.capabilities.supports(Capability::SnapshotImportV1) {
        let reason = rt_info
            .capabilities
            .unsupported_reason(Capability::SnapshotImportV1)
            .unwrap_or("snapshot import not supported");
        let _ = send_error(
            stream,
            request_id,
            ApiError::unsupported_capability(Capability::SnapshotImportV1, reason)
                .with_operation_id(req.operation_id),
        )
        .await;
        return Ok(());
    }

    match state
        .lifecycle
        .check_duplicate_before_upload(&req.operation_id, &fingerprint)
        .await
    {
        Ok(Some(replayed)) => {
            send_ok(stream, request_id, replayed).await?;
            return Ok(());
        }
        Ok(None) => {}
        Err(err) => {
            send_error(stream, request_id, err).await?;
            return Ok(());
        }
    }

    if req.declared_bytes == 0 || req.declared_bytes > rt_info.limits.snapshot.max_archive_bytes {
        send_error(
            stream,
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
        .await?;
        return Ok(());
    }

    let stream_id = *next_stream_id;
    *next_stream_id = next_stream_id.checked_add(1).unwrap_or(1);

    let max_chunk_bytes = frame_limits.max_payload_bytes.min(64 * 1024);
    let initial_window_bytes = rt_info
        .limits
        .default_stream_window_bytes
        .max(max_chunk_bytes);

    send_ok(
        stream,
        request_id,
        Response::ImportSnapshotUploadReady(ImportSnapshotUploadReady {
            stream_id,
            max_chunk_bytes,
            initial_window_bytes,
        }),
    )
    .await?;

    let mut archive_bytes = Vec::with_capacity(
        usize::try_from(req.declared_bytes.min(1024 * 1024)).unwrap_or(1024 * 1024),
    );
    let mut window_remaining = initial_window_bytes as u64;

    loop {
        let frame = match read_frame(stream, frame_limits).await {
            Ok(Some(f)) => f,
            Ok(None) => return Err(()),
            Err(err) => {
                let _ = send_error(stream, request_id, err.to_api_error()).await;
                return Err(());
            }
        };

        if frame.stream_id != stream_id {
            let _ = send_error(
                stream,
                request_id,
                ApiError::new(
                    ErrorCode::MalformedFrame,
                    format!(
                        "expected frame for snapshot upload stream {stream_id}, got stream {}",
                        frame.stream_id
                    ),
                ),
            )
            .await;
            return Err(());
        }

        match frame.frame_type {
            FrameType::StreamData => {
                let chunk_len = frame.payload.len() as u64;
                if chunk_len > window_remaining {
                    send_error(
                        stream,
                        request_id,
                        ApiError::new(
                            ErrorCode::MalformedFrame,
                            "client exceeded stream flow-control window",
                        )
                        .with_operation_id(req.operation_id),
                    )
                    .await?;
                    return Err(());
                }
                window_remaining -= chunk_len;

                let new_total = archive_bytes.len() as u64 + chunk_len;
                if new_total > req.declared_bytes {
                    send_error(
                        stream,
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
                    .await?;
                    return Ok(());
                }
                archive_bytes.extend_from_slice(&frame.payload);

                if window_remaining <= (initial_window_bytes as u64 / 2)
                    && (archive_bytes.len() as u64) < req.declared_bytes
                {
                    let refill = initial_window_bytes - window_remaining as u32;
                    if refill > 0 {
                        let win_frame = Frame::stream_window_update(stream_id, refill)
                            .expect("non-zero credit on non-zero stream");
                        write_frame(stream, &win_frame).await.map_err(|_| ())?;
                        window_remaining += refill as u64;
                    }
                }
            }
            FrameType::StreamHalfClose => break,
            FrameType::StreamReset => {
                send_error(
                    stream,
                    request_id,
                    ApiError::new(
                        ErrorCode::Cancelled,
                        "snapshot upload cancelled by client via StreamReset",
                    )
                    .with_operation_id(req.operation_id),
                )
                .await?;
                return Ok(());
            }
            other => {
                send_error(
                    stream,
                    request_id,
                    ApiError::new(
                        ErrorCode::MalformedFrame,
                        format!("unexpected frame type {other:?} during snapshot upload"),
                    ),
                )
                .await?;
                return Err(());
            }
        }
    }

    if archive_bytes.len() as u64 != req.declared_bytes {
        send_error(
            stream,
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
        .await?;
        return Ok(());
    }

    let lifecycle = state.lifecycle.clone();
    let op_id = req.operation_id;
    let res = tokio::spawn(async move {
        lifecycle
            .import_snapshot(
                op_id,
                fingerprint,
                RuntimeImportSnapshot {
                    format: req.format,
                    declared_digest: req.declared_digest,
                    archive_bytes,
                },
            )
            .await
    })
    .await
    .map_err(|_| ())?;

    match res {
        Ok(response) => send_ok(stream, request_id, response).await?,
        Err(err) => send_error(stream, request_id, err).await?,
    }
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
            req.validate()?;
            let handle = lifecycle
                .open_service_stream(RuntimeOpenServiceStream {
                    env_id: req.env_id,
                    expected_generation: req.expected_generation,
                    internal_port: req.internal_port,
                })
                .await?;
            Ok(Response::OpenServiceStream(
                mitibox_protocol::OpenServiceStreamResponse {
                    service_stream_id: handle.service_stream_id,
                    stream_id: 0,
                    run_generation: handle.run_generation,
                    internal_port: handle.internal_port,
                    initial_window_bytes: lifecycle
                        .runtime()
                        .info()
                        .limits
                        .default_stream_window_bytes,
                },
            ))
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
