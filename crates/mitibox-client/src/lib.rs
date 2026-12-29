//! Typed async Rust client for the local MitiBox Unix-socket API.
//!
//! Downstream consumers (including standalone tools or higher-level orchestrators) can pin
//! this crate without a sibling checkout or any dependency on Podman or Kithyard.

pub mod shell;
pub mod stream;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::{LifecycleMutationResponse, ResponseOutcome};
use mitibox_protocol::{
    ApiError, CancelOperationResponse, Capability, CapabilitySet,
    CreateDevelopmentEnvironmentRequest, CreateEnvironmentRequest, CreateEnvironmentResponse,
    DaemonStatus, DeleteEnvironmentResponse, EnvironmentDetail, EnvironmentId, EnvironmentSummary,
    ErrorCode, Frame, FrameError, FrameLimits, FrameType, HelloRequest, ImportSnapshotRequest,
    ImportSnapshotResponse, OpenServiceStreamRequest, OpenShellRequest, OpenShellResponse,
    OperationId, ProjectId, ProtocolVersion, Request, RequestEnvelope, Response, ResponseEnvelope,
    RunGeneration, RustCacheCleanupRequest, RustCacheCleanupResponse, RustCacheStatusReport,
    RustCacheStatusRequest, RustStoragePreflightReport, RustStoragePreflightRequest, ServerHello,
    ServiceInfo, ShellId, ShellSignal, SnapshotCleanupRequest, SnapshotCleanupResponse,
    SnapshotDigest, SnapshotFormat, SnapshotInventory, CONTROL_STREAM_ID, MAX_FRAME_PAYLOAD_BYTES,
    PROTOCOL_VERSION,
};
use thiserror::Error;
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub use shell::{ShellEvent, ShellSession, ShellSessionConfig};
pub use stream::{ServiceStream, ServiceStreamReader, ServiceStreamWriter};
use stream::{ClientConn, ConnState, StreamInit};

const CLIENT_WRITER_QUEUE_CAP: usize = 256;

/// Errors returned by `MitiBoxClient`.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("failed to connect to MitiBox Unix socket: {0}")]
    Connect(#[source] std::io::Error),

    #[error("daemon peer UID {peer_uid} does not match current user UID {expected_uid}")]
    PeerUidMismatch { expected_uid: u32, peer_uid: u32 },

    #[error("wire framing error: {0}")]
    Frame(#[from] FrameError),

    #[error("invalid JSON response from daemon: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("unexpected response kind from daemon: expected {expected}")]
    UnexpectedResponse { expected: &'static str },

    #[error("daemon closed connection unexpectedly")]
    ConnectionClosed,

    #[error("daemon error: {0}")]
    Api(#[from] ApiError),
}

/// Configuration for `MitiBoxClient::connect_with_config`.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub client_name: String,
    pub client_impl_version: Option<String>,
    pub client_version: ProtocolVersion,
    pub required_capabilities: Vec<Capability>,
    pub verify_server_uid: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            client_name: "mitibox-client".to_string(),
            client_impl_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            client_version: PROTOCOL_VERSION,
            required_capabilities: Vec::new(),
            verify_server_uid: true,
        }
    }
}

/// Typed async client connected to a local MitiBox daemon over a private Unix socket.
pub struct MitiBoxClient {
    conn: Arc<ClientConn>,
    server_hello: ServerHello,
    peer_pid: Option<u32>,
}

impl MitiBoxClient {
    /// Connect to `socket_path` with default `ClientConfig` and complete the `Hello` handshake.
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, ClientError> {
        Self::connect_with_config(socket_path, ClientConfig::default()).await
    }

    /// Connect to `socket_path` with custom negotiation settings.
    pub async fn connect_with_config(
        socket_path: impl AsRef<Path>,
        config: ClientConfig,
    ) -> Result<Self, ClientError> {
        let mut stream = UnixStream::connect(socket_path.as_ref())
            .await
            .map_err(ClientError::Connect)?;

        let mut peer_pid = None;
        if config.verify_server_uid {
            let cred = stream.peer_cred().map_err(ClientError::Connect)?;
            peer_pid = cred.pid().and_then(|pid| u32::try_from(pid).ok()).filter(|pid| *pid > 0);
            // SAFETY: `geteuid` has no preconditions and cannot fail on POSIX/Linux.
            let expected_uid = unsafe { libc::geteuid() };
            if cred.uid() != expected_uid {
                return Err(ClientError::PeerUidMismatch {
                    expected_uid,
                    peer_uid: cred.uid(),
                });
            }
        }

        // Complete Hello handshake synchronously before starting background multiplexer tasks.
        let hello_req = RequestEnvelope {
            request_id: 1,
            request: Request::Hello(HelloRequest {
                client_version: config.client_version,
                client_name: config.client_name,
                client_impl_version: config.client_impl_version,
                required_capabilities: config.required_capabilities,
            }),
        };
        let hello_frame = Frame::control_json(&hello_req)?;
        write_frame(&mut stream, &hello_frame).await?;

        let frame = read_frame(&mut stream, FrameLimits::default())
            .await?
            .ok_or(ClientError::ConnectionClosed)?;
        if frame.frame_type != FrameType::ControlJson || frame.stream_id != CONTROL_STREAM_ID {
            return Err(ClientError::UnexpectedResponse {
                expected: "control_json on stream 0",
            });
        }
        let env: ResponseEnvelope = serde_json::from_slice(&frame.payload)?;
        if env.request_id != 1 && env.request_id != 0 {
            return Err(ClientError::UnexpectedResponse {
                expected: "matching request_id",
            });
        }
        let server_hello = match env.outcome {
            ResponseOutcome::Ok {
                response: Response::Hello(server_hello),
            } => server_hello,
            ResponseOutcome::Ok { .. } => {
                return Err(ClientError::UnexpectedResponse { expected: "hello" });
            }
            ResponseOutcome::Err { error } => return Err(ClientError::Api(error)),
        };

        let max_payload = server_hello
            .limits
            .max_frame_payload_bytes
            .min(MAX_FRAME_PAYLOAD_BYTES);
        let frame_limits = FrameLimits {
            max_payload_bytes: max_payload,
        };
        let max_chunk_bytes = (max_payload.min(64 * 1024) as usize).max(1);

        let (mut read_half, mut write_half) = stream.into_split();
        let (writer_tx, mut writer_rx) = mpsc::channel::<Frame>(CLIENT_WRITER_QUEUE_CAP);

        let conn = Arc::new(ClientConn {
            writer_tx,
            next_request_id: AtomicU64::new(2),
            state: StdMutex::new(ConnState::new()),
            max_chunk_bytes,
            reader_task: StdMutex::new(None),
            writer_task: StdMutex::new(None),
        });

        let conn_for_writer = conn.clone();
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = writer_rx.recv().await {
                if let Err(err) = write_frame(&mut write_half, &frame).await {
                    conn_for_writer.fail_all(format!("client write failed: {err}"));
                    break;
                }
            }
        });

        let conn_for_reader = conn.clone();
        let reader_task = tokio::spawn(async move {
            loop {
                match read_frame(&mut read_half, frame_limits).await {
                    Ok(Some(frame)) => {
                        if frame.stream_id != CONTROL_STREAM_ID {
                            conn_for_reader.route_stream_frame(frame);
                            continue;
                        }
                        if frame.frame_type != FrameType::ControlJson {
                            conn_for_reader.fail_all("unexpected frame type on stream 0".into());
                            return;
                        }
                        let env: ResponseEnvelope = match serde_json::from_slice(&frame.payload) {
                            Ok(e) => e,
                            Err(err) => {
                                conn_for_reader.fail_all(format!("invalid control JSON: {err}"));
                                return;
                            }
                        };
                        if env.request_id == 0 {
                            let msg = match env.outcome {
                                ResponseOutcome::Err { error } => error.to_string(),
                                ResponseOutcome::Ok { .. } => {
                                    "unexpected response on request_id 0".to_string()
                                }
                            };
                            conn_for_reader.fail_all(msg);
                            return;
                        }

                        let outcome_res = match env.outcome {
                            ResponseOutcome::Ok { response } => Ok(response),
                            ResponseOutcome::Err { error } => Err(ClientError::Api(error)),
                        };

                        let mut guard = conn_for_reader
                            .state
                            .lock()
                            .expect("client conn state lock");
                        // Register any newly opened stream slot BEFORE notifying the caller and
                        // BEFORE reading the next frame so stream frames never race ahead.
                        match &outcome_res {
                            Ok(Response::OpenShell(resp)) => {
                                let (slot, init) = StreamInit::new_pair(resp.initial_window_bytes);
                                guard.streams.insert(resp.stream_id, slot);
                                guard.pending_stream_inits.insert(resp.stream_id, init);
                            }
                            Ok(Response::OpenServiceStream(resp)) => {
                                let (slot, init) = StreamInit::new_pair(resp.initial_window_bytes);
                                guard.streams.insert(resp.stream_id, slot);
                                guard.pending_stream_inits.insert(resp.stream_id, init);
                            }
                            Ok(Response::ImportSnapshotUploadReady(ready)) => {
                                let (slot, init) = StreamInit::new_pair(ready.initial_window_bytes);
                                guard.streams.insert(ready.stream_id, slot);
                                guard.pending_stream_inits.insert(ready.stream_id, init);
                            }
                            _ => {}
                        }
                        if let Some(tx) = guard.pending_rpcs.get(&env.request_id) {
                            let _ = tx.send(outcome_res);
                        }
                    }
                    Ok(None) => {
                        conn_for_reader.fail_all("daemon closed connection".into());
                        return;
                    }
                    Err(err) => {
                        conn_for_reader.fail_all(format!("client frame read failed: {err}"));
                        return;
                    }
                }
            }
        });

        *conn.reader_task.lock().expect("reader task lock") = Some(reader_task);
        *conn.writer_task.lock().expect("writer task lock") = Some(writer_task);

        Ok(Self {
            conn,
            server_hello,
            peer_pid,
        })
    }

    /// Kernel peer PID on the same connection as Hello, when UID verification was enabled.
    pub fn peer_pid(&self) -> Option<u32> {
        self.peer_pid
    }

    pub fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    pub fn capabilities(&self) -> &CapabilitySet {
        &self.server_hello.capabilities
    }

    pub fn supports(&self, capability: Capability) -> bool {
        self.server_hello.capabilities.supports(capability)
    }

    pub async fn status(&mut self) -> Result<DaemonStatus, ClientError> {
        match self.rpc(Request::Status).await? {
            Response::Status(status) => Ok(status),
            _ => Err(ClientError::UnexpectedResponse { expected: "status" }),
        }
    }

    /// Inspect bounded Rust cache status, actual allocated vs logical bytes, limits, reuse,
    /// fallback reasons, and active pins across all three stores.
    pub async fn rust_cache_status(
        &mut self,
        req: RustCacheStatusRequest,
    ) -> Result<RustCacheStatusReport, ClientError> {
        match self.rpc(Request::RustCacheStatus(req)).await? {
            Response::RustCacheStatus(report) => Ok(*report),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "rust_cache_status",
            }),
        }
    }

    /// Reclaim inactive, corrupt, version-mismatched, or targeted Rust cache entries safely
    /// without breaking active builds or deleting retained environment data.
    pub async fn rust_cache_cleanup(
        &mut self,
        req: RustCacheCleanupRequest,
    ) -> Result<RustCacheCleanupResponse, ClientError> {
        match self.rpc(Request::RustCacheCleanup(req)).await? {
            Response::RustCacheCleanup(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "rust_cache_cleanup",
            }),
        }
    }

    /// List stored snapshots and the references that protect them from cleanup.
    pub async fn list_snapshots(&mut self) -> Result<SnapshotInventory, ClientError> {
        self.require_snapshot_management().map_err(ClientError::Api)?;
        let mut after = None;
        let mut snapshots = Vec::new();
        loop {
            let reply = self.rpc(Request::ListSnapshots { after: after.clone() }).await?;
            let Response::ListSnapshots(mut page) = reply else {
                return Err(ClientError::UnexpectedResponse { expected: "list_snapshots" });
            };
            if page.schema_version != 1 || page.next_after.as_ref().is_some_and(|cursor| {
                after.as_ref().is_some_and(|last| cursor <= last)
                    || page.snapshots.last().map(|s| &s.snapshot_id) != Some(cursor)
            }) {
                return Err(ClientError::UnexpectedResponse { expected: "snapshot inventory v1 with an advancing cursor" });
            }
            snapshots.append(&mut page.snapshots);
            after = page.next_after;
            if after.is_none() {
                return Ok(SnapshotInventory { schema_version: 1, snapshots, next_after: None });
            }
        }
    }

    /// Preview cleanup for a set of snapshot IDs or apply it with the preview's confirmation.
    pub async fn snapshot_cleanup(
        &mut self,
        req: SnapshotCleanupRequest,
    ) -> Result<SnapshotCleanupResponse, ClientError> {
        self.require_snapshot_management()
            .map_err(|err| ClientError::Api(err.with_operation_id(req.operation_id.clone())))?;
        match self.rpc(Request::SnapshotCleanup(req)).await? {
            Response::SnapshotCleanup(result) => Ok(result),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "snapshot_cleanup",
            }),
        }
    }

    /// Preview Rust workload storage requirements without reserving capacity or cleaning caches.
    /// Requires protocol 1.5 and `RustCacheManagementV1`.
    pub async fn rust_storage_preflight(
        &mut self,
        req: RustStoragePreflightRequest,
    ) -> Result<RustStoragePreflightReport, ClientError> {
        match self.rpc(Request::RustStoragePreflight(req)).await? {
            Response::RustStoragePreflight(report) => Ok(*report),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "rust_storage_preflight",
            }),
        }
    }

    fn require_snapshot_management(&self) -> Result<(), ApiError> {
        let capability = Capability::SnapshotManagementV1;
        let reason = if !capability.is_defined_in(self.server_hello.negotiated_version) {
            "requires negotiated protocol version 1.4 or later"
        } else if !self.supports(capability) {
            self.capabilities()
                .unsupported_reason(capability)
                .unwrap_or("not supported by active daemon")
        } else {
            return Ok(());
        };
        Err(ApiError::unsupported_capability(capability, reason))
    }

    /// Stream a bounded snapshot archive to the daemon over a dedicated binary stream.
    ///
    /// Respects server-advertised chunk size and flow-control window credits, and supports
    /// idempotent replay when `operation_id` was already imported.
    pub async fn import_snapshot(
        &mut self,
        operation_id: OperationId,
        format: SnapshotFormat,
        archive_bytes: &[u8],
    ) -> Result<ImportSnapshotResponse, ClientError> {
        let declared_digest = SnapshotDigest::from_bytes(archive_bytes);
        self.import_snapshot_with_digest(operation_id, format, declared_digest, archive_bytes)
            .await
    }

    /// Variant allowing callers to pass an explicit `declared_digest` (useful for tests).
    pub async fn import_snapshot_with_digest(
        &mut self,
        operation_id: OperationId,
        format: SnapshotFormat,
        declared_digest: SnapshotDigest,
        archive_bytes: &[u8],
    ) -> Result<ImportSnapshotResponse, ClientError> {
        let (req_id, mut rx) = self
            .send_request(Request::ImportSnapshot(ImportSnapshotRequest {
                operation_id,
                format,
                declared_bytes: archive_bytes.len() as u64,
                declared_digest,
            }))
            .await?;

        let ready = match Self::recv_rpc_msg(&self.conn, req_id, &mut rx).await {
            Ok(Response::ImportSnapshot(replayed)) => {
                self.remove_pending_rpc(req_id);
                return Ok(replayed);
            }
            Ok(Response::ImportSnapshotUploadReady(ready)) => ready,
            Ok(_) => {
                self.remove_pending_rpc(req_id);
                return Err(ClientError::UnexpectedResponse {
                    expected: "import_snapshot_upload_ready or import_snapshot",
                });
            }
            Err(err) => {
                self.remove_pending_rpc(req_id);
                return Err(err);
            }
        };

        let init = self
            .take_stream_init(ready.stream_id)
            .ok_or(ClientError::ConnectionClosed)?;
        let chunk_size = (ready.max_chunk_bytes as usize).max(1);
        let mut offset = 0usize;

        while offset < archive_bytes.len() {
            let avail = loop {
                let notified = init.send_window_notify.notified();
                {
                    let sh = init.shared.lock().expect("stream shared state lock");
                    if sh.conn_closed {
                        self.conn.unregister_stream(ready.stream_id);
                        self.remove_pending_rpc(req_id);
                        return Err(ClientError::ConnectionClosed);
                    }
                    if let Some(ref err) = sh.reset_err {
                        self.conn.unregister_stream(ready.stream_id);
                        self.remove_pending_rpc(req_id);
                        return Err(ClientError::Api(err.clone()));
                    }
                }
                let w = init.send_window.load(Ordering::Acquire);
                if w > 0 {
                    break w;
                }
                if let Ok(next_resp) = rx.try_recv() {
                    self.conn.unregister_stream(ready.stream_id);
                    self.remove_pending_rpc(req_id);
                    return match next_resp {
                        Err(err) => Err(err),
                        Ok(_) => Err(ClientError::UnexpectedResponse {
                            expected: "stream_window_update",
                        }),
                    };
                }
                notified.await;
            };

            let to_send = (archive_bytes.len() - offset)
                .min(chunk_size)
                .min(avail.min(usize::MAX as u64) as usize);
            init.send_window
                .fetch_sub(to_send as u64, Ordering::AcqRel);
            let data_frame = Frame::stream_data(
                ready.stream_id,
                archive_bytes[offset..offset + to_send].to_vec(),
            )?;
            if self.conn.writer_tx.send(data_frame).await.is_err() {
                self.conn.unregister_stream(ready.stream_id);
                self.remove_pending_rpc(req_id);
                return Err(ClientError::ConnectionClosed);
            }
            offset += to_send;
        }

        let eof_frame = Frame::stream_half_close(ready.stream_id)?;
        let _ = self.conn.writer_tx.send(eof_frame).await;

        let final_res = Self::recv_rpc_msg(&self.conn, req_id, &mut rx).await;
        self.conn.unregister_stream(ready.stream_id);
        self.remove_pending_rpc(req_id);
        match final_res? {
            Response::ImportSnapshot(meta) => Ok(meta),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "import_snapshot",
            }),
        }
    }

    pub async fn create_environment(
        &mut self,
        req: CreateEnvironmentRequest,
    ) -> Result<CreateEnvironmentResponse, ClientError> {
        match self.rpc(Request::CreateEnvironment(req)).await? {
            Response::CreateEnvironment(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "create_environment",
            }),
        }
    }

    /// Request a trusted development environment for `project_id`.
    pub async fn create_development_environment(
        &mut self,
        create: CreateEnvironmentRequest,
        project_id: ProjectId,
    ) -> Result<CreateEnvironmentResponse, ClientError> {
        let capability = Capability::TrustedDevelopmentV1;
        let negotiated = self.server_hello.negotiated_version;
        // Only the daemon can distinguish a retry from a new request after revocation.
        if !capability.is_defined_in(negotiated) {
            return Err(ApiError::unsupported_capability(
                capability,
                "requires negotiated protocol version 1.1 or later",
            )
            .with_operation_id(create.operation_id)
            .into());
        }

        let request = CreateDevelopmentEnvironmentRequest { create, project_id };
        match self
            .rpc(Request::CreateDevelopmentEnvironment(request))
            .await?
        {
            Response::CreateEnvironment(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "create_environment",
            }),
        }
    }

    pub async fn list_environments(&mut self) -> Result<Vec<EnvironmentSummary>, ClientError> {
        match self.rpc(Request::ListEnvironments).await? {
            Response::ListEnvironments { environments } => Ok(environments),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "list_environments",
            }),
        }
    }

    pub async fn inspect_environment(
        &mut self,
        env_id: EnvironmentId,
    ) -> Result<EnvironmentDetail, ClientError> {
        match self.rpc(Request::InspectEnvironment { env_id }).await? {
            Response::InspectEnvironment { environment } => Ok(environment),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "inspect_environment",
            }),
        }
    }

    pub async fn start_environment(
        &mut self,
        operation_id: OperationId,
        env_id: EnvironmentId,
    ) -> Result<LifecycleMutationResponse, ClientError> {
        match self
            .rpc(Request::StartEnvironment {
                operation_id,
                env_id,
            })
            .await?
        {
            Response::StartEnvironment(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "start_environment",
            }),
        }
    }

    /// Resume a stopped environment at a new run generation.
    ///
    /// Retains persistent files and data but does not resurrect processes from prior generations.
    pub async fn resume_environment(
        &mut self,
        operation_id: OperationId,
        env_id: EnvironmentId,
    ) -> Result<LifecycleMutationResponse, ClientError> {
        self.start_environment(operation_id, env_id).await
    }

    pub async fn stop_environment(
        &mut self,
        operation_id: OperationId,
        env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<LifecycleMutationResponse, ClientError> {
        match self
            .rpc(Request::StopEnvironment {
                operation_id,
                env_id,
                expected_generation,
            })
            .await?
        {
            Response::StopEnvironment(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "stop_environment",
            }),
        }
    }

    pub async fn delete_environment(
        &mut self,
        operation_id: OperationId,
        env_id: EnvironmentId,
        confirm_env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<DeleteEnvironmentResponse, ClientError> {
        match self
            .rpc(Request::DeleteEnvironment {
                operation_id,
                env_id,
                confirm_env_id,
                expected_generation,
            })
            .await?
        {
            Response::DeleteEnvironment(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "delete_environment",
            }),
        }
    }

    pub async fn open_shell(
        &mut self,
        req: OpenShellRequest,
    ) -> Result<OpenShellResponse, ClientError> {
        match self.rpc(Request::OpenShell(req)).await? {
            Response::OpenShell(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "open_shell",
            }),
        }
    }

    /// Open a new shell or reconnect to an existing shell session with default flow control.
    pub async fn attach_shell(
        &mut self,
        req: OpenShellRequest,
    ) -> Result<ShellSession, ClientError> {
        self.attach_shell_with_config(req, ShellSessionConfig::default())
            .await
    }

    /// Open a new shell or reconnect to an existing shell session with custom flow control.
    pub async fn attach_shell_with_config(
        &mut self,
        req: OpenShellRequest,
        config: ShellSessionConfig,
    ) -> Result<ShellSession, ClientError> {
        let env_id = req.env_id.clone();
        let mode = req.mode;
        match self.rpc(Request::OpenShell(req)).await? {
            Response::OpenShell(resp) => {
                let init = self
                    .take_stream_init(resp.stream_id)
                    .ok_or(ClientError::ConnectionClosed)?;
                Ok(ShellSession::new(
                    self.conn.clone(),
                    env_id,
                    resp.run_generation,
                    resp.shell_id,
                    resp.stream_id,
                    mode,
                    resp.replay_truncated,
                    config,
                    init,
                ))
            }
            _ => Err(ClientError::UnexpectedResponse {
                expected: "open_shell",
            }),
        }
    }

    pub async fn resize_shell(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
        cols: u16,
        rows: u16,
    ) -> Result<(), ClientError> {
        match self
            .rpc(Request::ResizeShell {
                env_id,
                expected_generation,
                shell_id,
                cols,
                rows,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn signal_shell(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
        signal: ShellSignal,
    ) -> Result<(), ClientError> {
        match self
            .rpc(Request::SignalShell {
                env_id,
                expected_generation,
                shell_id,
                signal,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn detach_shell(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
    ) -> Result<(), ClientError> {
        match self
            .rpc(Request::DetachShell {
                env_id,
                expected_generation,
                shell_id,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn close_shell(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
    ) -> Result<(), ClientError> {
        match self
            .rpc(Request::CloseShell {
                env_id,
                expected_generation,
                shell_id,
            })
            .await?
        {
            Response::Ack => Ok(()),
            _ => Err(ClientError::UnexpectedResponse { expected: "ack" }),
        }
    }

    pub async fn list_services(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ClientError> {
        match self
            .rpc(Request::ListServices {
                env_id,
                expected_generation,
            })
            .await?
        {
            Response::ListServices { services } => Ok(services),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "list_services",
            }),
        }
    }

    /// Inspect one declared internal service by numeric loopback port.
    pub async fn inspect_service(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        internal_port: u16,
    ) -> Result<Option<ServiceInfo>, ClientError> {
        let services = self.list_services(env_id, expected_generation).await?;
        Ok(services
            .into_iter()
            .find(|svc| svc.internal_port == internal_port))
    }

    /// Open a bidirectional byte stream bound strictly to `(env_id, expected_generation, internal_port)`.
    pub async fn open_service_stream(
        &mut self,
        req: OpenServiceStreamRequest,
    ) -> Result<ServiceStream, ClientError> {
        let env_id = req.env_id.clone();
        match self.rpc(Request::OpenServiceStream(req)).await? {
            Response::OpenServiceStream(resp) => {
                let init = self
                    .take_stream_init(resp.stream_id)
                    .ok_or(ClientError::ConnectionClosed)?;
                Ok(ServiceStream::new(
                    self.conn.clone(),
                    resp.service_stream_id,
                    env_id,
                    resp.run_generation,
                    resp.internal_port,
                    resp.stream_id,
                    init,
                ))
            }
            _ => Err(ClientError::UnexpectedResponse {
                expected: "open_service_stream",
            }),
        }
    }

    /// Resolve a declared service by name within `(env_id, expected_generation)` and open a
    /// private loopback byte stream to its declared numeric port.
    pub async fn open_named_service_stream(
        &mut self,
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        service_name: &str,
    ) -> Result<ServiceStream, ClientError> {
        let services = self
            .list_services(env_id.clone(), expected_generation)
            .await?;
        let Some(svc) = services.into_iter().find(|s| s.name == service_name) else {
            return Err(ClientError::Api(ApiError::new(
                ErrorCode::NotFound,
                format!(
                    "declared service '{service_name}' was not found on environment '{env_id}'"
                ),
            )));
        };
        self.open_service_stream(OpenServiceStreamRequest {
            env_id,
            expected_generation,
            internal_port: svc.internal_port,
        })
        .await
    }

    pub async fn cancel_operation(
        &mut self,
        operation_id: OperationId,
    ) -> Result<CancelOperationResponse, ClientError> {
        match self.rpc(Request::CancelOperation { operation_id }).await? {
            Response::CancelOperation(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "cancel_operation",
            }),
        }
    }

    async fn rpc(&mut self, request: Request) -> Result<Response, ClientError> {
        request.check_version(self.server_hello.negotiated_version)?;
        let (req_id, mut rx) = self.send_request(request).await?;
        let res = Self::recv_rpc_msg(&self.conn, req_id, &mut rx).await;
        self.remove_pending_rpc(req_id);
        res
    }

    async fn send_request(
        &mut self,
        request: Request,
    ) -> Result<(u64, mpsc::UnboundedReceiver<Result<Response, ClientError>>), ClientError> {
        self.conn.send_request(request).await
    }

    async fn recv_rpc_msg(
        _conn: &Arc<ClientConn>,
        _req_id: u64,
        rx: &mut mpsc::UnboundedReceiver<Result<Response, ClientError>>,
    ) -> Result<Response, ClientError> {
        rx.recv().await.unwrap_or(Err(ClientError::ConnectionClosed))
    }

    fn remove_pending_rpc(&self, req_id: u64) {
        self.conn.remove_pending_rpc(req_id);
    }

    fn take_stream_init(&self, stream_id: u32) -> Option<StreamInit> {
        self.conn.take_stream_init(stream_id)
    }
}
