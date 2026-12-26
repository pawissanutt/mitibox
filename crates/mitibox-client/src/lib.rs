//! Typed async Rust client for the local MitiBox Unix-socket API.
//!
//! Downstream consumers (including standalone tools or higher-level orchestrators) can pin
//! this crate without a sibling checkout or any dependency on Podman or Kithyard.

use std::path::Path;

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::{LifecycleMutationResponse, ResponseOutcome};
use mitibox_protocol::{
    ApiError, CancelOperationResponse, Capability, CapabilitySet, CreateEnvironmentRequest,
    CreateEnvironmentResponse, DaemonStatus, DeleteEnvironmentResponse, EnvironmentDetail,
    EnvironmentId, EnvironmentSummary, Frame, FrameError, FrameLimits, FrameType, HelloRequest,
    ImportSnapshotRequest, ImportSnapshotResponse, OpenServiceStreamRequest,
    OpenServiceStreamResponse, OpenShellRequest, OpenShellResponse, OperationId, ProtocolVersion,
    Request, RequestEnvelope, Response, ResponseEnvelope, RunGeneration, ServerHello, ServiceInfo,
    SnapshotDigest, SnapshotFormat, CONTROL_STREAM_ID, MAX_FRAME_PAYLOAD_BYTES, PROTOCOL_VERSION,
};
use thiserror::Error;
use tokio::net::UnixStream;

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
    stream: UnixStream,
    next_request_id: u64,
    frame_limits: FrameLimits,
    server_hello: ServerHello,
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
        let stream = UnixStream::connect(socket_path.as_ref())
            .await
            .map_err(ClientError::Connect)?;

        if config.verify_server_uid {
            let cred = stream.peer_cred().map_err(ClientError::Connect)?;
            // SAFETY: `geteuid` has no preconditions and cannot fail on POSIX/Linux.
            let expected_uid = unsafe { libc::geteuid() };
            if cred.uid() != expected_uid {
                return Err(ClientError::PeerUidMismatch {
                    expected_uid,
                    peer_uid: cred.uid(),
                });
            }
        }

        let mut client = Self {
            stream,
            next_request_id: 1,
            frame_limits: FrameLimits::default(),
            server_hello: ServerHello {
                negotiated_version: config.client_version,
                server_version: config.client_version,
                daemon_version: String::new(),
                runtime: mitibox_protocol::RuntimeHealth {
                    ready: false,
                    summary: String::new(),
                    is_test_runtime: false,
                },
                capabilities: CapabilitySet::default(),
                limits: Default::default(),
            },
        };

        let hello_req = Request::Hello(HelloRequest {
            client_version: config.client_version,
            client_name: config.client_name,
            client_impl_version: config.client_impl_version,
            required_capabilities: config.required_capabilities,
        });

        match client.rpc(hello_req).await? {
            Response::Hello(server_hello) => {
                client.frame_limits = FrameLimits {
                    max_payload_bytes: server_hello
                        .limits
                        .max_frame_payload_bytes
                        .min(MAX_FRAME_PAYLOAD_BYTES),
                };
                client.server_hello = server_hello;
                Ok(client)
            }
            _ => Err(ClientError::UnexpectedResponse { expected: "hello" }),
        }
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
        let req_id = self.send_request(Request::ImportSnapshot(ImportSnapshotRequest {
            operation_id,
            format,
            declared_bytes: archive_bytes.len() as u64,
            declared_digest,
        }))
        .await?;

        let ready = match self.read_control_response(req_id).await? {
            Response::ImportSnapshot(replayed) => return Ok(replayed),
            Response::ImportSnapshotUploadReady(ready) => ready,
            _ => {
                return Err(ClientError::UnexpectedResponse {
                    expected: "import_snapshot_upload_ready or import_snapshot",
                })
            }
        };

        let chunk_size = (ready.max_chunk_bytes as usize).max(1);
        let mut window_remaining = ready.initial_window_bytes as usize;
        let mut offset = 0usize;

        while offset < archive_bytes.len() {
            while window_remaining == 0 {
                let frame = read_frame(&mut self.stream, self.frame_limits)
                    .await?
                    .ok_or(ClientError::ConnectionClosed)?;
                if frame.stream_id == ready.stream_id
                    && frame.frame_type == FrameType::StreamWindowUpdate
                {
                    window_remaining += frame.window_credit()? as usize;
                } else if frame.stream_id == CONTROL_STREAM_ID
                    && frame.frame_type == FrameType::ControlJson
                {
                    let env: ResponseEnvelope = serde_json::from_slice(&frame.payload)?;
                    return match env.outcome {
                        ResponseOutcome::Err { error } => Err(ClientError::Api(error)),
                        ResponseOutcome::Ok { .. } => Err(ClientError::UnexpectedResponse {
                            expected: "stream_window_update",
                        }),
                    };
                } else {
                    return Err(ClientError::UnexpectedResponse {
                        expected: "stream_window_update",
                    });
                }
            }

            let to_send = (archive_bytes.len() - offset)
                .min(chunk_size)
                .min(window_remaining);
            let data_frame = Frame::stream_data(
                ready.stream_id,
                archive_bytes[offset..offset + to_send].to_vec(),
            )?;
            write_frame(&mut self.stream, &data_frame).await?;
            offset += to_send;
            window_remaining -= to_send;
        }

        let eof_frame = Frame::stream_half_close(ready.stream_id)?;
        write_frame(&mut self.stream, &eof_frame).await?;

        // Drain any trailing StreamWindowUpdate frames until the final ControlJson response arrives.
        loop {
            let frame = read_frame(&mut self.stream, self.frame_limits)
                .await?
                .ok_or(ClientError::ConnectionClosed)?;
            if frame.stream_id == ready.stream_id
                && frame.frame_type == FrameType::StreamWindowUpdate
            {
                continue;
            }
            let resp = self.decode_control_response(frame, req_id)?;
            return match resp {
                Response::ImportSnapshot(meta) => Ok(meta),
                _ => Err(ClientError::UnexpectedResponse {
                    expected: "import_snapshot",
                }),
            };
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

    pub async fn open_service_stream(
        &mut self,
        req: OpenServiceStreamRequest,
    ) -> Result<OpenServiceStreamResponse, ClientError> {
        match self.rpc(Request::OpenServiceStream(req)).await? {
            Response::OpenServiceStream(resp) => Ok(resp),
            _ => Err(ClientError::UnexpectedResponse {
                expected: "open_service_stream",
            }),
        }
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
        let req_id = self.send_request(request).await?;
        self.read_control_response(req_id).await
    }

    async fn send_request(&mut self, request: Request) -> Result<u64, ClientError> {
        let req_id = self.next_request_id;
        self.next_request_id += 1;
        let envelope = RequestEnvelope {
            request_id: req_id,
            request,
        };
        let frame = Frame::control_json(&envelope)?;
        write_frame(&mut self.stream, &frame).await?;
        Ok(req_id)
    }

    async fn read_control_response(&mut self, expected_req_id: u64) -> Result<Response, ClientError> {
        let frame = read_frame(&mut self.stream, self.frame_limits)
            .await?
            .ok_or(ClientError::ConnectionClosed)?;
        self.decode_control_response(frame, expected_req_id)
    }

    fn decode_control_response(
        &self,
        frame: Frame,
        expected_req_id: u64,
    ) -> Result<Response, ClientError> {
        if frame.frame_type != FrameType::ControlJson || frame.stream_id != CONTROL_STREAM_ID {
            return Err(ClientError::UnexpectedResponse {
                expected: "control_json on stream 0",
            });
        }
        let env: ResponseEnvelope = serde_json::from_slice(&frame.payload)?;
        if env.request_id != expected_req_id && env.request_id != 0 {
            return Err(ClientError::UnexpectedResponse {
                expected: "matching request_id",
            });
        }
        match env.outcome {
            ResponseOutcome::Ok { response } => Ok(response),
            ResponseOutcome::Err { error } => Err(ClientError::Api(error)),
        }
    }
}
