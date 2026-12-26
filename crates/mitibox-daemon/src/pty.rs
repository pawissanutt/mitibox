//! In-memory daemon interactive PTY session manager, bounded replay ring buffer, and
//! slow-reader isolation.
//!
//! Security & durability invariants:
//! - Terminal contents and replay buffers live strictly in bounded memory and are NEVER written
//!   to durable state files or logs.
//! - Every session and tombstone is keyed strictly by `(EnvironmentId, RunGeneration, ShellId)`.
//! - At most one `ShellMode::ReadWrite` writer may attach to a shell at a time.
//! - Shell slots are reserved before spawning the runtime PTY so concurrent opens cannot bypass
//!   per-environment `max_shells` or daemon `max_total_shells`.
//! - A lost or exited shell is tombstoned and reported explicitly (`ErrorCode::ShellLost`) rather
//!   than silently replaced.
//! - No mutex is held across `.await` or blocking runtime I/O.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mitibox_protocol::{
    ApiError, EnvironmentId, ErrorCode, RunGeneration, ShellCloseReason, ShellId, ShellMode,
};
use mitibox_runtime::{generate_random_hex_16, RuntimePty, RuntimePtyExit};
use tokio::sync::Notify;

use crate::access::AccessLease;

/// Operational bounds enforced by `ShellManager`.
#[derive(Debug, Clone)]
pub struct ShellLimits {
    pub max_total_shells: usize,
    pub max_attachments_per_shell: usize,
    pub max_replay_buffer_bytes: usize,
    pub max_slow_reader_buffer_bytes: usize,
    pub slow_reader_stall_timeout: Duration,
    pub max_tombstones_per_env: usize,
}

impl Default for ShellLimits {
    fn default() -> Self {
        Self {
            max_total_shells: 64,
            max_attachments_per_shell: 8,
            max_replay_buffer_bytes: 256 * 1024,
            max_slow_reader_buffer_bytes: 1024 * 1024,
            slow_reader_stall_timeout: Duration::from_secs(5),
            max_tombstones_per_env: 64,
        }
    }
}

/// Skip up to 3 leading UTF-8 continuation bytes (`0b10xxxxxx`) after a mid-stream truncation so
/// replay output never begins inside a split multi-byte character.
pub fn trim_leading_utf8_continuations(bytes: &[u8]) -> &[u8] {
    let mut skip = 0usize;
    while skip < bytes.len() && skip < 3 && (bytes[skip] & 0xC0) == 0x80 {
        skip += 1;
    }
    &bytes[skip..]
}

#[derive(Debug, Default)]
struct AttachmentQueue {
    chunks: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    closed: Option<ShellCloseReason>,
}

/// Memory-bounded per-attachment output channel connecting the PTY reader thread to one async
/// connection pump task.
pub struct AttachmentChannel {
    queue: Mutex<AttachmentQueue>,
    notify: Notify,
}

impl AttachmentChannel {
    fn new() -> Self {
        Self {
            queue: Mutex::new(AttachmentQueue::default()),
            notify: Notify::new(),
        }
    }

    fn try_push(&self, bytes: &[u8], max_bytes: usize) -> bool {
        let mut q = self.queue.lock().expect("attachment queue lock");
        if q.closed.is_some() {
            return false;
        }
        if q.queued_bytes.saturating_add(bytes.len()) > max_bytes {
            q.chunks.clear();
            q.queued_bytes = 0;
            q.closed = Some(ShellCloseReason::SlowReaderDropped);
            drop(q);
            self.notify.notify_waiters();
            return false;
        }
        q.chunks.push_back(bytes.to_vec());
        q.queued_bytes += bytes.len();
        drop(q);
        self.notify.notify_waiters();
        true
    }

    fn close_with(&self, reason: ShellCloseReason) {
        let mut q = self.queue.lock().expect("attachment queue lock");
        if q.closed.is_none() {
            q.closed = Some(reason);
        }
        drop(q);
        self.notify.notify_waiters();
    }

    /// Pop the next queued chunk, or return `None` once closed and drained.
    pub async fn next_item(&self) -> AttachmentItem {
        loop {
            let notified = self.notify.notified();
            {
                let mut q = self.queue.lock().expect("attachment queue lock");
                if let Some(chunk) = q.chunks.pop_front() {
                    q.queued_bytes = q.queued_bytes.saturating_sub(chunk.len());
                    return AttachmentItem::Data(chunk);
                }
                if let Some(ref reason) = q.closed {
                    return AttachmentItem::Closed(reason.clone());
                }
            }
            notified.await;
        }
    }
}

/// Event yielded by `AttachmentChannel::next_item`.
#[derive(Debug, Clone)]
pub enum AttachmentItem {
    Data(Vec<u8>),
    Closed(ShellCloseReason),
}

struct AttachmentRecord {
    conn_id: u64,
    stream_id: u32,
    mode: ShellMode,
    channel: Arc<AttachmentChannel>,
}

struct ShellInner {
    replay_buf: VecDeque<u8>,
    total_bytes_produced: u64,
    cols: u16,
    rows: u16,
    attachments: BTreeMap<u64, AttachmentRecord>,
    writer_attachment_id: Option<u64>,
    ended: Option<ShellCloseReason>,
}

struct ShellSessionEntry {
    env_id: EnvironmentId,
    generation: RunGeneration,
    shell_id: ShellId,
    pty: Arc<dyn RuntimePty>,
    lease: AccessLease,
    inner: Mutex<ShellInner>,
}

impl ShellSessionEntry {
    fn push_output(&self, bytes: &[u8], max_replay_bytes: usize, max_slow_reader_bytes: usize) {
        let mut inner = self.inner.lock().expect("shell session lock");
        if inner.ended.is_some() {
            return;
        }
        if max_replay_bytes > 0 {
            if bytes.len() >= max_replay_bytes {
                inner.replay_buf.clear();
                inner
                    .replay_buf
                    .extend(&bytes[bytes.len() - max_replay_bytes..]);
            } else {
                let overflow = inner
                    .replay_buf
                    .len()
                    .saturating_add(bytes.len())
                    .saturating_sub(max_replay_bytes);
                for _ in 0..overflow {
                    inner.replay_buf.pop_front();
                }
                inner.replay_buf.extend(bytes);
            }
        }
        inner.total_bytes_produced = inner.total_bytes_produced.saturating_add(bytes.len() as u64);

        let mut dropped = Vec::new();
        for (&att_id, att) in &inner.attachments {
            if !att.channel.try_push(bytes, max_slow_reader_bytes) {
                dropped.push(att_id);
            }
        }
        for att_id in dropped {
            inner.attachments.remove(&att_id);
            if inner.writer_attachment_id == Some(att_id) {
                inner.writer_attachment_id = None;
            }
        }
    }

    fn end_with(&self, reason: ShellCloseReason) {
        let mut inner = self.inner.lock().expect("shell session lock");
        if inner.ended.is_none() {
            inner.ended = Some(reason.clone());
        }
        let channels: Vec<Arc<AttachmentChannel>> = std::mem::take(&mut inner.attachments)
            .into_values()
            .map(|att| att.channel)
            .collect();
        inner.writer_attachment_id = None;
        drop(inner);

        for ch in channels {
            ch.close_with(reason.clone());
        }
    }
}

/// Returned handle representing one active client attachment to a shell session.
pub struct AttachedShell {
    pub env_id: EnvironmentId,
    pub generation: RunGeneration,
    pub shell_id: ShellId,
    pub attachment_id: u64,
    pub stream_id: u32,
    pub mode: ShellMode,
    pub pty: Arc<dyn RuntimePty>,
    pub lease: AccessLease,
    pub channel: Arc<AttachmentChannel>,
    pub replay: Vec<u8>,
    pub replay_truncated: bool,
}

#[derive(Default)]
struct ManagerState {
    sessions: BTreeMap<(EnvironmentId, RunGeneration, ShellId), Arc<ShellSessionEntry>>,
    pending_opens_per_env: BTreeMap<EnvironmentId, usize>,
    pending_opens_total: usize,
    tombstones: BTreeMap<(EnvironmentId, RunGeneration), VecDeque<(ShellId, ShellCloseReason)>>,
    next_attachment_id: u64,
}

impl ManagerState {
    fn record_tombstone(
        &mut self,
        env_id: EnvironmentId,
        generation: RunGeneration,
        shell_id: ShellId,
        reason: ShellCloseReason,
        max_per_env: usize,
    ) {
        let q = self.tombstones.entry((env_id, generation)).or_default();
        if let Some((_, existing)) = q.iter_mut().find(|(sid, _)| sid == &shell_id) {
            *existing = reason;
            return;
        }
        while q.len() >= max_per_env {
            q.pop_front();
        }
        q.push_back((shell_id, reason));
    }

    fn find_tombstone(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Option<ShellCloseReason> {
        self.tombstones
            .get(&(env_id.clone(), generation))
            .and_then(|q| q.iter().find(|(sid, _)| sid == shell_id).map(|(_, r)| r.clone()))
    }

    fn next_att_id(&mut self) -> u64 {
        self.next_attachment_id = self.next_attachment_id.wrapping_add(1).max(1);
        self.next_attachment_id
    }
}

/// RAII reservation holding one shell slot for `env_id` until either committed or dropped.
pub struct ShellSlotGuard {
    manager: Arc<ShellManager>,
    env_id: EnvironmentId,
    committed: bool,
}

impl Drop for ShellSlotGuard {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = self.manager.state.lock().expect("shell manager lock");
            st.pending_opens_total = st.pending_opens_total.saturating_sub(1);
            if let Some(count) = st.pending_opens_per_env.get_mut(&self.env_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.pending_opens_per_env.remove(&self.env_id);
                }
            }
        }
    }
}

fn shell_lost_error(reason: &ShellCloseReason) -> ApiError {
    let message = match reason {
        ShellCloseReason::Exited { code } => {
            format!("shell has already exited with status {code}")
        }
        ShellCloseReason::Signaled { signal } => {
            format!("shell was terminated by signal {signal}")
        }
        ShellCloseReason::EnvironmentStopped => {
            "shell was closed because the environment stopped".to_string()
        }
        ShellCloseReason::GenerationChanged => {
            "shell was invalidated because the environment run generation changed".to_string()
        }
        ShellCloseReason::Cancelled => "shell was closed".to_string(),
        _ => "interactive shell was lost".to_string(),
    };
    let encoded = serde_json::to_string(reason).expect("ShellCloseReason serialization is infallible");
    ApiError::new(ErrorCode::ShellLost, message)
        .with_retryable(false)
        .with_detail(ShellCloseReason::DETAIL_KEY, encoded)
}

fn map_pty_exit(exit: RuntimePtyExit) -> ShellCloseReason {
    match exit {
        RuntimePtyExit::Exited { code } => ShellCloseReason::Exited { code },
        RuntimePtyExit::Signaled { signal } => ShellCloseReason::Signaled { signal },
        RuntimePtyExit::Lost { .. } => ShellCloseReason::ShellLost,
    }
}

/// Pending PTY resize request returned when a `ReadWrite` client reconnects with new dimensions.
pub type PendingPtyResize = (Arc<dyn RuntimePty>, u16, u16);

/// Coordinates all active interactive PTY sessions and attachments across environments.
pub struct ShellManager {
    limits: ShellLimits,
    state: Mutex<ManagerState>,
}

impl ShellManager {
    pub fn new(limits: ShellLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            state: Mutex::new(ManagerState::default()),
        })
    }

    pub fn limits(&self) -> &ShellLimits {
        &self.limits
    }

    /// Reserve one shell slot before calling blocking `RuntimeAdapter::spawn_pty`.
    pub fn reserve_slot(
        self: &Arc<Self>,
        env_id: &EnvironmentId,
        max_shells_for_env: u16,
    ) -> Result<ShellSlotGuard, ApiError> {
        let mut st = self.state.lock().expect("shell manager lock");
        let active_total = st.sessions.len().saturating_add(st.pending_opens_total);
        if active_total >= self.limits.max_total_shells {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "maximum daemon interactive shell limit ({}) reached",
                    self.limits.max_total_shells
                ),
            ));
        }
        let active_for_env = st
            .sessions
            .keys()
            .filter(|(eid, _, _)| eid == env_id)
            .count()
            .saturating_add(st.pending_opens_per_env.get(env_id).copied().unwrap_or(0));
        if active_for_env >= max_shells_for_env as usize {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "maximum interactive shell limit ({max_shells_for_env}) reached for environment '{env_id}'"
                ),
            ));
        }
        st.pending_opens_total += 1;
        *st.pending_opens_per_env.entry(env_id.clone()).or_insert(0) += 1;
        Ok(ShellSlotGuard {
            manager: self.clone(),
            env_id: env_id.clone(),
            committed: false,
        })
    }

    /// Commit a reserved slot into a live shell session and start its PTY output reader thread.
    #[allow(clippy::too_many_arguments)]
    pub fn register_new_session(
        self: &Arc<Self>,
        mut guard: ShellSlotGuard,
        env_id: EnvironmentId,
        generation: RunGeneration,
        pty: Arc<dyn RuntimePty>,
        lease: AccessLease,
        cols: u16,
        rows: u16,
        conn_id: u64,
        stream_id: u32,
        mode: ShellMode,
    ) -> AttachedShell {
        let shell_id =
            ShellId::parse(format!("sh_{}", generate_random_hex_16())).expect("valid shell id");
        let channel = Arc::new(AttachmentChannel::new());

        let (attachment_id, entry) = {
            let mut st = self.state.lock().expect("shell manager lock");
            guard.committed = true;
            st.pending_opens_total = st.pending_opens_total.saturating_sub(1);
            if let Some(count) = st.pending_opens_per_env.get_mut(&guard.env_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    st.pending_opens_per_env.remove(&guard.env_id);
                }
            }

            let attachment_id = st.next_att_id();
            let mut attachments = BTreeMap::new();
            attachments.insert(
                attachment_id,
                AttachmentRecord {
                    conn_id,
                    stream_id,
                    mode,
                    channel: channel.clone(),
                },
            );
            let writer_attachment_id = if mode == ShellMode::ReadWrite {
                Some(attachment_id)
            } else {
                None
            };
            let entry = Arc::new(ShellSessionEntry {
                env_id: env_id.clone(),
                generation,
                shell_id: shell_id.clone(),
                pty: pty.clone(),
                lease: lease.clone(),
                inner: Mutex::new(ShellInner {
                    replay_buf: VecDeque::new(),
                    total_bytes_produced: 0,
                    cols,
                    rows,
                    attachments,
                    writer_attachment_id,
                    ended: None,
                }),
            });
            st.sessions
                .insert((env_id.clone(), generation, shell_id.clone()), entry.clone());
            (attachment_id, entry)
        };

        let mgr = self.clone();
        let entry_for_thread = entry;
        let _ = thread::Builder::new()
            .name("mitibox-pty-read".to_string())
            .spawn(move || {
                let read_chunk = (16 * 1024).min(mgr.limits.max_slow_reader_buffer_bytes.max(1));
                let mut buf = vec![0u8; read_chunk];
                loop {
                    match entry_for_thread.pty.read_output(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            entry_for_thread.push_output(
                                &buf[..n],
                                mgr.limits.max_replay_buffer_bytes,
                                mgr.limits.max_slow_reader_buffer_bytes,
                            );
                        }
                        Err(_) => break,
                    }
                }
                let exit = entry_for_thread.pty.wait_exit();
                let reason = map_pty_exit(exit);
                mgr.on_pty_exited(
                    &entry_for_thread.env_id,
                    entry_for_thread.generation,
                    &entry_for_thread.shell_id,
                    reason,
                );
            });

        AttachedShell {
            env_id,
            generation,
            shell_id,
            attachment_id,
            stream_id,
            mode,
            pty,
            lease,
            channel,
            replay: Vec::new(),
            replay_truncated: false,
        }
    }

    fn on_pty_exited(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
        reason: ShellCloseReason,
    ) {
        let removed = {
            let mut st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            let entry = st.sessions.remove(&key);
            if entry.is_some() {
                st.record_tombstone(
                    env_id.clone(),
                    generation,
                    shell_id.clone(),
                    reason.clone(),
                    self.limits.max_tombstones_per_env,
                );
            }
            entry
        };
        if let Some(entry) = removed {
            entry.end_with(reason);
        }
    }

    /// Attach to an existing live shell inside the exact `(env_id, generation)` with an atomic
    /// replay-to-live cutover and optional resize if `mode == ReadWrite`.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_existing(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
        conn_id: u64,
        stream_id: u32,
        mode: ShellMode,
        cols: u16,
        rows: u16,
        replay_bytes: u32,
    ) -> Result<(AttachedShell, Option<PendingPtyResize>), ApiError> {
        let (entry, att_id) = {
            let mut st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            let Some(entry) = st.sessions.get(&key).cloned() else {
                if let Some(reason) = st.find_tombstone(env_id, generation, shell_id) {
                    return Err(shell_lost_error(&reason));
                }
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("shell '{shell_id}' was not found in environment '{env_id}' generation {generation}"),
                ));
            };
            let att_id = st.next_att_id();
            (entry, att_id)
        };

        let channel = Arc::new(AttachmentChannel::new());
        let (replay, replay_truncated, resize_target) = {
            let mut inner = entry.inner.lock().expect("shell session lock");
            if let Some(ref reason) = inner.ended {
                return Err(shell_lost_error(reason));
            }
            if mode == ShellMode::ReadWrite && inner.writer_attachment_id.is_some() {
                return Err(ApiError::new(
                    ErrorCode::WriterConflict,
                    format!("shell '{shell_id}' already has an active read-write writer"),
                ));
            }
            if inner.attachments.len() >= self.limits.max_attachments_per_shell {
                return Err(ApiError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "maximum attachments ({}) reached for shell '{shell_id}'",
                        self.limits.max_attachments_per_shell
                    ),
                ));
            }

            let requested = (replay_bytes as usize).min(self.limits.max_replay_buffer_bytes);
            let available = inner.replay_buf.len();
            let take = requested.min(available);
            let skip = available - take;
            let raw_slice: Vec<u8> = inner.replay_buf.iter().skip(skip).copied().collect();
            let cut_mid_stream = inner.total_bytes_produced > take as u64;
            let replay = if cut_mid_stream && !raw_slice.is_empty() {
                trim_leading_utf8_continuations(&raw_slice).to_vec()
            } else {
                raw_slice
            };
            let replay_truncated = inner.total_bytes_produced > replay.len() as u64;

            inner.attachments.insert(
                att_id,
                AttachmentRecord {
                    conn_id,
                    stream_id,
                    mode,
                    channel: channel.clone(),
                },
            );
            if mode == ShellMode::ReadWrite {
                inner.writer_attachment_id = Some(att_id);
            }

            let resize_target = if mode == ShellMode::ReadWrite
                && (inner.cols != cols || inner.rows != rows)
            {
                inner.cols = cols;
                inner.rows = rows;
                Some((entry.pty.clone(), cols, rows))
            } else {
                None
            };
            (replay, replay_truncated, resize_target)
        };

        Ok((
            AttachedShell {
                env_id: env_id.clone(),
                generation,
                shell_id: shell_id.clone(),
                attachment_id: att_id,
                stream_id,
                mode,
                pty: entry.pty.clone(),
                lease: entry.lease.clone(),
                channel,
                replay,
                replay_truncated,
            },
            resize_target,
        ))
    }

    /// Confirm this exact attachment still owns the write lock and the generation lease is valid.
    pub fn authorize_write(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
        attachment_id: u64,
    ) -> Result<Arc<dyn RuntimePty>, ApiError> {
        let entry = {
            let st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            let Some(entry) = st.sessions.get(&key).cloned() else {
                if let Some(reason) = st.find_tombstone(env_id, generation, shell_id) {
                    return Err(shell_lost_error(&reason));
                }
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("shell '{shell_id}' was not found"),
                ));
            };
            entry
        };
        if !entry.lease.is_valid() {
            return Err(ApiError::new(
                ErrorCode::ShellUnavailable,
                "environment run generation is no longer active",
            ));
        }
        let inner = entry.inner.lock().expect("shell session lock");
        if let Some(ref reason) = inner.ended {
            return Err(shell_lost_error(reason));
        }
        if inner.writer_attachment_id != Some(attachment_id) {
            return Err(ApiError::new(
                ErrorCode::WriterConflict,
                "attachment does not hold write ownership for this shell",
            ));
        }
        Ok(entry.pty.clone())
    }

    fn authorize_conn_control(
        &self,
        conn_id: u64,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<Arc<ShellSessionEntry>, ApiError> {
        let entry = {
            let st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            let Some(entry) = st.sessions.get(&key).cloned() else {
                if let Some(reason) = st.find_tombstone(env_id, generation, shell_id) {
                    return Err(shell_lost_error(&reason));
                }
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("shell '{shell_id}' was not found in environment '{env_id}' generation {generation}"),
                ));
            };
            entry
        };
        let inner = entry.inner.lock().expect("shell session lock");
        if let Some(ref reason) = inner.ended {
            return Err(shell_lost_error(reason));
        }
        if let Some(writer_id) = inner.writer_attachment_id {
            let writer_conn = inner.attachments.get(&writer_id).map(|a| a.conn_id);
            if writer_conn != Some(conn_id) {
                return Err(ApiError::new(
                    ErrorCode::WriterConflict,
                    format!("another client holds write ownership for shell '{shell_id}'"),
                ));
            }
        } else {
            let is_readonly_only = inner
                .attachments
                .values()
                .any(|a| a.conn_id == conn_id && a.mode == ShellMode::ReadOnly);
            if is_readonly_only {
                return Err(ApiError::new(
                    ErrorCode::WriterConflict,
                    "read-only attachment cannot control this shell",
                ));
            }
        }
        drop(inner);
        Ok(entry)
    }

    pub fn prepare_resize(
        &self,
        conn_id: u64,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
        cols: u16,
        rows: u16,
    ) -> Result<Arc<dyn RuntimePty>, ApiError> {
        let entry = self.authorize_conn_control(conn_id, env_id, generation, shell_id)?;
        let mut inner = entry.inner.lock().expect("shell session lock");
        inner.cols = cols;
        inner.rows = rows;
        Ok(entry.pty.clone())
    }

    pub fn prepare_signal(
        &self,
        conn_id: u64,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<Arc<dyn RuntimePty>, ApiError> {
        let entry = self.authorize_conn_control(conn_id, env_id, generation, shell_id)?;
        Ok(entry.pty.clone())
    }

    /// Detach all attachments belonging to `conn_id` from one shell, leaving the PTY running.
    pub fn detach_connection_from_shell(
        &self,
        conn_id: u64,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<Vec<u32>, ApiError> {
        let entry = {
            let st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            let Some(entry) = st.sessions.get(&key).cloned() else {
                if let Some(reason) = st.find_tombstone(env_id, generation, shell_id) {
                    return Err(shell_lost_error(&reason));
                }
                return Err(ApiError::new(
                    ErrorCode::NotFound,
                    format!("shell '{shell_id}' was not found in environment '{env_id}' generation {generation}"),
                ));
            };
            entry
        };

        let (stream_ids, channels) = {
            let mut inner = entry.inner.lock().expect("shell session lock");
            let matching: Vec<u64> = inner
                .attachments
                .iter()
                .filter(|(_, a)| a.conn_id == conn_id)
                .map(|(&id, _)| id)
                .collect();
            if matching.is_empty() {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("connection is not attached to shell '{shell_id}'"),
                ));
            }
            let mut stream_ids = Vec::with_capacity(matching.len());
            let mut channels = Vec::with_capacity(matching.len());
            for att_id in matching {
                if let Some(att) = inner.attachments.remove(&att_id) {
                    stream_ids.push(att.stream_id);
                    channels.push(att.channel);
                }
                if inner.writer_attachment_id == Some(att_id) {
                    inner.writer_attachment_id = None;
                }
            }
            (stream_ids, channels)
        };

        for ch in channels {
            ch.close_with(ShellCloseReason::Detached);
        }
        Ok(stream_ids)
    }

    /// Detach a single attachment, releasing its writer lock if held, leaving the PTY running.
    pub fn detach_attachment(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
        attachment_id: u64,
        reason: ShellCloseReason,
    ) {
        let entry = {
            let st = self.state.lock().expect("shell manager lock");
            st.sessions
                .get(&(env_id.clone(), generation, shell_id.clone()))
                .cloned()
        };
        let Some(entry) = entry else {
            return;
        };
        let channel = {
            let mut inner = entry.inner.lock().expect("shell session lock");
            if inner.writer_attachment_id == Some(attachment_id) {
                inner.writer_attachment_id = None;
            }
            inner.attachments.remove(&attachment_id).map(|a| a.channel)
        };
        if let Some(ch) = channel {
            ch.close_with(reason);
        }
    }

    /// Detach every attachment owned by `conn_id` across all live shells without killing PTYs.
    pub fn detach_all_for_connection(&self, conn_id: u64) {
        let entries: Vec<Arc<ShellSessionEntry>> = {
            let st = self.state.lock().expect("shell manager lock");
            st.sessions.values().cloned().collect()
        };
        for entry in entries {
            let channels: Vec<Arc<AttachmentChannel>> = {
                let mut inner = entry.inner.lock().expect("shell session lock");
                let ids: Vec<u64> = inner
                    .attachments
                    .iter()
                    .filter(|(_, a)| a.conn_id == conn_id)
                    .map(|(&id, _)| id)
                    .collect();
                let mut chs = Vec::with_capacity(ids.len());
                for att_id in ids {
                    if inner.writer_attachment_id == Some(att_id) {
                        inner.writer_attachment_id = None;
                    }
                    if let Some(att) = inner.attachments.remove(&att_id) {
                        chs.push(att.channel);
                    }
                }
                chs
            };
            for ch in channels {
                ch.close_with(ShellCloseReason::Detached);
            }
        }
    }

    /// Explicitly close a shell session, tombstone it with `Cancelled`, and return its PTY handle
    /// for the caller to terminate and reap outside any lock.
    pub fn close_shell(
        &self,
        conn_id: u64,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<Arc<dyn RuntimePty>, ApiError> {
        let entry = self.authorize_conn_control(conn_id, env_id, generation, shell_id)?;
        {
            let mut st = self.state.lock().expect("shell manager lock");
            let key = (env_id.clone(), generation, shell_id.clone());
            st.sessions.remove(&key);
            st.record_tombstone(
                env_id.clone(),
                generation,
                shell_id.clone(),
                ShellCloseReason::Cancelled,
                self.limits.max_tombstones_per_env,
            );
        }
        entry.end_with(ShellCloseReason::Cancelled);
        Ok(entry.pty.clone())
    }

    /// Invalidate and detach all sessions and tombstones for `(env_id, generation)`.
    pub fn invalidate_env_generation(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        reason: ShellCloseReason,
    ) -> Vec<Arc<dyn RuntimePty>> {
        let removed: Vec<Arc<ShellSessionEntry>> = {
            let mut st = self.state.lock().expect("shell manager lock");
            let keys: Vec<_> = st
                .sessions
                .keys()
                .filter(|(eid, gen, _)| eid == env_id && *gen == generation)
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = st.sessions.remove(&key) {
                    out.push(entry);
                }
            }
            st.tombstones.remove(&(env_id.clone(), generation));
            out
        };
        for entry in &removed {
            entry.end_with(reason.clone());
        }
        removed.into_iter().map(|e| e.pty.clone()).collect()
    }

    /// Invalidate and detach all sessions and tombstones across every generation of `env_id`.
    pub fn invalidate_all_for_env(
        &self,
        env_id: &EnvironmentId,
        reason: ShellCloseReason,
    ) -> Vec<Arc<dyn RuntimePty>> {
        let removed: Vec<Arc<ShellSessionEntry>> = {
            let mut st = self.state.lock().expect("shell manager lock");
            let keys: Vec<_> = st
                .sessions
                .keys()
                .filter(|(eid, _, _)| eid == env_id)
                .cloned()
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = st.sessions.remove(&key) {
                    out.push(entry);
                }
            }
            let tkeys: Vec<_> = st
                .tombstones
                .keys()
                .filter(|(eid, _)| eid == env_id)
                .cloned()
                .collect();
            for tkey in tkeys {
                st.tombstones.remove(&tkey);
            }
            out
        };
        for entry in &removed {
            entry.end_with(reason.clone());
        }
        removed.into_iter().map(|e| e.pty.clone()).collect()
    }

    /// Close all active daemon PTY bridge entries during graceful daemon shutdown.
    pub fn shutdown_all(&self) -> Vec<Arc<dyn RuntimePty>> {
        let removed: Vec<Arc<ShellSessionEntry>> = {
            let mut st = self.state.lock().expect("shell manager lock");
            let all = std::mem::take(&mut st.sessions);
            st.tombstones.clear();
            all.into_values().collect()
        };
        for entry in &removed {
            entry.end_with(ShellCloseReason::Detached);
        }
        removed.into_iter().map(|e| e.pty.clone()).collect()
    }

    pub fn active_shell_count(&self, env_id: &EnvironmentId) -> u16 {
        let st = self.state.lock().expect("shell manager lock");
        let count = st.sessions.keys().filter(|(eid, _, _)| eid == env_id).count();
        u16::try_from(count).unwrap_or(u16::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_leading_utf8_continuation_bytes_cleanly() {
        let s = "café 🚀";
        let bytes = s.as_bytes();
        // Cut inside 'é' (2-byte sequence at index 3..5)
        assert_eq!(trim_leading_utf8_continuations(&bytes[4..]), " 🚀".as_bytes());
        // Cut inside '🚀' (4-byte sequence starting at index 6)
        assert_eq!(trim_leading_utf8_continuations(&bytes[7..]), b"");
        assert_eq!(trim_leading_utf8_continuations(&bytes[8..]), b"");
        assert_eq!(trim_leading_utf8_continuations(&bytes[9..]), b"");
        // Valid UTF-8 prefix is untouched
        assert_eq!(trim_leading_utf8_continuations(bytes), bytes);
        assert_eq!(trim_leading_utf8_continuations(b""), b"");
    }

    #[test]
    fn reserve_slot_enforces_per_env_and_global_limits() {
        let mgr = ShellManager::new(ShellLimits {
            max_total_shells: 3,
            ..ShellLimits::default()
        });
        let env_a = EnvironmentId::parse("env_0123456789abcdef").unwrap();
        let env_b = EnvironmentId::parse("env_fedcba9876543210").unwrap();

        let g1 = mgr.reserve_slot(&env_a, 2).unwrap();
        let g2 = mgr.reserve_slot(&env_a, 2).unwrap();
        let err = mgr.reserve_slot(&env_a, 2).err().expect("env cap");
        assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);

        let g3 = mgr.reserve_slot(&env_b, 2).unwrap();
        let err = mgr.reserve_slot(&env_b, 2).err().expect("global cap");
        assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);

        drop(g1);
        let _g4 = mgr.reserve_slot(&env_a, 2).unwrap();
        drop((g2, g3));
    }

    #[test]
    fn tombstones_are_bounded_per_env_generation() {
        let mut st = ManagerState::default();
        let env_id = EnvironmentId::parse("env_0123456789abcdef").unwrap();
        let gen = RunGeneration::new(1);
        let s1 = ShellId::parse("sh_0000000000000001").unwrap();
        let s2 = ShellId::parse("sh_0000000000000002").unwrap();
        let s3 = ShellId::parse("sh_0000000000000003").unwrap();

        st.record_tombstone(env_id.clone(), gen, s1.clone(), ShellCloseReason::ShellLost, 2);
        st.record_tombstone(env_id.clone(), gen, s2.clone(), ShellCloseReason::Exited { code: 0 }, 2);
        st.record_tombstone(env_id.clone(), gen, s3.clone(), ShellCloseReason::Exited { code: 7 }, 2);

        assert_eq!(st.find_tombstone(&env_id, gen, &s1), None);
        assert_eq!(
            st.find_tombstone(&env_id, gen, &s2),
            Some(ShellCloseReason::Exited { code: 0 })
        );
        assert_eq!(
            st.find_tombstone(&env_id, gen, &s3),
            Some(ShellCloseReason::Exited { code: 7 })
        );
    }
}
