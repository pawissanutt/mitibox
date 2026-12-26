//! Pure-`std` wire codec, FIPS 180-4 SHA-256, deterministic `ar` hashing, dep-info / stderr
//! artifact templating, and `rustc` invocation classifier shared between `mitibox-runtime` and
//! `/usr/local/bin/mitibox-rustc-wrap`.
//!
//! Intentionally depends ONLY on Rust `std` so `profiles/rust-shell/Containerfile` compiles the
//! exact same source offline inside the pinned Rust image (matching the container's glibc).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

pub const RUST_CACHE_SCHEMA_VERSION: u32 = 1;
pub const RUST_CACHE_BACKEND_NAME: &str = "mediated_rustc_v1";

pub const MAX_META_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ACTION_FRAME_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_DIR_HASH_FILES: usize = 4096;
pub const MAX_DIR_HASH_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_WIRE_LIST_ITEMS: usize = 16_384;

pub const SENTINEL_OUT_DIR: &str = "__MITIBOX_OUT_DIR__";
pub const SENTINEL_CWD: &str = "__MITIBOX_CWD__";
pub const SENTINEL_BUILD_OUT_DIR: &str = "__MITIBOX_BUILD_OUT_DIR__";

pub const MSG_LOOKUP_MANIFEST_REQ: u8 = 1;
pub const MSG_MANIFEST_RESP: u8 = 2;
pub const MSG_FETCH_ACTION_REQ: u8 = 3;
pub const MSG_ACTION_RESP: u8 = 4;
pub const MSG_STORE_ACTION_REQ: u8 = 5;
pub const MSG_ACK_RESP: u8 = 6;
pub const MSG_ERROR_RESP: u8 = 7;
pub const MSG_REPORT_EVENT_REQ: u8 = 8;

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-256 (pure std)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256Hasher {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().expect("64 bytes");
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn update_len_prefixed(&mut self, bytes: &[u8]) {
        self.update(&(bytes.len() as u64).to_le_bytes());
        self.update(bytes);
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize()
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256_bytes(data))
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut h = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

pub fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// Deterministic `ar` static archive hashing
// ---------------------------------------------------------------------------

/// Hash a file's bytes, or if it is a Unix `ar` archive (`!<arch>\n`), hash its normalized
/// member names, modes, sizes, and payloads while ignoring volatile `mtime`/`uid`/`gid` headers.
/// Falls back to raw SHA-256 on non-archives or any malformed archive header.
pub fn hash_file_or_ar_deterministic(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    let n = file.read(&mut magic)?;
    if n < 8 || &magic != b"!<arch>\n" {
        drop(file);
        return sha256_file(path);
    }
    let meta = file.metadata()?;
    if meta.len() > MAX_DIR_HASH_BYTES {
        drop(file);
        return sha256_file(path);
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    data.extend_from_slice(&magic);
    file.read_to_end(&mut data)?;
    if let Some(hex) = hash_ar_bytes_deterministic(&data) {
        Ok(hex)
    } else {
        Ok(sha256_hex(&data))
    }
}

pub fn hash_ar_bytes_deterministic(data: &[u8]) -> Option<String> {
    if data.len() < 8 || &data[..8] != b"!<arch>\n" {
        return None;
    }
    let mut members: Vec<(Vec<u8>, Vec<u8>, &[u8])> = Vec::new();
    let mut gnu_strtab: Option<&[u8]> = None;
    let mut pos = 8usize;

    while pos < data.len() {
        if data.len() - pos < 60 {
            return None;
        }
        let hdr = &data[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return None;
        }
        pos += 60;
        let name_field = &hdr[0..16];
        let mode_field = trim_ascii_spaces(&hdr[40..48]);
        let size_str = std::str::from_utf8(trim_ascii_spaces(&hdr[48..58])).ok()?;
        let size: usize = size_str.parse().ok()?;
        let end = pos.checked_add(size)?;
        if end > data.len() {
            return None;
        }
        let mut payload = &data[pos..end];
        let padded_end = end.checked_add(size & 1)?;
        if padded_end > data.len() {
            return None;
        }
        pos = padded_end;

        let trimmed_name = trim_ascii_spaces(name_field);
        if trimmed_name == b"//" {
            gnu_strtab = Some(payload);
            continue;
        }
        if trimmed_name == b"/" || trimmed_name == b"/SYM64/" {
            // Symbol index tables can be regenerated from members and may carry ordering quirks;
            // still hash raw payload deterministically without mtime/uid/gid.
            members.push((trimmed_name.to_vec(), mode_field.to_vec(), payload));
            continue;
        }
        let resolved_name = if let Some(off_bytes) = trimmed_name.strip_prefix(b"/") {
            let off_str = std::str::from_utf8(off_bytes).ok()?;
            let off: usize = off_str.parse().ok()?;
            let tab = gnu_strtab?;
            if off >= tab.len() {
                return None;
            }
            let slice = &tab[off..];
            let end_idx = slice
                .iter()
                .position(|&b| b == b'/' || b == b'\n')
                .unwrap_or(slice.len());
            slice[..end_idx].to_vec()
        } else if let Some(len_bytes) = trimmed_name.strip_prefix(b"#1/") {
            let len_str = std::str::from_utf8(len_bytes).ok()?;
            let ext_len: usize = len_str.parse().ok()?;
            if ext_len > payload.len() {
                return None;
            }
            let ext = &payload[..ext_len];
            let nul_pos = ext.iter().position(|&b| b == 0).unwrap_or(ext.len());
            payload = &payload[ext_len..];
            ext[..nul_pos].to_vec()
        } else {
            let mut n = trimmed_name;
            if let Some(stripped) = n.strip_suffix(b"/") {
                n = stripped;
            }
            n.to_vec()
        };
        members.push((resolved_name, mode_field.to_vec(), payload));
    }

    let mut h = Sha256Hasher::new();
    h.update(b"mitibox.ar.deterministic.v1\0");
    h.update(&(members.len() as u64).to_le_bytes());
    for (name, mode, payload) in members {
        h.update_len_prefixed(&name);
        h.update_len_prefixed(&mode);
        h.update_len_prefixed(payload);
    }
    Some(h.finalize_hex())
}

fn trim_ascii_spaces(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ')
        .map(|i| i + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

// ---------------------------------------------------------------------------
// Wire protocol types & length-prefixed binary codec
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum WireFileDepKind {
    CwdRelative = 1,
    OutDirRelative = 2,
    Absolute = 3,
    BuildOutDirRelative = 4,
}

impl WireFileDepKind {
    pub fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::CwdRelative),
            2 => Ok(Self::OutDirRelative),
            3 => Ok(Self::Absolute),
            4 => Ok(Self::BuildOutDirRelative),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid file dep kind",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WireFileDep {
    pub kind: WireFileDepKind,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WireEnvDep {
    pub key: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireManifestCandidate {
    pub action_key: String,
    pub file_deps: Vec<WireFileDep>,
    pub env_deps: Vec<WireEnvDep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireManifestStatus {
    Candidates = 1,
    Miss = 2,
    Rejected = 3,
}

impl WireManifestStatus {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::Candidates),
            2 => Ok(Self::Miss),
            3 => Ok(Self::Rejected),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid manifest status",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookupManifestReq {
    pub primary_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestResp {
    pub status: WireManifestStatus,
    pub candidates: Vec<WireManifestCandidate>,
    pub reject_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchActionReq {
    pub primary_key: String,
    pub action_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireActionStatus {
    Hit = 1,
    Miss = 2,
    Rejected = 3,
}

impl WireActionStatus {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::Hit),
            2 => Ok(Self::Miss),
            3 => Ok(Self::Rejected),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid action status",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireArtifactPayload {
    pub filename: String,
    pub sha256: String,
    pub executable: bool,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionResp {
    pub status: WireActionStatus,
    pub reject_reason: String,
    pub artifacts: Vec<WireArtifactPayload>,
    pub dep_info_filename: String,
    pub dep_info_template: String,
    pub stdout: Vec<u8>,
    pub stderr_template: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreActionReq {
    pub primary_key: String,
    pub action_key: String,
    pub file_deps: Vec<WireFileDep>,
    pub env_deps: Vec<WireEnvDep>,
    pub artifacts: Vec<WireArtifactPayload>,
    pub dep_info_filename: String,
    pub dep_info_template: String,
    pub stdout: Vec<u8>,
    pub stderr_template: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WireEventKind {
    HitComplete = 1,
    Miss = 2,
    Bypass = 3,
    CompileFailed = 4,
    RestoreVerifyFailed = 5,
}

impl WireEventKind {
    fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            1 => Ok(Self::HitComplete),
            2 => Ok(Self::Miss),
            3 => Ok(Self::Bypass),
            4 => Ok(Self::CompileFailed),
            5 => Ok(Self::RestoreVerifyFailed),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid event kind",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportEventReq {
    pub kind: WireEventKind,
    pub reason: String,
    pub restore_bytes: u64,
    pub restore_duration_us: u64,
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn opt_str(&mut self, s: &Option<String>) {
        match s {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                self.str(v);
            }
        }
    }
    fn finish(self) -> Vec<u8> {
        self.buf
    }
}

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn rem(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn u8(&mut self) -> io::Result<u8> {
        if self.rem() < 1 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire u8",
            ));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid wire bool",
            )),
        }
    }
    fn u32(&mut self) -> io::Result<u32> {
        if self.rem() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire u32",
            ));
        }
        let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }
    fn u64(&mut self) -> io::Result<u64> {
        if self.rem() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire u64",
            ));
        }
        let v = u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
    fn count(&mut self) -> io::Result<usize> {
        let c = self.u32()? as usize;
        if c > MAX_WIRE_LIST_ITEMS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "wire list exceeds maximum item bound",
            ));
        }
        Ok(c)
    }
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > self.rem() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated wire bytes",
            ));
        }
        let out = self.data[self.pos..self.pos + len].to_vec();
        self.pos += len;
        Ok(out)
    }
    fn str(&mut self) -> io::Result<String> {
        let b = self.bytes()?;
        String::from_utf8(b)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 on wire"))
    }
    fn opt_str(&mut self) -> io::Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid wire option tag",
            )),
        }
    }
    fn finish(&self) -> io::Result<()> {
        if self.rem() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in wire frame",
            ));
        }
        Ok(())
    }
}

pub fn write_wire_frame(
    w: &mut impl Write,
    msg_type: u8,
    payload: &[u8],
    max_len: usize,
) -> io::Result<()> {
    if payload.len() > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wire frame exceeds maximum payload limit",
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    w.write_all(&len_be)?;
    w.write_all(&[msg_type])?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_wire_frame(r: &mut impl Read, max_len: usize) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match r.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let msg_type = header[4];
    if len > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("incoming wire frame length {len} exceeds bound {max_len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some((msg_type, payload)))
}

impl LookupManifestReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.str(&self.primary_key);
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let primary_key = r.str()?;
        r.finish()?;
        Ok(Self { primary_key })
    }
}

fn encode_file_deps(w: &mut WireWriter, deps: &[WireFileDep]) {
    w.u32(deps.len() as u32);
    for d in deps {
        w.u8(d.kind as u8);
        w.str(&d.path);
    }
}

fn decode_file_deps(r: &mut WireReader<'_>) -> io::Result<Vec<WireFileDep>> {
    let n = r.count()?;
    let mut out = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        let kind = WireFileDepKind::from_u8(r.u8()?)?;
        let path = r.str()?;
        out.push(WireFileDep { kind, path });
    }
    Ok(out)
}

fn encode_env_deps(w: &mut WireWriter, deps: &[WireEnvDep]) {
    w.u32(deps.len() as u32);
    for e in deps {
        w.str(&e.key);
        w.opt_str(&e.value);
    }
}

fn decode_env_deps(r: &mut WireReader<'_>) -> io::Result<Vec<WireEnvDep>> {
    let n = r.count()?;
    let mut out = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let key = r.str()?;
        let value = r.opt_str()?;
        out.push(WireEnvDep { key, value });
    }
    Ok(out)
}

fn encode_artifacts(w: &mut WireWriter, artifacts: &[WireArtifactPayload]) {
    w.u32(artifacts.len() as u32);
    for a in artifacts {
        w.str(&a.filename);
        w.str(&a.sha256);
        w.bool(a.executable);
        w.bytes(&a.bytes);
    }
}

fn decode_artifacts(r: &mut WireReader<'_>) -> io::Result<Vec<WireArtifactPayload>> {
    let n = r.count()?;
    let mut out = Vec::with_capacity(n.min(32));
    for _ in 0..n {
        let filename = r.str()?;
        let sha256 = r.str()?;
        let executable = r.bool()?;
        let bytes = r.bytes()?;
        out.push(WireArtifactPayload {
            filename,
            sha256,
            executable,
            bytes,
        });
    }
    Ok(out)
}

impl ManifestResp {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.u8(self.status as u8);
        w.str(&self.reject_reason);
        w.u32(self.candidates.len() as u32);
        for c in &self.candidates {
            w.str(&c.action_key);
            encode_file_deps(&mut w, &c.file_deps);
            encode_env_deps(&mut w, &c.env_deps);
        }
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let status = WireManifestStatus::from_u8(r.u8()?)?;
        let reject_reason = r.str()?;
        let n = r.count()?;
        let mut candidates = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            let action_key = r.str()?;
            let file_deps = decode_file_deps(&mut r)?;
            let env_deps = decode_env_deps(&mut r)?;
            candidates.push(WireManifestCandidate {
                action_key,
                file_deps,
                env_deps,
            });
        }
        r.finish()?;
        Ok(Self {
            status,
            candidates,
            reject_reason,
        })
    }
}

impl FetchActionReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.str(&self.primary_key);
        w.str(&self.action_key);
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let primary_key = r.str()?;
        let action_key = r.str()?;
        r.finish()?;
        Ok(Self {
            primary_key,
            action_key,
        })
    }
}

impl ActionResp {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.u8(self.status as u8);
        w.str(&self.reject_reason);
        encode_artifacts(&mut w, &self.artifacts);
        w.str(&self.dep_info_filename);
        w.str(&self.dep_info_template);
        w.bytes(&self.stdout);
        w.bytes(&self.stderr_template);
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let status = WireActionStatus::from_u8(r.u8()?)?;
        let reject_reason = r.str()?;
        let artifacts = decode_artifacts(&mut r)?;
        let dep_info_filename = r.str()?;
        let dep_info_template = r.str()?;
        let stdout = r.bytes()?;
        let stderr_template = r.bytes()?;
        r.finish()?;
        Ok(Self {
            status,
            reject_reason,
            artifacts,
            dep_info_filename,
            dep_info_template,
            stdout,
            stderr_template,
        })
    }
}

impl StoreActionReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.str(&self.primary_key);
        w.str(&self.action_key);
        encode_file_deps(&mut w, &self.file_deps);
        encode_env_deps(&mut w, &self.env_deps);
        encode_artifacts(&mut w, &self.artifacts);
        w.str(&self.dep_info_filename);
        w.str(&self.dep_info_template);
        w.bytes(&self.stdout);
        w.bytes(&self.stderr_template);
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let primary_key = r.str()?;
        let action_key = r.str()?;
        let file_deps = decode_file_deps(&mut r)?;
        let env_deps = decode_env_deps(&mut r)?;
        let artifacts = decode_artifacts(&mut r)?;
        let dep_info_filename = r.str()?;
        let dep_info_template = r.str()?;
        let stdout = r.bytes()?;
        let stderr_template = r.bytes()?;
        r.finish()?;
        Ok(Self {
            primary_key,
            action_key,
            file_deps,
            env_deps,
            artifacts,
            dep_info_filename,
            dep_info_template,
            stdout,
            stderr_template,
        })
    }
}

impl ReportEventReq {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.u8(self.kind as u8);
        w.str(&self.reason);
        w.u64(self.restore_bytes);
        w.u64(self.restore_duration_us);
        w.finish()
    }
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        let mut r = WireReader::new(data);
        let kind = WireEventKind::from_u8(r.u8()?)?;
        let reason = r.str()?;
        let restore_bytes = r.u64()?;
        let restore_duration_us = r.u64()?;
        r.finish()?;
        Ok(Self {
            kind,
            reason,
            restore_bytes,
            restore_duration_us,
        })
    }
}

pub fn encode_string_payload(s: &str) -> Vec<u8> {
    let mut w = WireWriter::new();
    w.str(s);
    w.finish()
}

pub fn decode_string_payload(data: &[u8]) -> io::Result<String> {
    let mut r = WireReader::new(data);
    let s = r.str()?;
    r.finish()?;
    Ok(s)
}

// ---------------------------------------------------------------------------
// Path safety & artifact filename validation
// ---------------------------------------------------------------------------

pub fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

pub fn is_safe_relative_subpath(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    let mut any = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => any = true,
            _ => return false,
        }
    }
    any
}

fn contains_any_sentinel(text: &str) -> bool {
    text.contains(SENTINEL_OUT_DIR)
        || text.contains(SENTINEL_CWD)
        || text.contains(SENTINEL_BUILD_OUT_DIR)
}

fn strip_path_prefix_boundary<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return None;
    }
    let rest = path.strip_prefix(p)?;
    if rest.is_empty() {
        Some("")
    } else if let Some(after_slash) = rest.strip_prefix('/') {
        Some(after_slash)
    } else {
        None
    }
}

fn replace_path_prefix_token(text: &str, prefix: &str, sentinel: &str) -> String {
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rem = text;
    while let Some(idx) = rem.find(p) {
        let before_ok = idx == 0 || {
            let b = rem.as_bytes()[idx - 1];
            b.is_ascii_whitespace()
                || matches!(b, b':' | b'=' | b'"' | b'\'' | b',' | b'(' | b'[' | b'\n')
        };
        let after_pos = idx + p.len();
        let after_ok = after_pos == rem.len() || {
            let b = rem.as_bytes()[after_pos];
            matches!(b, b'/' | b':' | b'"' | b'\'' | b',' | b')' | b']' | b'\n' | b' ')
        };
        if before_ok && after_ok {
            out.push_str(&rem[..idx]);
            out.push_str(sentinel);
            rem = &rem[after_pos..];
        } else {
            out.push_str(&rem[..after_pos]);
            rem = &rem[after_pos..];
        }
    }
    out.push_str(rem);
    out
}

/// Template producer `out_dir`, `build_out_dir`, and `cwd` prefixes longest-first.
pub fn template_paths(
    text: &str,
    out_dir: &str,
    cwd: &str,
    build_out_dir: Option<&str>,
) -> Option<String> {
    if contains_any_sentinel(text) {
        return None;
    }
    let mut pairs: Vec<(&str, &str)> = vec![(out_dir, SENTINEL_OUT_DIR), (cwd, SENTINEL_CWD)];
    if let Some(b) = build_out_dir {
        if !b.is_empty() {
            pairs.push((b, SENTINEL_BUILD_OUT_DIR));
        }
    }
    // Longest prefix wins so nested dirs (e.g., out_dir inside cwd) are templated accurately.
    pairs.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let mut cur = text.to_string();
    for (prefix, sentinel) in pairs {
        cur = replace_path_prefix_token(&cur, prefix, sentinel);
    }
    Some(cur)
}

/// Rewrite templated path sentinels back to consumer's exact paths.
pub fn rewrite_paths(
    template: &str,
    out_dir: &str,
    cwd: &str,
    build_out_dir: Option<&str>,
) -> Option<String> {
    let mut s = template.replace(SENTINEL_OUT_DIR, out_dir.trim_end_matches('/'));
    s = s.replace(SENTINEL_CWD, cwd.trim_end_matches('/'));
    if s.contains(SENTINEL_BUILD_OUT_DIR) {
        let b = build_out_dir?;
        if b.is_empty() {
            return None;
        }
        s = s.replace(SENTINEL_BUILD_OUT_DIR, b.trim_end_matches('/'));
    }
    Some(s)
}

// ---------------------------------------------------------------------------
// `.d` Makefile dep-info parsing & templating
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDepInfo {
    pub file_deps: Vec<WireFileDep>,
    pub env_deps: Vec<WireEnvDep>,
    pub dep_info_template: String,
}

fn split_dep_info_paths(rhs: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = rhs.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.peek().copied() {
                Some(' ') => {
                    chars.next();
                    cur.push(' ');
                }
                Some('\\') => {
                    chars.next();
                    cur.push('\\');
                }
                Some('#') => {
                    chars.next();
                    cur.push('#');
                }
                Some(':') => {
                    chars.next();
                    cur.push(':');
                }
                _ => cur.push('\\'),
            },
            ' ' | '\t' => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn find_unescaped_rule_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b':' {
            let next = bytes.get(i + 1).copied();
            if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn classify_dep_path(
    raw_dep: &str,
    out_dir: &str,
    cwd: &str,
    build_out_dir: Option<&str>,
) -> Option<WireFileDep> {
    if raw_dep.contains('\0') {
        return None;
    }
    if !raw_dep.starts_with('/') {
        let norm = raw_dep.strip_prefix("./").unwrap_or(raw_dep);
        if !is_safe_relative_subpath(norm) {
            return None;
        }
        return Some(WireFileDep {
            kind: WireFileDepKind::CwdRelative,
            path: norm.to_string(),
        });
    }
    // Check nested directories longest-first.
    let mut checks: Vec<(&str, WireFileDepKind)> = vec![
        (out_dir, WireFileDepKind::OutDirRelative),
        (cwd, WireFileDepKind::CwdRelative),
    ];
    if let Some(b) = build_out_dir {
        if !b.is_empty() {
            checks.push((b, WireFileDepKind::BuildOutDirRelative));
        }
    }
    checks.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    for (prefix, kind) in checks {
        if let Some(rel) = strip_path_prefix_boundary(raw_dep, prefix) {
            if !is_safe_relative_subpath(rel) {
                return None;
            }
            return Some(WireFileDep {
                kind,
                path: rel.to_string(),
            });
        }
    }
    Some(WireFileDep {
        kind: WireFileDepKind::Absolute,
        path: raw_dep.to_string(),
    })
}

pub fn parse_and_template_dep_info(
    raw_text: &str,
    out_dir: &str,
    cwd: &str,
    build_out_dir: Option<&str>,
) -> Option<ParsedDepInfo> {
    if contains_any_sentinel(raw_text) {
        return None;
    }
    let mut file_deps_set = BTreeSet::new();
    let mut env_deps_map: BTreeMap<String, Option<String>> = BTreeMap::new();

    for raw_line in raw_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# env-dep:") {
            if let Some((k, v)) = rest.split_once('=') {
                env_deps_map.insert(k.to_string(), Some(v.to_string()));
            } else {
                env_deps_map.insert(rest.to_string(), None);
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let colon = find_unescaped_rule_colon(line)?;
        let rhs = line[colon + 1..].trim();
        if rhs.is_empty() {
            continue;
        }
        for dep in split_dep_info_paths(rhs) {
            let classified = classify_dep_path(&dep, out_dir, cwd, build_out_dir)?;
            file_deps_set.insert(classified);
        }
    }

    let dep_info_template = template_paths(raw_text, out_dir, cwd, build_out_dir)?;
    Some(ParsedDepInfo {
        file_deps: file_deps_set.into_iter().collect(),
        env_deps: env_deps_map
            .into_iter()
            .map(|(key, value)| WireEnvDep { key, value })
            .collect(),
        dep_info_template,
    })
}

pub fn resolve_file_dep_path(
    dep: &WireFileDep,
    out_dir: &Path,
    cwd: &Path,
    build_out_dir: Option<&Path>,
) -> Option<PathBuf> {
    match dep.kind {
        WireFileDepKind::CwdRelative => {
            if !is_safe_relative_subpath(&dep.path) {
                return None;
            }
            Some(cwd.join(&dep.path))
        }
        WireFileDepKind::OutDirRelative => {
            if !is_safe_relative_subpath(&dep.path) {
                return None;
            }
            Some(out_dir.join(&dep.path))
        }
        WireFileDepKind::BuildOutDirRelative => {
            if !is_safe_relative_subpath(&dep.path) {
                return None;
            }
            Some(build_out_dir?.join(&dep.path))
        }
        WireFileDepKind::Absolute => {
            if !dep.path.starts_with('/') || dep.path.contains('\0') {
                return None;
            }
            Some(PathBuf::from(&dep.path))
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON string unescape/escape + rustc stderr artifact line templating
// ---------------------------------------------------------------------------

fn json_unescape_string(raw: &str) -> Option<(String, usize)> {
    // Expects raw to start with '"'
    let bytes = raw.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        let ch = raw[i..].chars().next()?;
        i += ch.len_utf8();
        match ch {
            '"' => return Some((out, i)),
            '\\' => {
                let esc = raw[i..].chars().next()?;
                i += esc.len_utf8();
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        if i + 4 > bytes.len() {
                            return None;
                        }
                        let hex = &raw[i..i + 4];
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        i += 4;
                        out.push(char::from_u32(code)?);
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
    None
}

fn json_escape_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn find_json_string_field(line: &str, key: &str) -> Option<(usize, usize, String)> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel_idx) = line[search_from..].find(&needle) {
        let key_start = search_from + rel_idx;
        let mut cursor = key_start + needle.len();
        while cursor < line.len() && line.as_bytes()[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if line.as_bytes().get(cursor).copied() == Some(b':') {
            cursor += 1;
            while cursor < line.len() && line.as_bytes()[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if line.as_bytes().get(cursor).copied() == Some(b'"') {
                let (val, consumed) = json_unescape_string(&line[cursor..])?;
                return Some((cursor, cursor + consumed, val));
            }
            return None;
        }
        search_from = key_start + needle.len();
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStderrArtifacts {
    pub dep_info_filename: String,
    pub artifact_filenames: Vec<String>,
    pub stderr_template: Vec<u8>,
}

/// Parse `rustc --error-format=json --json=...,artifacts,...` stderr lines, validate every
/// artifact lies strictly inside `out_dir` as a single normal filename, and template the
/// `"artifact"` path with `SENTINEL_OUT_DIR`.
pub fn parse_and_template_stderr_artifacts(
    stderr: &[u8],
    out_dir: &str,
) -> Option<ParsedStderrArtifacts> {
    let text = std::str::from_utf8(stderr).ok()?;
    if text.contains(SENTINEL_OUT_DIR) {
        return None;
    }
    let mut dep_info_filename: Option<String> = None;
    let mut artifacts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut out_lines = Vec::new();

    for line in text.split_inclusive('\n') {
        let (content, ending) = if let Some(s) = line.strip_suffix('\n') {
            (s, "\n")
        } else {
            (line, "")
        };
        if content.starts_with('{') {
            if let Some((_, _, msg_type)) = find_json_string_field(content, "$message_type") {
                if msg_type == "artifact" {
                    let (val_start, val_end, artifact_path) =
                        find_json_string_field(content, "artifact")?;
                    let emit = find_json_string_field(content, "emit").map(|(_, _, e)| e)?;
                    let filename = strip_path_prefix_boundary(&artifact_path, out_dir)?;
                    if !is_safe_single_filename(filename) {
                        return None;
                    }
                    if emit == "dep-info" {
                        if dep_info_filename.is_some() {
                            return None;
                        }
                        dep_info_filename = Some(filename.to_string());
                    } else if seen.insert(filename.to_string()) {
                        artifacts.push(filename.to_string());
                    }
                    let templated_val =
                        json_escape_string(&format!("{SENTINEL_OUT_DIR}/{filename}"));
                    let mut rewritten = String::with_capacity(content.len() + 16);
                    rewritten.push_str(&content[..val_start]);
                    rewritten.push_str(&templated_val);
                    rewritten.push_str(&content[val_end..]);
                    rewritten.push_str(ending);
                    out_lines.push(rewritten);
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
    }

    let dep_info_filename = dep_info_filename?;
    let mut combined = String::new();
    for l in out_lines {
        combined.push_str(&l);
    }
    Some(ParsedStderrArtifacts {
        dep_info_filename,
        artifact_filenames: artifacts,
        stderr_template: combined.into_bytes(),
    })
}

/// Rewrite templated artifact lines in stderr back to `consumer_out_dir`, validating every
/// `"artifact"` path resolves strictly inside `consumer_out_dir` as a single normal filename.
pub fn rewrite_and_validate_stderr_artifacts(
    stderr_template: &[u8],
    consumer_out_dir: &str,
) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(stderr_template).ok()?;
    let trimmed_out = consumer_out_dir.trim_end_matches('/');
    let mut out = String::with_capacity(text.len() + 64);

    for line in text.split_inclusive('\n') {
        let (content, ending) = if let Some(s) = line.strip_suffix('\n') {
            (s, "\n")
        } else {
            (line, "")
        };
        if content.starts_with('{') {
            if let Some((_, _, msg_type)) = find_json_string_field(content, "$message_type") {
                if msg_type == "artifact" {
                    let (val_start, val_end, tmpl_path) =
                        find_json_string_field(content, "artifact")?;
                    let filename = strip_path_prefix_boundary(&tmpl_path, SENTINEL_OUT_DIR)?;
                    if !is_safe_single_filename(filename) {
                        return None;
                    }
                    let concrete = json_escape_string(&format!("{trimmed_out}/{filename}"));
                    out.push_str(&content[..val_start]);
                    out.push_str(&concrete);
                    out.push_str(&content[val_end..]);
                    out.push_str(ending);
                    continue;
                }
            }
        }
        out.push_str(line);
    }
    Some(out.into_bytes())
}

// ---------------------------------------------------------------------------
// Deterministic directory hashing & action-key derivation
// ---------------------------------------------------------------------------

pub fn hash_directory_deterministic(dir: &Path) -> Result<String, &'static str> {
    let meta = fs::symlink_metadata(dir).map_err(|_| "unsafe_input_bounds")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("unsafe_input_bounds");
    }
    let mut files = Vec::new();
    let mut total_bytes = 0u64;
    collect_dir_files(dir, dir, &mut files, &mut total_bytes)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut h = Sha256Hasher::new();
    h.update(b"mitibox.dir.deterministic.v1\0");
    h.update(&(files.len() as u64).to_le_bytes());
    for (rel, path) in files {
        let digest = hash_file_or_ar_deterministic(&path).map_err(|_| "unsafe_input_bounds")?;
        h.update_len_prefixed(rel.as_bytes());
        h.update_len_prefixed(digest.as_bytes());
    }
    Ok(h.finalize_hex())
}

fn collect_dir_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
    total_bytes: &mut u64,
) -> Result<(), &'static str> {
    let entries = fs::read_dir(cur).map_err(|_| "unsafe_input_bounds")?;
    for entry in entries {
        let entry = entry.map_err(|_| "unsafe_input_bounds")?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|_| "unsafe_input_bounds")?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err("unsafe_input_bounds");
        }
        if ft.is_dir() {
            collect_dir_files(root, &p, out, total_bytes)?;
        } else if ft.is_file() {
            if out.len() >= MAX_DIR_HASH_FILES {
                return Err("unsafe_input_bounds");
            }
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *total_bytes > MAX_DIR_HASH_BYTES {
                return Err("unsafe_input_bounds");
            }
            let rel = p
                .strip_prefix(root)
                .map_err(|_| "unsafe_input_bounds")?
                .to_str()
                .ok_or("unsafe_input_bounds")?
                .to_string();
            out.push((rel, p));
        } else {
            return Err("unsafe_input_bounds");
        }
    }
    Ok(())
}

fn hash_linking_search_dir(dir: &Path, skip_out_dir: &Path) -> Result<String, &'static str> {
    if let (Ok(dc), Ok(oc)) = (fs::canonicalize(dir), fs::canonicalize(skip_out_dir)) {
        if dc == oc {
            return Ok("self_out_dir".to_string());
        }
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(_) => return Ok("absent".to_string()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("unsafe_input_bounds");
    }
    let mut libs = Vec::new();
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir).map_err(|_| "unsafe_input_bounds")? {
        let entry = entry.map_err(|_| "unsafe_input_bounds")?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let is_lib = name.ends_with(".rlib")
            || name.ends_with(".so")
            || name.ends_with(".dylib")
            || name.ends_with(".a");
        if !is_lib {
            continue;
        }
        let p = entry.path();
        let fmeta = fs::symlink_metadata(&p).map_err(|_| "unsafe_input_bounds")?;
        if fmeta.file_type().is_symlink() || !fmeta.is_file() {
            return Err("unsafe_input_bounds");
        }
        if libs.len() >= MAX_DIR_HASH_FILES {
            return Err("unsafe_input_bounds");
        }
        total_bytes = total_bytes.saturating_add(fmeta.len());
        if total_bytes > MAX_DIR_HASH_BYTES {
            return Err("unsafe_input_bounds");
        }
        libs.push((name.to_string(), p));
    }
    libs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256Hasher::new();
    h.update(b"mitibox.linkdir.v1\0");
    h.update(&(libs.len() as u64).to_le_bytes());
    for (name, p) in libs {
        let digest = if name.ends_with(".a") {
            hash_file_or_ar_deterministic(&p).map_err(|_| "unsafe_input_bounds")?
        } else {
            sha256_file(&p).map_err(|_| "unsafe_input_bounds")?
        };
        h.update_len_prefixed(name.as_bytes());
        h.update_len_prefixed(digest.as_bytes());
    }
    Ok(h.finalize_hex())
}

pub fn compute_action_key(
    primary_key: &str,
    file_deps: &[WireFileDep],
    env_deps: &[WireEnvDep],
    out_dir: &Path,
    cwd: &Path,
    build_out_dir: Option<&Path>,
) -> Option<String> {
    let mut sorted_files: Vec<&WireFileDep> = file_deps.iter().collect();
    sorted_files.sort();
    sorted_files.dedup();

    let mut sorted_envs: Vec<&WireEnvDep> = env_deps.iter().collect();
    sorted_envs.sort();
    sorted_envs.dedup();

    let mut h = Sha256Hasher::new();
    h.update(b"mitibox.rust-cache.action.v1\0");
    h.update_len_prefixed(primary_key.as_bytes());
    h.update(&(sorted_files.len() as u64).to_le_bytes());
    for fd in sorted_files {
        let resolved = resolve_file_dep_path(fd, out_dir, cwd, build_out_dir)?;
        let meta = fs::symlink_metadata(&resolved).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        let digest = hash_file_or_ar_deterministic(&resolved).ok()?;
        h.update(&[fd.kind as u8]);
        h.update_len_prefixed(fd.path.as_bytes());
        h.update_len_prefixed(digest.as_bytes());
    }

    h.update(&(sorted_envs.len() as u64).to_le_bytes());
    for ed in sorted_envs {
        let actual = env::var(&ed.key).ok();
        if actual != ed.value {
            return None;
        }
        h.update_len_prefixed(ed.key.as_bytes());
        match actual {
            Some(ref v) => {
                h.update(&[1]);
                h.update_len_prefixed(v.as_bytes());
            }
            None => h.update(&[0]),
        }
    }
    Some(h.finalize_hex())
}

// ---------------------------------------------------------------------------
// `rustc` CLI classifier & primary key planner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachePlan {
    Bypass(&'static str),
    Cacheable {
        primary_key: String,
        out_dir: PathBuf,
        cwd: PathBuf,
        build_out_dir: Option<PathBuf>,
    },
}

fn is_allowed_linker(linker: &str) -> bool {
    matches!(
        linker,
        "cc" | "gcc" | "clang" | "/usr/bin/cc" | "/usr/bin/gcc" | "/usr/bin/clang" | "rust-lld"
    )
}

fn link_arg_is_unsafe(val: &str) -> bool {
    for tok in val.split_ascii_whitespace() {
        if tok == "-T"
            || tok.starts_with("-T")
            || tok == "--script"
            || tok.starts_with("--script=")
            || tok == "--version-script"
            || tok.starts_with("--version-script=")
            || tok.starts_with('@')
            || tok.starts_with("-Wl,-T")
            || tok.starts_with("-Wl,--script")
            || tok.starts_with("-Wl,--version-script")
        {
            return true;
        }
    }
    false
}

fn is_volatile_env_key(key: &str) -> bool {
    if matches!(
        key,
        "CARGO"
            | "CARGO_HOME"
            | "CARGO_TARGET_DIR"
            | "CARGO_MAKEFLAGS"
            | "CARGO_INCREMENTAL"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "OUT_DIR"
            | "RUSTC_WRAPPER"
            | "RUSTC"
            | "HOME"
            | "TMPDIR"
            | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "_"
            | "PATH"
            | "TERM"
            | "COLORTERM"
            | "LS_COLORS"
            | "HOSTNAME"
            | "LINES"
            | "COLUMNS"
            | "LD_LIBRARY_PATH"
    ) {
        return true;
    }
    key.starts_with("DYLD_")
        || key.starts_with("SSL_CERT_")
        || key.starts_with("XDG_")
        || key.starts_with("MITIBOX_RUST_CACHE_")
}

fn probe_command_stdout(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(out.stdout)
    } else {
        None
    }
}

pub fn classify_and_plan_rustc_call(
    rustc_path: &str,
    args: &[String],
    env_vars: &BTreeMap<String, String>,
    cwd: &Path,
) -> CachePlan {
    if let Some(bypass) = env_vars.get("MITIBOX_RUST_CACHE_BYPASS") {
        if bypass == "1" || bypass.eq_ignore_ascii_case("true") {
            return CachePlan::Bypass("cache_disabled_by_env");
        }
    }
    if let Some(ws_wrap) = env_vars.get("RUSTC_WORKSPACE_WRAPPER") {
        if !ws_wrap.is_empty() {
            return CachePlan::Bypass("unsupported_compiler");
        }
    }
    if let Some(inc) = env_vars.get("CARGO_INCREMENTAL") {
        if !inc.is_empty() && inc != "0" {
            return CachePlan::Bypass("incremental_enabled");
        }
    }
    let basename = Path::new(rustc_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if basename != "rustc" {
        return CachePlan::Bypass("unsupported_compiler");
    }

    let mut source_args: Vec<String> = Vec::new();
    let mut emit_items: Vec<String> = Vec::new();
    let mut saw_emit = false;
    let mut json_items: Vec<String> = Vec::new();
    let mut saw_json = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut crate_types: Vec<String> = Vec::new();
    let mut is_test = false;
    let mut saw_native_lib = false;
    let mut explicit_linker: Option<String> = None;
    let mut has_proc_macro_extern = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg.starts_with('@') {
            return CachePlan::Bypass("response_file");
        }
        if matches!(arg, "-vV" | "-V" | "--version" | "-h" | "--help")
            || arg == "--print"
            || arg.starts_with("--print=")
            || arg == "--explain"
            || arg.starts_with("--explain=")
        {
            return CachePlan::Bypass("compiler_probe");
        }
        if arg == "-Z" || arg.starts_with("-Z") && !arg.starts_with("--") {
            return CachePlan::Bypass("unstable_flag");
        }
        if arg == "-o" || arg.starts_with("-o=") || (arg.starts_with("-o") && arg.len() > 2 && !arg.starts_with("--")) {
            return CachePlan::Bypass("unknown_output_location");
        }
        if arg == "--test" {
            is_test = true;
            i += 1;
            continue;
        }
        if arg == "--emit" {
            let Some(v) = args.get(i + 1) else {
                return CachePlan::Bypass("unsupported_emit");
            };
            saw_emit = true;
            emit_items.extend(v.split(',').map(ToOwned::to_owned));
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--emit=") {
            saw_emit = true;
            emit_items.extend(v.split(',').map(ToOwned::to_owned));
            i += 1;
            continue;
        }
        if arg == "--json" {
            let Some(v) = args.get(i + 1) else {
                return CachePlan::Bypass("missing_artifact_json");
            };
            saw_json = true;
            json_items.extend(v.split(',').map(ToOwned::to_owned));
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--json=") {
            saw_json = true;
            json_items.extend(v.split(',').map(ToOwned::to_owned));
            i += 1;
            continue;
        }
        if arg == "--out-dir" {
            let Some(v) = args.get(i + 1) else {
                return CachePlan::Bypass("unknown_output_location");
            };
            out_dir = Some(PathBuf::from(v));
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--out-dir=") {
            out_dir = Some(PathBuf::from(v));
            i += 1;
            continue;
        }
        if arg == "--crate-type" {
            let Some(v) = args.get(i + 1) else {
                return CachePlan::Bypass("compiler_probe");
            };
            crate_types.extend(v.split(',').map(ToOwned::to_owned));
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--crate-type=") {
            crate_types.extend(v.split(',').map(ToOwned::to_owned));
            i += 1;
            continue;
        }
        if arg == "-C" || arg == "--codegen" {
            let Some(v) = args.get(i + 1) else {
                return CachePlan::Bypass("untracked_linker_input");
            };
            if let Err(r) = check_codegen_flag(v, &mut explicit_linker) {
                return CachePlan::Bypass(r);
            }
            i += 2;
            continue;
        }
        if let Some(v) = arg
            .strip_prefix("-C")
            .filter(|_| !arg.starts_with("--"))
            .or_else(|| arg.strip_prefix("--codegen="))
        {
            if let Err(r) = check_codegen_flag(v, &mut explicit_linker) {
                return CachePlan::Bypass(r);
            }
            i += 1;
            continue;
        }
        if arg == "-l" {
            saw_native_lib = true;
            i += 2;
            continue;
        }
        if arg.starts_with("-l") && !arg.starts_with("--") {
            saw_native_lib = true;
            i += 1;
            continue;
        }
        if arg == "-L" {
            if let Some(v) = args.get(i + 1) {
                if v.starts_with("native=") {
                    saw_native_lib = true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("-L").filter(|_| !arg.starts_with("--")) {
            if v.starts_with("native=") {
                saw_native_lib = true;
            }
            i += 1;
            continue;
        }
        if arg == "--extern" {
            if let Some(v) = args.get(i + 1) {
                if is_proc_macro_extern(v) {
                    has_proc_macro_extern = true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(v) = arg.strip_prefix("--extern=") {
            if is_proc_macro_extern(v) {
                has_proc_macro_extern = true;
            }
            i += 1;
            continue;
        }
        // Options taking a separate value.
        if matches!(
            arg,
            "--crate-name"
                | "--edition"
                | "--error-format"
                | "--target"
                | "--sysroot"
                | "--cfg"
                | "--check-cfg"
                | "--cap-lints"
                | "--color"
                | "--remap-path-prefix"
                | "--diagnostic-width"
                | "--force-warn"
                | "-A"
                | "-D"
                | "-F"
                | "-W"
                | "-g"
        ) {
            i += if arg == "-g" { 1 } else { 2 };
            continue;
        }
        if arg == "-" {
            return CachePlan::Bypass("stdin_input");
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        source_args.push(arg.to_string());
        i += 1;
    }

    if source_args.len() != 1 {
        return CachePlan::Bypass("compiler_probe");
    }
    if !saw_emit || !emit_items.iter().any(|e| e == "dep-info") {
        return CachePlan::Bypass("unsupported_emit");
    }
    for e in &emit_items {
        if !matches!(e.as_str(), "dep-info" | "metadata" | "link") {
            return CachePlan::Bypass("unsupported_emit");
        }
    }
    if !saw_json || !json_items.iter().any(|j| j == "artifacts") {
        return CachePlan::Bypass("missing_artifact_json");
    }
    let Some(out_dir_raw) = out_dir else {
        return CachePlan::Bypass("unknown_output_location");
    };
    let out_dir = if out_dir_raw.is_absolute() {
        out_dir_raw
    } else {
        cwd.join(out_dir_raw)
    };
    let cwd_str = cwd.to_str().unwrap_or("");
    let out_dir_str = match out_dir.to_str() {
        Some(s) => s,
        None => return CachePlan::Bypass("unknown_output_location"),
    };
    let build_out_dir = env_vars
        .get("OUT_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let target_dir = env_vars
        .get("CARGO_TARGET_DIR")
        .filter(|s| !s.is_empty())
        .map(String::as_str);

    let emit_link = emit_items.iter().any(|e| e == "link");
    let is_linking = emit_link
        && (is_test
            || crate_types.is_empty()
            || crate_types.iter().any(|ct| {
                matches!(
                    ct.as_str(),
                    "bin" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                )
            }));

    let mut hasher = Sha256Hasher::new();
    hasher.update(b"mitibox.rust-cache.primary.v1\0");

    // Compiler version + binary digest.
    let Some(rustc_vv) = probe_command_stdout(rustc_path, &["-vV"]) else {
        return CachePlan::Bypass("compiler_probe");
    };
    hasher.update_len_prefixed(&rustc_vv);
    if let Ok(rustc_bin_hash) = resolve_executable_sha256(rustc_path) {
        hasher.update_len_prefixed(rustc_bin_hash.as_bytes());
    } else {
        return CachePlan::Bypass("unsupported_compiler");
    }

    // Native toolchain version when linking or referencing native libs.
    if is_linking || saw_native_lib {
        let cc_prog = explicit_linker.as_deref().unwrap_or("cc");
        if let Some(cc_ver) = probe_command_stdout(cc_prog, &["--version"]) {
            hasher.update_len_prefixed(cc_prog.as_bytes());
            hasher.update_len_prefixed(&cc_ver);
        } else {
            return CachePlan::Bypass("untracked_linker_input");
        }
    }

    // Normalized ordered CLI arguments with exact file/dir input hashing.
    hasher.update(&(args.len() as u64).to_le_bytes());
    i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--out-dir" {
            hasher.update_len_prefixed(b"--out-dir");
            hasher.update_len_prefixed(SENTINEL_OUT_DIR.as_bytes());
            i += 2;
            continue;
        }
        if arg.starts_with("--out-dir=") {
            hasher.update_len_prefixed(b"--out-dir");
            hasher.update_len_prefixed(SENTINEL_OUT_DIR.as_bytes());
            i += 1;
            continue;
        }
        if arg == "--target" {
            let Some(val) = args.get(i + 1) else {
                return CachePlan::Bypass("compiler_probe");
            };
            hasher.update_len_prefixed(b"--target");
            hasher.update_len_prefixed(val.as_bytes());
            if val.ends_with(".json") {
                let p = Path::new(val);
                let resolved = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
                match sha256_file(&resolved) {
                    Ok(d) => hasher.update_len_prefixed(d.as_bytes()),
                    Err(_) => return CachePlan::Bypass("unsafe_input_bounds"),
                }
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--target=") {
            hasher.update_len_prefixed(b"--target");
            hasher.update_len_prefixed(val.as_bytes());
            if val.ends_with(".json") {
                let p = Path::new(val);
                let resolved = if p.is_absolute() { p.to_path_buf() } else { cwd.join(p) };
                match sha256_file(&resolved) {
                    Ok(d) => hasher.update_len_prefixed(d.as_bytes()),
                    Err(_) => return CachePlan::Bypass("unsafe_input_bounds"),
                }
            }
            i += 1;
            continue;
        }
        if arg == "--extern" {
            let Some(val) = args.get(i + 1) else {
                return CachePlan::Bypass("compiler_probe");
            };
            if let Err(r) = hash_extern_arg(val, cwd, &mut hasher) {
                return CachePlan::Bypass(r);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--extern=") {
            if let Err(r) = hash_extern_arg(val, cwd, &mut hasher) {
                return CachePlan::Bypass(r);
            }
            i += 1;
            continue;
        }
        if arg == "-L" {
            let Some(val) = args.get(i + 1) else {
                return CachePlan::Bypass("compiler_probe");
            };
            if let Err(r) = hash_search_path_arg(
                val,
                cwd,
                &out_dir,
                build_out_dir.as_deref(),
                target_dir,
                is_linking,
                &mut hasher,
            ) {
                return CachePlan::Bypass(r);
            }
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-L").filter(|_| !arg.starts_with("--")) {
            if let Err(r) = hash_search_path_arg(
                val,
                cwd,
                &out_dir,
                build_out_dir.as_deref(),
                target_dir,
                is_linking,
                &mut hasher,
            ) {
                return CachePlan::Bypass(r);
            }
            i += 1;
            continue;
        }
        if arg == source_args[0] {
            let src_path = Path::new(arg);
            let resolved = if src_path.is_absolute() {
                src_path.to_path_buf()
            } else {
                cwd.join(src_path)
            };
            let norm_src = if let Some(rel) = strip_path_prefix_boundary(arg, cwd_str) {
                rel.to_string()
            } else {
                arg.to_string()
            };
            hasher.update_len_prefixed(b"__SOURCE__");
            hasher.update_len_prefixed(norm_src.as_bytes());
            match sha256_file(&resolved) {
                Ok(d) => hasher.update_len_prefixed(d.as_bytes()),
                Err(_) => return CachePlan::Bypass("unsafe_input_bounds"),
            }
            i += 1;
            continue;
        }
        // Normalize producer/consumer root prefixes inside arbitrary flag values (e.g., remap).
        let norm_arg = template_paths(
            arg,
            out_dir_str,
            cwd_str,
            build_out_dir.as_deref().and_then(|p| p.to_str()),
        )
        .unwrap_or_else(|| arg.to_string());
        hasher.update_len_prefixed(norm_arg.as_bytes());
        i += 1;
    }

    // Deterministic hash of build-script OUT_DIR contents when present.
    if let Some(ref b_out) = build_out_dir {
        if b_out.exists() {
            match hash_directory_deterministic(b_out) {
                Ok(d) => {
                    hasher.update_len_prefixed(b"__OUT_DIR_HASH__");
                    hasher.update_len_prefixed(d.as_bytes());
                }
                Err(r) => return CachePlan::Bypass(r),
            }
        } else {
            hasher.update_len_prefixed(b"__OUT_DIR_ABSENT__");
        }
    }

    // Semantic environment variables (BTreeMap is sorted).
    hasher.update_len_prefixed(b"__ENV__");
    for (k, v) in env_vars {
        let include_manifest_dir = k == "CARGO_MANIFEST_DIR" && has_proc_macro_extern;
        if is_volatile_env_key(k) && !include_manifest_dir {
            continue;
        }
        hasher.update_len_prefixed(k.as_bytes());
        hasher.update_len_prefixed(v.as_bytes());
    }

    CachePlan::Cacheable {
        primary_key: hasher.finalize_hex(),
        out_dir,
        cwd: cwd.to_path_buf(),
        build_out_dir,
    }
}

fn check_codegen_flag(v: &str, explicit_linker: &mut Option<String>) -> Result<(), &'static str> {
    if v == "incremental" || v.starts_with("incremental=") {
        return Err("incremental_enabled");
    }
    if v == "save-temps"
        || v.starts_with("save-temps=")
        || v == "profile-generate"
        || v.starts_with("profile-generate=")
        || v == "profile-use"
        || v.starts_with("profile-use=")
        || v == "instrument-coverage"
        || v.starts_with("instrument-coverage=")
    {
        return Err("untracked_linker_input");
    }
    if let Some(la) = v
        .strip_prefix("link-arg=")
        .or_else(|| v.strip_prefix("link-args="))
    {
        if link_arg_is_unsafe(la) {
            return Err("untracked_linker_input");
        }
    }
    if let Some(linker) = v.strip_prefix("linker=") {
        if !is_allowed_linker(linker) {
            return Err("untracked_linker_input");
        }
        *explicit_linker = Some(linker.to_string());
    }
    Ok(())
}

fn is_proc_macro_extern(val: &str) -> bool {
    if let Some((_, p)) = val.split_once('=') {
        p.ends_with(".so") || p.ends_with(".dylib")
    } else {
        false
    }
}

fn hash_extern_arg(val: &str, cwd: &Path, hasher: &mut Sha256Hasher) -> Result<(), &'static str> {
    hasher.update_len_prefixed(b"--extern");
    if let Some((spec, path_str)) = val.split_once('=') {
        let p = Path::new(path_str);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        };
        let meta = fs::symlink_metadata(&resolved).map_err(|_| "unsafe_input_bounds")?;
        if !meta.file_type().is_file() {
            return Err("unsafe_input_bounds");
        }
        let digest = sha256_file(&resolved).map_err(|_| "unsafe_input_bounds")?;
        hasher.update_len_prefixed(spec.as_bytes());
        hasher.update_len_prefixed(digest.as_bytes());
    } else {
        hasher.update_len_prefixed(val.as_bytes());
    }
    Ok(())
}

fn hash_search_path_arg(
    val: &str,
    cwd: &Path,
    out_dir: &Path,
    build_out_dir: Option<&Path>,
    target_dir: Option<&str>,
    is_linking: bool,
    hasher: &mut Sha256Hasher,
) -> Result<(), &'static str> {
    let (kind, raw_path) = if let Some((k, p)) = val.split_once('=') {
        (k, p)
    } else {
        ("all", val)
    };
    let p = Path::new(raw_path);
    let resolved = if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    };
    hasher.update_len_prefixed(b"-L");
    hasher.update_len_prefixed(kind.as_bytes());

    let under_build_root = strip_path_prefix_boundary(raw_path, out_dir.to_str().unwrap_or("")).is_some()
        || build_out_dir
            .and_then(|b| b.to_str())
            .is_some_and(|b| strip_path_prefix_boundary(raw_path, b).is_some())
        || target_dir.is_some_and(|t| strip_path_prefix_boundary(raw_path, t).is_some())
        || strip_path_prefix_boundary(raw_path, cwd.to_str().unwrap_or("")).is_some();

    if !under_build_root {
        hasher.update_len_prefixed(raw_path.as_bytes());
    }

    match kind {
        "native" => {
            if resolved.exists() {
                let d = hash_directory_deterministic(&resolved)?;
                hasher.update_len_prefixed(d.as_bytes());
            } else {
                hasher.update_len_prefixed(b"absent");
            }
        }
        "dependency" | "all" if is_linking => {
            let d = hash_linking_search_dir(&resolved, out_dir)?;
            hasher.update_len_prefixed(d.as_bytes());
        }
        _ => {}
    }
    Ok(())
}

fn resolve_executable_sha256(program: &str) -> io::Result<String> {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return sha256_file(p);
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(program);
            if cand.is_file() {
                return sha256_file(&cand);
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "rustc not found"))
}

pub fn file_is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.mode() & 0o111 != 0)
        .unwrap_or(false)
}
