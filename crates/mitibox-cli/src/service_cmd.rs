use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use mitibox_client::{MitiBoxClient, ServiceStream};
use mitibox_protocol::{EnvironmentId, OpenServiceStreamRequest, RunGeneration, ServiceInfo};
use tokio::sync::mpsc;

use crate::error::format_client_error;
use crate::shell_cmd::resolve_generation;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Args)]
pub struct ServiceTargetArgs {
    /// Target numeric loopback port inside the environment (1..=65535).
    #[arg(long, conflicts_with = "name", required_unless_present = "name")]
    pub port: Option<u16>,
    /// Target declared service name (resolved via ListServices for this environment generation).
    #[arg(long, conflicts_with = "port", required_unless_present = "port")]
    pub name: Option<String>,
    /// Pin a specific run generation (defaults to the environment's current running generation).
    #[arg(long)]
    pub generation: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// List declared internal services and their loopback listening state for an environment.
    List {
        env_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Inspect one declared internal service by --port or --name.
    Inspect {
        env_id: String,
        #[command(flatten)]
        target: ServiceTargetArgs,
    },
    /// Open a raw bidirectional stdio stream to 127.0.0.1:<port> inside the environment.
    ///
    /// Preserves TCP half-close on stdin EOF and never opens a host TCP listener.
    Connect {
        env_id: String,
        #[command(flatten)]
        target: ServiceTargetArgs,
    },
    /// Send an HTTP/1.1 request over the private service stream (no host TCP listener).
    Http {
        env_id: String,
        #[command(flatten)]
        target: ServiceTargetArgs,
        /// HTTP method (e.g., GET, POST, PUT, DELETE).
        #[arg(long, default_value = "GET")]
        method: String,
        /// Request path starting with '/' (arbitrary hosts and URLs are intentionally forbidden).
        #[arg(long, default_value = "/")]
        path: String,
        /// Extra HTTP request header in 'Name: Value' form (repeatable).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Optional UTF-8 request body.
        #[arg(long)]
        body: Option<String>,
        /// Print HTTP status line and response headers before the body in text mode.
        #[arg(long)]
        include_headers: bool,
    },
    /// Open an RFC 6455 WebSocket session over the private service stream (no host TCP listener).
    Ws {
        env_id: String,
        #[command(flatten)]
        target: ServiceTargetArgs,
        /// WebSocket upgrade path starting with '/'.
        #[arg(long, default_value = "/ws")]
        path: String,
        /// UTF-8 text message(s) to send after upgrade (repeatable).
        #[arg(long = "send")]
        messages: Vec<String>,
    },
}

pub async fn handle_service(
    client: &mut MitiBoxClient,
    action: ServiceAction,
    json: bool,
    socket_path: &Path,
) -> Result<(), String> {
    match action {
        ServiceAction::List { env_id, generation } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            let services = client
                .list_services(env_id, run_gen)
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            print_service_list(&services, json)
        }
        ServiceAction::Inspect { env_id, target } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen =
                resolve_generation(client, &env_id, target.generation, socket_path).await?;
            let svc = inspect_target_service(client, &env_id, run_gen, &target, socket_path).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&svc).map_err(|e| e.to_string())?
                );
            } else {
                println!("name:       {}", svc.name);
                println!("endpoint:   127.0.0.1:{} (container-private loopback)", svc.internal_port);
                println!("generation: {run_gen}");
                println!("status:     {:?}", svc.status);
            }
            Ok(())
        }
        ServiceAction::Connect { env_id, target } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen =
                resolve_generation(client, &env_id, target.generation, socket_path).await?;
            let stream = open_target_stream(client, &env_id, run_gen, &target, socket_path).await?;
            run_stdio_bridge(stream, socket_path).await
        }
        ServiceAction::Http {
            env_id,
            target,
            method,
            path,
            headers,
            body,
            include_headers,
        } => {
            validate_http_method(&method)?;
            validate_request_path(&path)?;
            for h in &headers {
                validate_header_line(h)?;
            }
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen =
                resolve_generation(client, &env_id, target.generation, socket_path).await?;
            let mut stream =
                open_target_stream(client, &env_id, run_gen, &target, socket_path).await?;
            let port = stream.internal_port();

            let mut req_buf = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
            );
            let mut has_content_length = false;
            for h in &headers {
                if h.to_ascii_lowercase().starts_with("content-length:") {
                    has_content_length = true;
                }
                req_buf.push_str(h);
                req_buf.push_str("\r\n");
            }
            let body_bytes = body.as_deref().unwrap_or("").as_bytes();
            if (!body_bytes.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH"))
                && !has_content_length
            {
                req_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
            }
            req_buf.push_str("\r\n");

            let mut wire = req_buf.into_bytes();
            wire.extend_from_slice(body_bytes);

            stream
                .write_all(&wire)
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            let raw_resp = stream
                .read_to_end()
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;

            let parsed = parse_http_response(&raw_resp)?;
            if json {
                let header_map: Vec<serde_json::Value> = parsed
                    .headers
                    .iter()
                    .map(|(k, v)| serde_json::json!([k, v]))
                    .collect();
                let payload = serde_json::json!({
                    "env_id": env_id.as_str(),
                    "run_generation": run_gen,
                    "internal_port": port,
                    "status": parsed.status,
                    "reason": parsed.reason,
                    "headers": header_map,
                    "body": String::from_utf8_lossy(&parsed.body),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                let mut stdout = io::stdout();
                if include_headers {
                    writeln!(stdout, "HTTP/1.1 {} {}", parsed.status, parsed.reason)
                        .map_err(|e| e.to_string())?;
                    for (k, v) in &parsed.headers {
                        writeln!(stdout, "{k}: {v}").map_err(|e| e.to_string())?;
                    }
                    writeln!(stdout).map_err(|e| e.to_string())?;
                }
                stdout.write_all(&parsed.body).map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        ServiceAction::Ws {
            env_id,
            target,
            path,
            messages,
        } => {
            validate_request_path(&path)?;
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen =
                resolve_generation(client, &env_id, target.generation, socket_path).await?;
            let mut stream =
                open_target_stream(client, &env_id, run_gen, &target, socket_path).await?;
            let port = stream.internal_port();

            let key = generate_ws_key();
            let expected_accept = compute_ws_accept(&key);
            let handshake = format!(
                "GET {path} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 \r\n"
            );
            stream
                .write_all(handshake.as_bytes())
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;

            let mut buf = Vec::new();
            let header_end = loop {
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                let Some(chunk) = stream
                    .read_chunk()
                    .await
                    .map_err(|e| format_client_error(&e, socket_path))?
                else {
                    return Err("WebSocket server closed before completing HTTP 101 upgrade".into());
                };
                buf.extend_from_slice(&chunk);
                if buf.len() > 64 * 1024 {
                    return Err("WebSocket upgrade response headers exceeded 64 KiB".into());
                }
            };

            let header_text = std::str::from_utf8(&buf[..header_end - 4])
                .map_err(|_| "invalid UTF-8 in WebSocket upgrade headers".to_string())?;
            let mut lines = header_text.split("\r\n");
            let status_line = lines
                .next()
                .ok_or_else(|| "missing WebSocket upgrade status line".to_string())?;
            if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
                return Err(format!(
                    "WebSocket upgrade rejected by internal service: {status_line}"
                ));
            }
            let mut saw_accept = false;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("sec-websocket-accept") {
                        saw_accept = true;
                        let actual = v.trim();
                        if actual != expected_accept {
                            return Err(format!(
                                "WebSocket Sec-WebSocket-Accept mismatch: expected '{expected_accept}', got '{actual}'"
                            ));
                        }
                    }
                }
            }
            if !saw_accept {
                return Err("WebSocket upgrade response missing Sec-WebSocket-Accept header".into());
            }

            let mut leftover = buf[header_end..].to_vec();
            let mut received = Vec::new();

            for (idx, msg) in messages.iter().enumerate() {
                let mask = make_mask_key(idx as u64);
                let frame = encode_ws_client_frame(0x1, msg.as_bytes(), mask);
                stream
                    .write_all(&frame)
                    .await
                    .map_err(|e| format_client_error(&e, socket_path))?;

                loop {
                    let ws_frame =
                        read_next_ws_frame(&mut stream, &mut leftover, socket_path).await?;
                    match ws_frame {
                        Some((0x1, payload)) => {
                            received.push(String::from_utf8_lossy(&payload).into_owned());
                            break;
                        }
                        Some((0x2, payload)) => {
                            let hex_str: String = payload
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            received.push(format!("0x{hex_str}"));
                            break;
                        }
                        Some((0x9, payload)) => {
                            let pong = encode_ws_client_frame(0xA, &payload, make_mask_key(99));
                            stream
                                .write_all(&pong)
                                .await
                                .map_err(|e| format_client_error(&e, socket_path))?;
                        }
                        Some((0xA, _)) => continue,
                        Some((0x8, _)) | None => break,
                        Some(_) => continue,
                    }
                }
            }

            // Send clean Close frame (status 1000) and half-close.
            let close_frame = encode_ws_client_frame(0x8, &1000u16.to_be_bytes(), make_mask_key(777));
            let _ = stream.write_all(&close_frame).await;
            let _ = stream.half_close().await;

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "env_id": env_id.as_str(),
                        "run_generation": run_gen,
                        "internal_port": port,
                        "path": path,
                        "sent": messages,
                        "received": received,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                for line in &received {
                    println!("{line}");
                }
            }
            Ok(())
        }
    }
}

pub fn print_service_list(services: &[ServiceInfo], json: bool) -> Result<(), String> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(services).map_err(|e| e.to_string())?
        );
    } else if services.is_empty() {
        println!("(no declared services)");
    } else {
        for svc in services {
            println!("{}  127.0.0.1:{}  {:?}", svc.name, svc.internal_port, svc.status);
        }
    }
    Ok(())
}

async fn inspect_target_service(
    client: &mut MitiBoxClient,
    env_id: &EnvironmentId,
    run_gen: RunGeneration,
    target: &ServiceTargetArgs,
    socket_path: &Path,
) -> Result<ServiceInfo, String> {
    if let Some(port) = target.port {
        let maybe = client
            .inspect_service(env_id.clone(), run_gen, port)
            .await
            .map_err(|e| format_client_error(&e, socket_path))?;
        maybe.ok_or_else(|| {
            format!(
                "no declared service on port {port} for environment {env_id} (generation {run_gen})\n\
                 hint: run `mitibox service list {env_id}` to see declared services, or connect directly with `mitibox service connect {env_id} --port {port}`"
            )
        })
    } else if let Some(ref name) = target.name {
        let services = client
            .list_services(env_id.clone(), run_gen)
            .await
            .map_err(|e| format_client_error(&e, socket_path))?;
        services
            .into_iter()
            .find(|s| s.name == *name)
            .ok_or_else(|| {
                format!(
                    "no declared service named '{name}' on environment {env_id} (generation {run_gen})\n\
                     hint: run `mitibox service list {env_id}` to see declared service names"
                )
            })
    } else {
        Err("specify either --port <1..65535> or --name <service>".to_string())
    }
}

async fn open_target_stream(
    client: &mut MitiBoxClient,
    env_id: &EnvironmentId,
    run_gen: RunGeneration,
    target: &ServiceTargetArgs,
    socket_path: &Path,
) -> Result<ServiceStream, String> {
    if let Some(port) = target.port {
        client
            .open_service_stream(OpenServiceStreamRequest {
                env_id: env_id.clone(),
                expected_generation: run_gen,
                internal_port: port,
            })
            .await
            .map_err(|e| format_client_error(&e, socket_path))
    } else if let Some(ref name) = target.name {
        client
            .open_named_service_stream(env_id.clone(), run_gen, name)
            .await
            .map_err(|e| format_client_error(&e, socket_path))
    } else {
        Err("specify either --port <1..65535> or --name <service>".to_string())
    }
}

enum PipeMsg {
    Data(Vec<u8>),
    Eof,
    Error(io::Error),
}

async fn run_stdio_bridge(stream: ServiceStream, socket_path: &Path) -> Result<(), String> {
    let (mut reader, mut writer) = stream.split();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = stop.clone();
    let (tx, mut rx) = mpsc::channel::<PipeMsg>(32);

    let stdin_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            if stop_for_thread.load(Ordering::Acquire) {
                break;
            }
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element pollfd for STDIN_FILENO.
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc == 0 {
                continue;
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = tx.blocking_send(PipeMsg::Error(err));
                break;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                // SAFETY: `buf` is valid writable memory.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n == 0 {
                    let _ = tx.blocking_send(PipeMsg::Eof);
                    break;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.blocking_send(PipeMsg::Error(err));
                    break;
                }
                if tx.blocking_send(PipeMsg::Data(buf[..n as usize].to_vec())).is_err() {
                    break;
                }
            }
        }
    });

    let write_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                PipeMsg::Data(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                PipeMsg::Eof => {
                    let _ = writer.half_close().await;
                    break;
                }
                PipeMsg::Error(err) => {
                    return Err(format!("failed reading stdin for service stream: {err}"));
                }
            }
        }
        Ok::<(), String>(())
    });

    let mut stdout = io::stdout();
    let mut read_res: Result<(), String> = Ok(());
    loop {
        match reader.read_chunk().await {
            Ok(Some(chunk)) => {
                if let Err(err) = stdout.write_all(&chunk).and_then(|()| stdout.flush()) {
                    read_res = Err(format!("failed writing service stream output: {err}"));
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                read_res = Err(format_client_error(&err, socket_path));
                break;
            }
        }
    }

    stop.store(true, Ordering::Release);
    let write_res = write_task.await.unwrap_or(Ok(()));
    let _ = stdin_thread.join();
    read_res.and(write_res)
}

fn validate_http_method(method: &str) -> Result<(), String> {
    if method.is_empty()
        || method.len() > 16
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(format!(
            "invalid --method '{method}': expected uppercase ASCII HTTP method (e.g., GET, POST)"
        ));
    }
    Ok(())
}

fn validate_request_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') {
        return Err(format!(
            "invalid --path '{path}': must start with '/' (hostnames and URLs are forbidden; select target via env_id and --port/--name)"
        ));
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!(
            "invalid --path '{path}': must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_header_line(h: &str) -> Result<(), String> {
    if h.contains('\r') || h.contains('\n') {
        return Err("invalid --header: CR/LF characters are not allowed".to_string());
    }
    let Some((name, _value)) = h.split_once(':') else {
        return Err(format!("invalid --header '{h}': expected 'Name: Value'"));
    };
    if name.trim().is_empty() {
        return Err(format!("invalid --header '{h}': header name is empty"));
    }
    Ok(())
}

struct ParsedHttpResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_http_response(raw: &[u8]) -> Result<ParsedHttpResponse, String> {
    let header_end = find_header_end(raw)
        .ok_or_else(|| "internal service closed before sending complete HTTP headers".to_string())?;
    let header_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| "non-UTF-8 bytes in HTTP response headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line".to_string())?;
    let mut parts = status_line.splitn(3, ' ');
    let _proto = parts
        .next()
        .filter(|p| p.starts_with("HTTP/"))
        .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;
    let status: u16 = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code in '{status_line}'"))?
        .parse()
        .map_err(|_| format!("invalid HTTP status code in '{status_line}'"))?;
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let raw_body = &raw[header_end..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(ParsedHttpResponse {
        status,
        reason,
        headers,
        body,
    })
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked HTTP response".to_string());
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "invalid chunk size encoding".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunk length '{hex_size}'"))?;
        data = &data[crlf + 2..];
        if len == 0 {
            break;
        }
        if data.len() < len + 2 {
            return Err("truncated chunk payload in HTTP response".to_string());
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len + 2..];
    }
    Ok(out)
}

fn generate_ws_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id() as u128;
    let mixed = nanos ^ (pid.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    base64_encode(&mixed.to_be_bytes())
}

fn make_mask_key(seed: u64) -> [u8; 4] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let v = nanos ^ (std::process::id().wrapping_mul(2654435761)) ^ (seed as u32).wrapping_mul(40503);
    let b = v.to_be_bytes();
    if b == [0, 0, 0, 0] {
        [0x13, 0x37, 0x42, 0x99]
    } else {
        b
    }
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

async fn read_next_ws_frame(
    stream: &mut ServiceStream,
    buf: &mut Vec<u8>,
    socket_path: &Path,
) -> Result<Option<(u8, Vec<u8>)>, String> {
    loop {
        if let Some((opcode, payload, consumed)) = try_parse_ws_server_frame(buf)? {
            buf.drain(..consumed);
            return Ok(Some((opcode, payload)));
        }
        let Some(chunk) = stream
            .read_chunk()
            .await
            .map_err(|e| format_client_error(&e, socket_path))?
        else {
            return Ok(None);
        };
        buf.extend_from_slice(&chunk);
    }
}

fn try_parse_ws_server_frame(buf: &[u8]) -> Result<Option<(u8, Vec<u8>, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut offset = 2usize;
    if len == 126 {
        if buf.len() < offset + 2 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;
    } else if len == 127 {
        if buf.len() < offset + 8 {
            return Ok(None);
        }
        let big = u64::from_be_bytes(buf[offset..offset + 8].try_into().unwrap());
        if big > 16 * 1024 * 1024 {
            return Err("WebSocket frame exceeds 16 MiB limit".to_string());
        }
        len = big as usize;
        offset += 8;
    }
    let mask = if masked {
        if buf.len() < offset + 4 {
            return Ok(None);
        }
        let m = [buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]];
        offset += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < offset + len {
        return Ok(None);
    }
    let mut payload = buf[offset..offset + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some((opcode, payload, offset + len)))
}

fn compute_ws_accept(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1_rfc3174(&input))
}

/// Minimal RFC 3174 SHA-1 implementation used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_rfc3174(input: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_websocket_accept_vector_matches_spec() {
        // RFC 6455 Section 1.3 test vector.
        let accept = compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn http_response_parses_plain_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
        let parsed = parse_http_response(plain).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hello");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let parsed_c = parse_http_response(chunked).unwrap();
        assert_eq!(parsed_c.body, b"hello world");
    }

    #[test]
    fn validates_request_path_and_forbids_urls() {
        assert!(validate_request_path("/").is_ok());
        assert!(validate_request_path("/ws?v=1").is_ok());
        assert!(validate_request_path("http://127.0.0.1:3000/").is_err());
        assert!(validate_request_path("/bad path").is_err());
        assert!(validate_request_path("/bad\r\nInjected: 1").is_err());
    }
}
