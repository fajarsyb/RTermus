//! Built-in Network Servers / Daemons:
//! - TFTP Server (RFC 1350 multi-block RRQ/WRQ)
//! - Async HTTP Static & Directory Listing Server (HTML/XSS-escaped, symlink-jailed)
//! - Syslog UDP Receiver (RFC 3164/5424)
//! - Authenticated FTP Control Server (RFC 959)
//!
//! Covers FR-401.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("failed to bind daemon on {addr}: {reason}")]
    BindFailed { addr: String, reason: String },
    #[error("path traversal rejected: {0}")]
    PathTraversal(String),
    #[error("malformed protocol packet: {0}")]
    MalformedPacket(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonLogEvent {
    pub daemon: String,
    pub severity: String,
    pub message: String,
}

pub struct RunningDaemon {
    pub bind_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
}

impl RunningDaemon {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for RunningDaemon {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Safely joins an untrusted client filename/path against a daemon root directory,
/// strictly blocking `\0`, `\`, `..`, root prefixes, Windows drive escapes, AND symlink escapes!
pub fn safe_join_root(root: &Path, untrusted_rel: &str) -> Result<PathBuf, DaemonError> {
    if untrusted_rel.contains('\0') || untrusted_rel.contains('\\') {
        return Err(DaemonError::PathTraversal(untrusted_rel.to_string()));
    }
    let trimmed = untrusted_rel.trim_start_matches('/');
    let rel = Path::new(trimmed);
    let mut safe = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => safe.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DaemonError::PathTraversal(untrusted_rel.to_string()));
            }
        }
    }

    // If `root` exists on disk, enforce canonical symlink containment!
    if let Ok(canon_root) = std::fs::canonicalize(root) {
        if safe.exists() {
            let canon_target = std::fs::canonicalize(&safe)
                .map_err(|_| DaemonError::PathTraversal(untrusted_rel.to_string()))?;
            if !canon_target.starts_with(&canon_root) {
                return Err(DaemonError::PathTraversal(untrusted_rel.to_string()));
            }
            return Ok(canon_target);
        } else {
            // For WRQ / non-existent targets, verify the nearest existing ancestor stays inside `canon_root`
            let mut ancestor = safe.parent();
            while let Some(dir) = ancestor {
                if dir.exists() {
                    let canon_dir = std::fs::canonicalize(dir)
                        .map_err(|_| DaemonError::PathTraversal(untrusted_rel.to_string()))?;
                    if !canon_dir.starts_with(&canon_root) {
                        return Err(DaemonError::PathTraversal(untrusted_rel.to_string()));
                    }
                    break;
                }
                ancestor = dir.parent();
            }
        }
    }

    Ok(safe)
}

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// =========================================================================
// 1. TFTP (RFC 1350) — Multi-block RRQ/WRQ for Cisco IOS backup & firmware
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TftpPacket {
    Rrq { filename: String, mode: String },
    Wrq { filename: String, mode: String },
    Data { block: u16, payload: Vec<u8> },
    Ack { block: u16 },
    Error { code: u16, message: String },
}

pub fn parse_tftp_packet(buf: &[u8]) -> Result<TftpPacket, DaemonError> {
    if buf.len() < 4 {
        return Err(DaemonError::MalformedPacket("TFTP packet < 4 bytes".into()));
    }
    let opcode = u16::from_be_bytes([buf[0], buf[1]]);
    match opcode {
        1 | 2 => {
            let parts: Vec<&[u8]> = buf[2..].split(|&b| b == 0).collect();
            if parts.len() < 2 || parts[0].is_empty() {
                return Err(DaemonError::MalformedPacket("missing TFTP filename/mode".into()));
            }
            let filename = String::from_utf8_lossy(parts[0]).into_owned();
            let mode = String::from_utf8_lossy(parts[1]).to_lowercase();
            if opcode == 1 {
                Ok(TftpPacket::Rrq { filename, mode })
            } else {
                Ok(TftpPacket::Wrq { filename, mode })
            }
        }
        3 => Ok(TftpPacket::Data {
            block: u16::from_be_bytes([buf[2], buf[3]]),
            payload: buf[4..].to_vec(),
        }),
        4 => Ok(TftpPacket::Ack {
            block: u16::from_be_bytes([buf[2], buf[3]]),
        }),
        5 => {
            let code = u16::from_be_bytes([buf[2], buf[3]]);
            let msg = String::from_utf8_lossy(buf[4..].split(|&b| b == 0).next().unwrap_or(&[])).into_owned();
            Ok(TftpPacket::Error { code, message: msg })
        }
        other => Err(DaemonError::MalformedPacket(format!("unknown TFTP opcode {other}"))),
    }
}

pub fn encode_tftp_ack(block: u16) -> [u8; 4] {
    let b = block.to_be_bytes();
    [0, 4, b[0], b[1]]
}

pub fn encode_tftp_data(block: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&[0, 3]);
    out.extend_from_slice(&block.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn encode_tftp_error(code: u16, message: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + message.len());
    out.extend_from_slice(&[0, 5]);
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(message.as_bytes());
    out.push(0);
    out
}

/// Stateful per-peer TFTP session machine supporting multi-block (>512 byte) RRQ and WRQ transfers.
#[derive(Default)]
pub struct TftpEngine {
    reads: HashMap<SocketAddr, (Vec<u8>, u16)>,
    writes: HashMap<SocketAddr, (PathBuf, Vec<u8>, u16)>,
}

impl TftpEngine {
    pub fn handle_packet(
        &mut self,
        root_dir: &Path,
        peer: SocketAddr,
        packet: TftpPacket,
    ) -> (Option<Vec<u8>>, Option<DaemonLogEvent>) {
        match packet {
            TftpPacket::Rrq { filename, .. } => match safe_join_root(root_dir, &filename) {
                Ok(path) => match std::fs::read(&path) {
                    Ok(data) => {
                        let first = &data[..data.len().min(512)];
                        let resp = encode_tftp_data(1, first);
                        let total = data.len();
                        if total >= 512 {
                            self.reads.insert(peer, (data, 1));
                        }
                        (
                            Some(resp),
                            Some(DaemonLogEvent {
                                daemon: "TFTP".into(),
                                severity: "info".into(),
                                message: format!("RRQ {filename} from {peer} ({total} bytes)"),
                            }),
                        )
                    }
                    Err(_) => (
                        Some(encode_tftp_error(1, "File not found")),
                        Some(DaemonLogEvent {
                            daemon: "TFTP".into(),
                            severity: "warn".into(),
                            message: format!("RRQ missing file {filename} from {peer}"),
                        }),
                    ),
                },
                Err(_) => (
                    Some(encode_tftp_error(2, "Access violation")),
                    Some(DaemonLogEvent {
                        daemon: "TFTP".into(),
                        severity: "warn".into(),
                        message: format!("Blocked traversal RRQ {filename} from {peer}"),
                    }),
                ),
            },
            TftpPacket::Ack { block } => {
                if let Some((data, cur_block)) = self.reads.get_mut(&peer) {
                    if block == *cur_block {
                        let offset = usize::from(block) * 512;
                        if offset > data.len() {
                            self.reads.remove(&peer);
                            return (None, None);
                        }
                        let end = (offset + 512).min(data.len());
                        let next_block = block.wrapping_add(1);
                        let resp = encode_tftp_data(next_block, &data[offset..end]);
                        if end - offset < 512 {
                            self.reads.remove(&peer);
                        } else {
                            *cur_block = next_block;
                        }
                        return (Some(resp), None);
                    }
                }
                (None, None)
            }
            TftpPacket::Wrq { filename, .. } => match safe_join_root(root_dir, &filename) {
                Ok(path) => {
                    self.writes.insert(peer, (path, Vec::new(), 0));
                    (
                        Some(encode_tftp_ack(0).to_vec()),
                        Some(DaemonLogEvent {
                            daemon: "TFTP".into(),
                            severity: "info".into(),
                            message: format!("WRQ {filename} from {peer} accepted"),
                        }),
                    )
                }
                Err(_) => (
                    Some(encode_tftp_error(2, "Access violation")),
                    Some(DaemonLogEvent {
                        daemon: "TFTP".into(),
                        severity: "warn".into(),
                        message: format!("Blocked traversal WRQ {filename} from {peer}"),
                    }),
                ),
            },
            TftpPacket::Data { block, payload } => {
                if let Some((path, buf, last_block)) = self.writes.get_mut(&peer) {
                    if block == last_block.wrapping_add(1) {
                        buf.extend_from_slice(&payload);
                        *last_block = block;
                        let done = payload.len() < 512;
                        let ack = encode_tftp_ack(block).to_vec();
                        if done {
                            let target_path = path.clone();
                            let bytes = std::mem::take(buf);
                            self.writes.remove(&peer);
                            if let Some(parent) = target_path.parent() {
                                let _ = std::fs::create_dir_all(parent);
                            }
                            let _ = std::fs::write(&target_path, &bytes);
                            return (
                                Some(ack),
                                Some(DaemonLogEvent {
                                    daemon: "TFTP".into(),
                                    severity: "info".into(),
                                    message: format!(
                                        "WRQ complete from {peer}: {} ({} bytes)",
                                        target_path.display(),
                                        bytes.len()
                                    ),
                                }),
                            );
                        }
                        return (Some(ack), None);
                    }
                }
                (None, None)
            }
            TftpPacket::Error { .. } => {
                self.reads.remove(&peer);
                self.writes.remove(&peer);
                (None, None)
            }
        }
    }
}

pub async fn start_tftp_server(
    bind: &str,
    root_dir: PathBuf,
    logs: mpsc::UnboundedSender<DaemonLogEvent>,
) -> Result<RunningDaemon, DaemonError> {
    let sock = UdpSocket::bind(bind).await.map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;
    let local_addr = sock.local_addr().map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut engine = TftpEngine::default();
        let mut buf = [0u8; 1024];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break; };
                    if let Ok(pkt) = parse_tftp_packet(&buf[..n]) {
                        let (reply, log_ev) = engine.handle_packet(&root_dir, peer, pkt);
                        if let Some(bytes) = reply {
                            let _ = sock.send_to(&bytes, peer).await;
                        }
                        if let Some(ev) = log_ev {
                            let _ = logs.send(ev);
                        }
                    }
                }
            }
        }
    });

    Ok(RunningDaemon {
        bind_addr: local_addr,
        stop_tx,
    })
}

// =========================================================================
// 2. HTTP Static & Directory Server (Async I/O + XSS-safe HTML)
// =========================================================================

pub async fn build_http_response_async(root: &Path, request_line: &str) -> Vec<u8> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        return b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec();
    }
    let clean_path = raw_target.split('?').next().unwrap_or("/");
    let Ok(fs_path) = safe_join_root(root, clean_path) else {
        return b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden".to_vec();
    };

    if fs_path.is_dir() {
        let escaped_title = html_escape(clean_path);
        let mut listing = format!("<!doctype html><html><body><h3>Index of {escaped_title}</h3><ul>");
        if let Ok(mut rd) = tokio::fs::read_dir(&fs_path).await {
            let mut names = Vec::new();
            while let Ok(Some(e)) = rd.next_entry().await {
                names.push(e.file_name().to_string_lossy().into_owned());
            }
            names.sort();
            for n in names {
                let href = percent_encode_path_segment(&n);
                let label = html_escape(&n);
                listing.push_str(&format!("<li><a href=\"{href}\">{label}</a></li>"));
            }
        }
        listing.push_str("</ul></body></html>");
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n\r\n{}",
            listing.len(),
            if method == "HEAD" { "" } else { &listing }
        )
        .into_bytes();
    }

    match tokio::fs::read(&fs_path).await {
        Ok(bytes) => {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            )
            .into_bytes();
            if method != "HEAD" {
                resp.extend_from_slice(&bytes);
            }
            resp
        }
        Err(_) => b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found".to_vec(),
    }
}

pub async fn start_http_server(
    bind: &str,
    root_dir: PathBuf,
    logs: mpsc::UnboundedSender<DaemonLogEvent>,
) -> Result<RunningDaemon, DaemonError> {
    let listener = TcpListener::bind(bind).await.map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;
    let local_addr = listener.local_addr().map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                res = listener.accept() => {
                    let Ok((mut stream, peer)) = res else { break; };
                    let root = root_dir.clone();
                    let logs = logs.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf).await {
                            let text = String::from_utf8_lossy(&buf[..n]);
                            let first_line = text.lines().next().unwrap_or("");
                            let resp = build_http_response_async(&root, first_line).await;
                            let _ = stream.write_all(&resp).await;
                            let _ = logs.send(DaemonLogEvent {
                                daemon: "HTTP".into(),
                                severity: "info".into(),
                                message: format!("{peer} {first_line}"),
                            });
                        }
                    });
                }
            }
        }
    });

    Ok(RunningDaemon {
        bind_addr: local_addr,
        stop_tx,
    })
}

// =========================================================================
// 3. Syslog UDP Receiver (RFC 3164 / 5424)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyslogMessage {
    pub facility: u8,
    pub severity: u8,
    pub severity_label: String,
    pub body: String,
}

pub fn syslog_severity_name(sev: u8) -> &'static str {
    match sev {
        0 => "Emergencies",
        1 => "Alerts",
        2 => "Critical",
        3 => "Errors",
        4 => "Warnings",
        5 => "Notifications",
        6 => "Informational",
        _ => "Debugging",
    }
}

pub fn parse_syslog_datagram(raw: &[u8]) -> SyslogMessage {
    let text = String::from_utf8_lossy(raw).trim().to_string();
    if let Some(rest) = text.strip_prefix('<') {
        if let Some((pri_str, body)) = rest.split_once('>') {
            if let Ok(pri) = pri_str.parse::<u16>() {
                let facility = (pri / 8) as u8;
                let severity = (pri % 8) as u8;
                return SyslogMessage {
                    facility,
                    severity,
                    severity_label: syslog_severity_name(severity).to_string(),
                    body: body.trim().to_string(),
                };
            }
        }
    }
    SyslogMessage {
        facility: 1,
        severity: 6,
        severity_label: "Informational".into(),
        body: text,
    }
}

pub async fn start_syslog_receiver(
    bind: &str,
    logs: mpsc::UnboundedSender<DaemonLogEvent>,
) -> Result<RunningDaemon, DaemonError> {
    let sock = UdpSocket::bind(bind).await.map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;
    let local_addr = sock.local_addr().map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break; };
                    let msg = parse_syslog_datagram(&buf[..n]);
                    let _ = logs.send(DaemonLogEvent {
                        daemon: "SYSLOG".into(),
                        severity: msg.severity_label.clone(),
                        message: format!("{peer} [{}] {}", msg.severity_label, msg.body),
                    });
                }
            }
        }
    });

    Ok(RunningDaemon {
        bind_addr: local_addr,
        stop_tx,
    })
}

// =========================================================================
// 4. Authenticated FTP Control Server (RFC 959)
// =========================================================================

pub fn handle_ftp_command(
    line: &str,
    expected_user: &str,
    expected_pass: &str,
    cur_user: &mut Option<String>,
    authed: &mut bool,
) -> (&'static str, bool) {
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(2, ' ');
    let cmd = parts.next().unwrap_or("").to_uppercase();
    let arg = parts.next().unwrap_or("").trim();

    match cmd.as_str() {
        "USER" => {
            *cur_user = Some(arg.to_string());
            *authed = false;
            ("331 User name okay, need password.\r\n", false)
        }
        "PASS" => {
            if cur_user.as_deref() == Some(expected_user) && arg == expected_pass {
                *authed = true;
                ("230 User logged in, proceed.\r\n", false)
            } else {
                *authed = false;
                ("530 Login incorrect.\r\n", false)
            }
        }
        "SYST" => ("215 UNIX Type: L8\r\n", false),
        "PWD" => {
            if *authed {
                ("257 \"/\" is current directory.\r\n", false)
            } else {
                ("530 Please login with USER and PASS.\r\n", false)
            }
        }
        "TYPE" => ("200 Type set.\r\n", false),
        "NOOP" => ("200 NOOP ok.\r\n", false),
        "QUIT" => ("221 Goodbye.\r\n", true),
        _ => ("502 Command not implemented.\r\n", false),
    }
}

pub async fn start_ftp_server(
    bind: &str,
    username: String,
    password: String,
    logs: mpsc::UnboundedSender<DaemonLogEvent>,
) -> Result<RunningDaemon, DaemonError> {
    let fallback_root = std::env::temp_dir().join("rustterm-ftp-root");
    let _ = std::fs::create_dir_all(&fallback_root);
    start_ftp_server_with_root(bind, fallback_root, username, password, logs).await
}

fn ftp_resolve_rel(cwd: &str, arg: &str) -> String {
    let combined = if arg.starts_with('/') {
        arg.to_string()
    } else if cwd == "/" || cwd.is_empty() {
        format!("/{arg}")
    } else {
        format!("{}/{arg}", cwd.trim_end_matches('/'))
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Full passive-mode (EPSV/PASV) RFC 959 FTP server jailed to `root_dir` via `safe_join_root`.
pub async fn start_ftp_server_with_root(
    bind: &str,
    root_dir: PathBuf,
    username: String,
    password: String,
    logs: mpsc::UnboundedSender<DaemonLogEvent>,
) -> Result<RunningDaemon, DaemonError> {
    let _ = std::fs::create_dir_all(&root_dir);
    let listener = TcpListener::bind(bind).await.map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;
    let local_addr = listener.local_addr().map_err(|e| DaemonError::BindFailed {
        addr: bind.to_string(),
        reason: e.to_string(),
    })?;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                res = listener.accept() => {
                    let Ok((stream, peer)) = res else { break; };
                    let u = username.clone();
                    let p = password.clone();
                    let root = root_dir.clone();
                    let logs = logs.clone();
                    let ctrl_ip = local_addr.ip();
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        let _ = w.write_all(b"220 RustTerm FTP Server ready.\r\n").await;
                        let mut cur_user = None;
                        let mut authed = false;
                        let mut cwd = "/".to_string();
                        let mut pending_data: Option<TcpListener> = None;
                        let mut rename_from: Option<PathBuf> = None;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let trimmed = line.trim();
                                    let mut parts = trimmed.splitn(2, ' ');
                                    let cmd = parts.next().unwrap_or("").to_uppercase();
                                    let arg = parts.next().unwrap_or("").trim();

                                    let mut quit = false;
                                    let resp: String = match cmd.as_str() {
                                        "USER" | "PASS" | "SYST" | "TYPE" | "NOOP" | "QUIT" => {
                                            let (r_str, q) = handle_ftp_command(&line, &u, &p, &mut cur_user, &mut authed);
                                            quit = q;
                                            r_str.to_string()
                                        }
                                        "PWD" => {
                                            if authed {
                                                format!("257 \"{cwd}\" is current directory.\r\n")
                                            } else {
                                                "530 Please login with USER and PASS.\r\n".into()
                                            }
                                        }
                                        "CWD" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else {
                                                let next = ftp_resolve_rel(&cwd, arg);
                                                let rel = next.trim_start_matches('/');
                                                match safe_join_root(&root, rel) {
                                                    Ok(target) if target.is_dir() => {
                                                        cwd = next;
                                                        "250 Directory changed.\r\n".into()
                                                    }
                                                    _ => "550 Directory not found.\r\n".into(),
                                                }
                                            }
                                        }
                                        "EPSV" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Ok(dl) = TcpListener::bind((ctrl_ip, 0)).await {
                                                let dp = dl.local_addr().map(|a| a.port()).unwrap_or(0);
                                                pending_data = Some(dl);
                                                format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n")
                                            } else {
                                                "425 Cannot open passive socket.\r\n".into()
                                            }
                                        }
                                        "PASV" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Ok(dl) = TcpListener::bind((ctrl_ip, 0)).await {
                                                let dp = dl.local_addr().map(|a| a.port()).unwrap_or(0);
                                                let octets = match ctrl_ip {
                                                    std::net::IpAddr::V4(v4) => v4.octets(),
                                                    std::net::IpAddr::V6(_) => [127, 0, 0, 1],
                                                };
                                                pending_data = Some(dl);
                                                format!(
                                                    "227 Entering Passive Mode ({},{},{},{},{},{})\r\n",
                                                    octets[0], octets[1], octets[2], octets[3], dp >> 8, dp & 0xff
                                                )
                                            } else {
                                                "425 Cannot open passive socket.\r\n".into()
                                            }
                                        }
                                        "LIST" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Some(dl) = pending_data.take() {
                                                let target_rel = if arg.is_empty() || arg.starts_with('-') {
                                                    cwd.trim_start_matches('/').to_string()
                                                } else {
                                                    ftp_resolve_rel(&cwd, arg).trim_start_matches('/').to_string()
                                                };
                                                match safe_join_root(&root, &target_rel) {
                                                    Ok(dir_path) if dir_path.is_dir() => {
                                                        let _ = w.write_all(b"150 Opening data connection for LIST.\r\n").await;
                                                        if let Ok((mut ds, _)) = dl.accept().await {
                                                            let mut listing = String::new();
                                                            if let Ok(rd) = std::fs::read_dir(&dir_path) {
                                                                for entry in rd.flatten() {
                                                                    let name = entry.file_name().to_string_lossy().into_owned();
                                                                    let meta = entry.metadata().ok();
                                                                    let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                                                                    let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                                                                    let perm = if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" };
                                                                    listing.push_str(&format!(
                                                                        "{perm} 1 rustterm rustterm {size} Jan 01 00:00 {name}\r\n"
                                                                    ));
                                                                }
                                                            }
                                                            let _ = ds.write_all(listing.as_bytes()).await;
                                                            let _ = ds.shutdown().await;
                                                            "226 Transfer complete.\r\n".into()
                                                        } else {
                                                            "425 Data connection failed.\r\n".into()
                                                        }
                                                    }
                                                    _ => "550 Path not found.\r\n".into(),
                                                }
                                            } else {
                                                "425 Use EPSV or PASV first.\r\n".into()
                                            }
                                        }
                                        "RETR" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Some(dl) = pending_data.take() {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(file_path) if file_path.is_file() => {
                                                        match tokio::fs::read(&file_path).await {
                                                            Ok(bytes) => {
                                                                let _ = w.write_all(b"150 Opening data connection for RETR.\r\n").await;
                                                                if let Ok((mut ds, _)) = dl.accept().await {
                                                                    let _ = ds.write_all(&bytes).await;
                                                                    let _ = ds.shutdown().await;
                                                                    "226 Transfer complete.\r\n".into()
                                                                } else {
                                                                    "425 Data connection failed.\r\n".into()
                                                                }
                                                            }
                                                            Err(_) => "550 Read failed.\r\n".into(),
                                                        }
                                                    }
                                                    _ => "550 File not found.\r\n".into(),
                                                }
                                            } else {
                                                "425 Use EPSV or PASV first.\r\n".into()
                                            }
                                        }
                                        "STOR" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Some(dl) = pending_data.take() {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(file_path) => {
                                                        let _ = w.write_all(b"150 Opening data connection for STOR.\r\n").await;
                                                        if let Ok((mut ds, _)) = dl.accept().await {
                                                            let mut buf = Vec::new();
                                                            let _ = ds.read_to_end(&mut buf).await;
                                                            if let Some(parent) = file_path.parent() {
                                                                let _ = std::fs::create_dir_all(parent);
                                                            }
                                                            if tokio::fs::write(&file_path, &buf).await.is_ok() {
                                                                "226 Upload complete.\r\n".into()
                                                            } else {
                                                                "550 Write failed.\r\n".into()
                                                            }
                                                        } else {
                                                            "425 Data connection failed.\r\n".into()
                                                        }
                                                    }
                                                    Err(_) => "550 Access denied.\r\n".into(),
                                                }
                                            } else {
                                                "425 Use EPSV or PASV first.\r\n".into()
                                            }
                                        }
                                        "MKD" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(p) if std::fs::create_dir_all(&p).is_ok() => {
                                                        format!("257 \"{rel}\" directory created.\r\n")
                                                    }
                                                    _ => "550 Failed to create directory.\r\n".into(),
                                                }
                                            }
                                        }
                                        "RMD" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(p) if std::fs::remove_dir(&p).is_ok() => {
                                                        "250 Directory removed.\r\n".into()
                                                    }
                                                    _ => "550 Failed to remove directory.\r\n".into(),
                                                }
                                            }
                                        }
                                        "DELE" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(p) if std::fs::remove_file(&p).is_ok() => {
                                                        "250 File deleted.\r\n".into()
                                                    }
                                                    _ => "550 Failed to delete file.\r\n".into(),
                                                }
                                            }
                                        }
                                        "RNFR" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(p) if p.exists() => {
                                                        rename_from = Some(p);
                                                        "350 Ready for destination name.\r\n".into()
                                                    }
                                                    _ => "550 Source not found.\r\n".into(),
                                                }
                                            }
                                        }
                                        "RNTO" => {
                                            if !authed {
                                                "530 Please login.\r\n".into()
                                            } else if let Some(src) = rename_from.take() {
                                                let rel = ftp_resolve_rel(&cwd, arg);
                                                match safe_join_root(&root, rel.trim_start_matches('/')) {
                                                    Ok(dst) if std::fs::rename(&src, &dst).is_ok() => {
                                                        "250 Rename successful.\r\n".into()
                                                    }
                                                    _ => "550 Rename failed.\r\n".into(),
                                                }
                                            } else {
                                                "503 Send RNFR first.\r\n".into()
                                            }
                                        }
                                        _ => "502 Command not implemented.\r\n".into(),
                                    };

                                    let _ = w.write_all(resp.as_bytes()).await;
                                    let _ = logs.send(DaemonLogEvent {
                                        daemon: "FTP".into(),
                                        severity: "info".into(),
                                        message: format!("{peer} {cmd} -> {}", resp.trim()),
                                    });
                                    if quit {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(RunningDaemon {
        bind_addr: local_addr,
        stop_tx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_path_traversal_and_symlink_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("tftp-root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.path().join("secret.txt");
        std::fs::write(&outside, b"TOP_SECRET").unwrap();

        assert!(safe_join_root(&root, "../../etc/passwd").is_err());
        assert!(safe_join_root(&root, "cfg\0.txt").is_err());
        assert!(safe_join_root(&root, r"sub\..\secret.txt").is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("leak.txt")).unwrap();
            assert!(safe_join_root(&root, "leak.txt").is_err());
        }

        let good = root.join("ios.bin");
        std::fs::write(&good, b"ok").unwrap();
        assert_eq!(
            safe_join_root(&root, "/ios.bin").unwrap(),
            std::fs::canonicalize(&good).unwrap()
        );
    }

    #[test]
    fn tftp_engine_transfers_multi_block_files_over_512_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let big: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        std::fs::write(dir.path().join("ios.bin"), &big).unwrap();

        let peer: SocketAddr = "127.0.0.1:45000".parse().unwrap();
        let mut engine = TftpEngine::default();

        // RRQ -> Block 1 (512B), ACK 1 -> Block 2 (512B), ACK 2 -> Block 3 (176B)
        let (p1, _) = engine.handle_packet(
            dir.path(),
            peer,
            TftpPacket::Rrq { filename: "ios.bin".into(), mode: "octet".into() },
        );
        let (p2, _) = engine.handle_packet(dir.path(), peer, TftpPacket::Ack { block: 1 });
        let (p3, _) = engine.handle_packet(dir.path(), peer, TftpPacket::Ack { block: 2 });

        let mut reassembled = Vec::new();
        for pkt in [p1.unwrap(), p2.unwrap(), p3.unwrap()] {
            if let TftpPacket::Data { payload, .. } = parse_tftp_packet(&pkt).unwrap() {
                reassembled.extend_from_slice(&payload);
            }
        }
        assert_eq!(reassembled, big);

        // WRQ multi-block write roundtrip
        let (ack0, _) = engine.handle_packet(
            dir.path(),
            peer,
            TftpPacket::Wrq { filename: "backup.cfg".into(), mode: "octet".into() },
        );
        assert_eq!(ack0.unwrap(), encode_tftp_ack(0));
        let _ = engine.handle_packet(dir.path(), peer, TftpPacket::Data { block: 1, payload: big[..512].to_vec() });
        let _ = engine.handle_packet(dir.path(), peer, TftpPacket::Data { block: 2, payload: big[512..1024].to_vec() });
        let _ = engine.handle_packet(dir.path(), peer, TftpPacket::Data { block: 3, payload: big[1024..].to_vec() });
        assert_eq!(std::fs::read(dir.path().join("backup.cfg")).unwrap(), big);
    }

    #[tokio::test]
    async fn serves_http_files_escapes_html_xss_and_rejects_traversal() {
        assert_eq!(
            html_escape("<img src=x onerror=alert(1)>"),
            "&lt;img src=x onerror=alert(1)&gt;"
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.txt"), b"hostname R1").unwrap();
        // Valid filename across macOS, Linux, and Windows NTFS containing HTML-escapable chars
        std::fs::write(dir.path().join("ops&'cfg.txt"), b"escaped").unwrap();
        #[cfg(unix)]
        std::fs::write(dir.path().join("<img src=x onerror=alert(1)>.txt"), b"xss").unwrap();

        let ok = build_http_response_async(dir.path(), "GET /config.txt HTTP/1.1").await;
        assert!(String::from_utf8_lossy(&ok).contains("200 OK"));
        assert!(String::from_utf8_lossy(&ok).contains("hostname R1"));

        let index = build_http_response_async(dir.path(), "GET / HTTP/1.1").await;
        let body = String::from_utf8_lossy(&index);
        assert!(body.contains("ops&amp;&#x27;cfg.txt"));
        #[cfg(unix)]
        {
            assert!(!body.contains("<img src=x"));
            assert!(body.contains("&lt;img src=x onerror=alert(1)&gt;.txt"));
        }

        let bad = build_http_response_async(dir.path(), "GET /../../etc/passwd HTTP/1.1").await;
        assert!(String::from_utf8_lossy(&bad).contains("403 Forbidden"));
    }

    #[test]
    fn parses_syslog_and_authenticates_ftp_control_commands() {
        let msg = parse_syslog_datagram(b"<188>%SYS-4-WARN: Native VLAN mismatch");
        assert_eq!(msg.facility, 23);
        assert_eq!(msg.severity, 4);
        assert_eq!(msg.severity_label, "Warnings");

        let mut u = None;
        let mut authed = false;
        assert!(handle_ftp_command("PWD", "admin", "secret", &mut u, &mut authed).0.starts_with("530"));
        assert!(handle_ftp_command("USER admin", "admin", "secret", &mut u, &mut authed).0.starts_with("331"));
        assert!(handle_ftp_command("PASS wrong", "admin", "secret", &mut u, &mut authed).0.starts_with("530"));
        assert!(handle_ftp_command("PASS secret", "admin", "secret", &mut u, &mut authed).0.starts_with("230"));
        assert!(handle_ftp_command("PWD", "admin", "secret", &mut u, &mut authed).0.starts_with("257"));
    }
}
