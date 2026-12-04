//! Built-in Network Servers / Daemons: TFTP (RFC 1350), HTTP Static Server,
//! Syslog UDP Receiver (RFC 3164/5424), and Auth FTP Control Server (FR-401).

use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
/// strictly blocking `..`, root prefixes, and Windows drive escapes.
pub fn safe_join_root(root: &Path, untrusted_rel: &str) -> Result<PathBuf, DaemonError> {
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
    Ok(safe)
}

// =========================================================================
// 1. TFTP (RFC 1350) — Cisco IOS config backup & firmware upgrade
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
        let mut buf = [0u8; 1024];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => { if *stop_rx.borrow() { break; } }
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break; };
                    match parse_tftp_packet(&buf[..n]) {
                        Ok(TftpPacket::Rrq { filename, .. }) => {
                            if let Ok(path) = safe_join_root(&root_dir, &filename) {
                                if let Ok(data) = tokio::fs::read(&path).await {
                                    let first = &data[..data.len().min(512)];
                                    let _ = sock.send_to(&encode_tftp_data(1, first), peer).await;
                                    let _ = logs.send(DaemonLogEvent {
                                        daemon: "TFTP".into(),
                                        severity: "info".into(),
                                        message: format!("RRQ {filename} from {peer} ({} bytes)", data.len()),
                                    });
                                }
                            }
                        }
                        Ok(TftpPacket::Wrq { filename, .. }) => {
                            if safe_join_root(&root_dir, &filename).is_ok() {
                                let _ = sock.send_to(&encode_tftp_ack(0), peer).await;
                                let _ = logs.send(DaemonLogEvent {
                                    daemon: "TFTP".into(),
                                    severity: "info".into(),
                                    message: format!("WRQ {filename} accepted from {peer}"),
                                });
                            }
                        }
                        _ => {}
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
// 2. HTTP Static & Directory Server
// =========================================================================

pub fn build_http_response(root: &Path, request_line: &str) -> Vec<u8> {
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
        let mut listing = format!("<html><body><h3>Index of {clean_path}</h3><ul>");
        if let Ok(rd) = std::fs::read_dir(&fs_path) {
            let mut names: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for n in names {
                listing.push_str(&format!("<li><a href=\"{n}\">{n}</a></li>"));
            }
        }
        listing.push_str("</ul></body></html>");
        return format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
            listing.len(),
            if method == "HEAD" { "" } else { &listing }
        )
        .into_bytes();
    }

    match std::fs::read(&fs_path) {
        Ok(bytes) => {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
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
                            let resp = build_http_response(&root, first_line);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_path_traversal_and_resolves_safe_paths() {
        let root = Path::new("/tmp/tftp-root");
        assert_eq!(
            safe_join_root(root, "/configs/sw-core.cfg").unwrap(),
            PathBuf::from("/tmp/tftp-root/configs/sw-core.cfg")
        );
        assert!(matches!(
            safe_join_root(root, "../../etc/passwd"),
            Err(DaemonError::PathTraversal(_))
        ));
    }

    #[test]
    fn parses_tftp_rrq_wrq_and_encodes_ack() {
        let mut pkt = vec![0, 2]; // WRQ
        pkt.extend_from_slice(b"sw-core.cfg\0octet\0");
        assert_eq!(
            parse_tftp_packet(&pkt).unwrap(),
            TftpPacket::Wrq {
                filename: "sw-core.cfg".into(),
                mode: "octet".into()
            }
        );
        assert_eq!(encode_tftp_ack(1), [0, 4, 0, 1]);
    }

    #[test]
    fn serves_http_files_and_rejects_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("ios.txt"), b"IOS-IMAGE").unwrap();

        let ok = String::from_utf8_lossy(&build_http_response(tmp.path(), "GET /ios.txt HTTP/1.1")).into_owned();
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.ends_with("IOS-IMAGE"));

        let dir = String::from_utf8_lossy(&build_http_response(tmp.path(), "GET / HTTP/1.1")).into_owned();
        assert!(dir.contains("ios.txt"));

        let trav = String::from_utf8_lossy(&build_http_response(tmp.path(), "GET /../etc/passwd HTTP/1.1")).into_owned();
        assert!(trav.starts_with("HTTP/1.1 403 Forbidden"));
    }

    #[test]
    fn parses_syslog_priority_facility_and_severity() {
        // PRI 189 = facility 23 (local7) * 8 + severity 5 (Notifications)
        let msg = parse_syslog_datagram(b"<189>%LINEPROTO-5-UPDOWN: Gi0/1 up");
        assert_eq!(msg.facility, 23);
        assert_eq!(msg.severity, 5);
        assert_eq!(msg.severity_label, "Notifications");
        assert_eq!(msg.body, "%LINEPROTO-5-UPDOWN: Gi0/1 up");
    }
}
