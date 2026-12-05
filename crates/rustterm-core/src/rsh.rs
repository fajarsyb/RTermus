//! Pure-Rust async RFC 1282 (BSD RSH) client over TCP port 514.
//!
//! Supports both direct single-command RSH execution and an interactive RSH
//! command prompt inside a RustTerm terminal tab (handy for network routers/switches
//! and legacy Unix hosts that expose `rshd`).

use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const RSH_CONNECT_TIMEOUT_SECS: u64 = 12;

#[derive(Debug, Error)]
pub enum RshError {
    #[error("invalid RSH parameter: {0}")]
    InvalidParam(String),
    #[error("RSH connection failed: {0}")]
    ConnectFailed(String),
    #[error("remote rshd rejected request: {0}")]
    RemoteRejected(String),
    #[error("RSH channel closed")]
    Closed,
}

#[derive(Debug, Clone)]
pub struct RshConfig {
    pub host: String,
    pub port: u16,
    pub local_user: String,
    pub remote_user: String,
    /// Optional command to execute immediately. When `None` or blank, RustTerm opens
    /// an interactive RSH command prompt where each submitted line executes via RFC 1282.
    pub command: Option<String>,
}

/// Encodes the 4 null-terminated fields of the BSD RSH (RFC 1282) handshake:
/// `<stderr_port>\0<local_user>\0<remote_user>\0<command>\0`.
pub fn encode_rsh_handshake(
    stderr_port: u16,
    local_user: &str,
    remote_user: &str,
    command: &str,
) -> Result<Vec<u8>, RshError> {
    if local_user.is_empty() || remote_user.is_empty() {
        return Err(RshError::InvalidParam(
            "local_user and remote_user must not be empty".into(),
        ));
    }
    if command.trim().is_empty() {
        return Err(RshError::InvalidParam(
            "command must not be empty".into(),
        ));
    }
    for (field, val) in [
        ("local_user", local_user),
        ("remote_user", remote_user),
        ("command", command),
    ] {
        if val.contains('\0') {
            return Err(RshError::InvalidParam(format!(
                "{field} must not contain NUL bytes"
            )));
        }
    }

    let mut out = Vec::new();
    out.extend_from_slice(stderr_port.to_string().as_bytes());
    out.push(0);
    out.extend_from_slice(local_user.as_bytes());
    out.push(0);
    out.extend_from_slice(remote_user.as_bytes());
    out.push(0);
    out.extend_from_slice(command.as_bytes());
    out.push(0);
    Ok(out)
}

pub struct RshHandle {
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl RshHandle {
    pub fn write_input(&self, data: Vec<u8>) -> Result<(), RshError> {
        self.write_tx.send(data).map_err(|_| RshError::Closed)
    }

    pub fn into_channel(self) -> mpsc::UnboundedSender<Vec<u8>> {
        self.write_tx
    }
}

/// Executes an RFC 1282 handshake on an already-connected async stream, checks the initial
/// status byte (`0x00` = OK, non-zero = error message), and streams bidirectional I/O.
pub async fn attach_rsh_stream<S>(
    mut stream: S,
    local_user: &str,
    remote_user: &str,
    command: &str,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<RshHandle, RshError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake = encode_rsh_handshake(0, local_user, remote_user, command)?;
    stream
        .write_all(&handshake)
        .await
        .map_err(|e| RshError::ConnectFailed(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| RshError::ConnectFailed(e.to_string()))?;

    let mut status = [0u8; 1];
    stream
        .read_exact(&mut status)
        .await
        .map_err(|e| RshError::ConnectFailed(format!("failed reading rsh status byte: {e}")))?;

    if status[0] != 0 {
        let mut err_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut err_buf)).await;
        let msg = String::from_utf8_lossy(&err_buf).trim().to_string();
        return Err(RshError::RemoteRejected(if msg.is_empty() {
            format!("status byte 0x{:02x}", status[0])
        } else {
            msg
        }));
    }

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                maybe_user = write_rx.recv() => {
                    let Some(user_data) = maybe_user else {
                        break;
                    };
                    if writer.write_all(&user_data).await.is_err() {
                        break;
                    }
                }
                res = reader.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let normalized = normalize_crlf(&buf[..n]);
                            if on_output.send(normalized).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    Ok(RshHandle { write_tx })
}

fn normalize_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    let mut prev = 0u8;
    for &b in input {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

async fn run_single_rsh_command(
    host: &str,
    port: u16,
    local_user: &str,
    remote_user: &str,
    command: &str,
    on_output: &mpsc::UnboundedSender<Vec<u8>>,
) -> Result<(), RshError> {
    let handshake = encode_rsh_handshake(0, local_user, remote_user, command)?;
    let mut stream = tokio::time::timeout(
        Duration::from_secs(RSH_CONNECT_TIMEOUT_SECS),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| RshError::ConnectFailed("connection timed out".into()))?
    .map_err(|e| RshError::ConnectFailed(e.to_string()))?;

    stream
        .write_all(&handshake)
        .await
        .map_err(|e| RshError::ConnectFailed(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| RshError::ConnectFailed(e.to_string()))?;

    let mut status = [0u8; 1];
    stream
        .read_exact(&mut status)
        .await
        .map_err(|e| RshError::ConnectFailed(format!("failed reading rsh status byte: {e}")))?;

    if status[0] != 0 {
        let mut err_buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut err_buf)).await;
        let msg = String::from_utf8_lossy(&err_buf).trim().to_string();
        return Err(RshError::RemoteRejected(if msg.is_empty() {
            format!("status byte 0x{:02x}", status[0])
        } else {
            msg
        }));
    }

    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if on_output.send(normalize_crlf(&buf[..n])).is_err() {
                    break;
                }
            }
            Err(e) => return Err(RshError::ConnectFailed(e.to_string())),
        }
    }
    Ok(())
}

/// Connects an RSH terminal session.
/// - If `config.command` is non-empty: connects immediately via RFC 1282 and streams output/stdin.
/// - If `config.command` is empty: opens an interactive RSH command prompt where each line
///   entered runs an RFC 1282 request against `host:port`.
pub async fn connect_rsh(
    config: RshConfig,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<RshHandle, RshError> {
    let host = config.host.trim().to_string();
    if host.is_empty() {
        return Err(RshError::InvalidParam("host must not be empty".into()));
    }
    if config.port == 0 {
        return Err(RshError::InvalidParam("port must be non-zero".into()));
    }
    let remote_user = if config.remote_user.trim().is_empty() {
        "root".to_string()
    } else {
        config.remote_user.trim().to_string()
    };
    let local_user = if config.local_user.trim().is_empty() {
        remote_user.clone()
    } else {
        config.local_user.trim().to_string()
    };

    if let Some(cmd) = config.command.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        let stream = tokio::time::timeout(
            Duration::from_secs(RSH_CONNECT_TIMEOUT_SECS),
            TcpStream::connect((host.as_str(), config.port)),
        )
        .await
        .map_err(|_| RshError::ConnectFailed("connection timed out".into()))?
        .map_err(|e| RshError::ConnectFailed(e.to_string()))?;
        return attach_rsh_stream(stream, &local_user, &remote_user, cmd, on_output).await;
    }

    // Interactive RSH runner prompt
    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let port = config.port;
    let prompt = format!("\x1b[1;36mrsh:{remote_user}@{host}:{port}>\x1b[0m ");

    let banner = format!(
        "\x1b[1;33m[RSH RFC 1282 Interactive Prompt · {remote_user}@{host}:{port}]\x1b[0m\r\n\
         Type a remote command and press Enter (type 'exit' to close).\r\n{prompt}"
    );
    let _ = on_output.send(banner.into_bytes());

    tokio::spawn(async move {
        let mut line_buf = String::new();
        while let Some(chunk) = write_rx.recv().await {
            for &b in &chunk {
                match b {
                    b'\r' | b'\n' => {
                        let _ = on_output.send(b"\r\n".to_vec());
                        let cmd = line_buf.trim().to_string();
                        line_buf.clear();
                        if cmd.eq_ignore_ascii_case("exit") || cmd.eq_ignore_ascii_case("quit") {
                            return;
                        }
                        if !cmd.is_empty() {
                            if let Err(err) = run_single_rsh_command(
                                &host,
                                port,
                                &local_user,
                                &remote_user,
                                &cmd,
                                &on_output,
                            )
                            .await
                            {
                                let msg = format!("\x1b[1;31m[RSH error: {err}]\x1b[0m\r\n");
                                let _ = on_output.send(msg.into_bytes());
                            }
                        }
                        if on_output.send(prompt.as_bytes().to_vec()).is_err() {
                            return;
                        }
                    }
                    0x7f | 0x08 => {
                        if line_buf.pop().is_some() {
                            let _ = on_output.send(b"\x08 \x08".to_vec());
                        }
                    }
                    0x03 => {
                        line_buf.clear();
                        let _ = on_output.send(format!("^C\r\n{prompt}").into_bytes());
                    }
                    0x20..=0x7e => {
                        line_buf.push(b as char);
                        let _ = on_output.send(vec![b]);
                    }
                    _ => {}
                }
            }
        }
    });

    Ok(RshHandle { write_tx })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[test]
    fn encodes_rfc1282_handshake_and_rejects_nul_injection() {
        let wire = encode_rsh_handshake(0, "netops", "admin", "show version").unwrap();
        assert_eq!(wire, b"0\0netops\0admin\0show version\0");
        assert!(encode_rsh_handshake(0, "bad\0user", "admin", "ls").is_err());
        assert!(encode_rsh_handshake(0, "netops", "admin", "   ").is_err());
    }

    #[tokio::test]
    async fn duplex_rsh_executes_command_and_handles_remote_rejection() {
        // 1. Successful execution (status byte 0x00)
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut req = vec![0u8; b"0\0alice\0root\0uname -a\0".len()];
            server_io.read_exact(&mut req).await.unwrap();
            assert_eq!(req, b"0\0alice\0root\0uname -a\0");
            server_io.write_all(&[0u8]).await.unwrap();
            server_io.write_all(b"Linux edge-gw 6.8\n").await.unwrap();
        });

        let (tx, mut rx) = mpsc::unbounded_channel();
        let _handle = attach_rsh_stream(client_io, "alice", "root", "uname -a", tx)
            .await
            .unwrap();
        let out = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"Linux edge-gw 6.8\r\n");
        server.await.unwrap();

        // 2. Remote rejection (non-zero status byte)
        let (client_io2, mut server_io2) = tokio::io::duplex(1024);
        let server2 = tokio::spawn(async move {
            let mut req = vec![0u8; b"0\0alice\0root\0id\0".len()];
            server_io2.read_exact(&mut req).await.unwrap();
            server_io2.write_all(&[1u8]).await.unwrap();
            server_io2.write_all(b"Permission denied.\n").await.unwrap();
            drop(server_io2);
        });
        let (tx2, _rx2) = mpsc::unbounded_channel();
        let err = attach_rsh_stream(client_io2, "alice", "root", "id", tx2)
            .await
            .err()
            .expect("expected rejection");
        assert!(matches!(err, RshError::RemoteRejected(ref m) if m.contains("Permission denied")));
        server2.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_rsh_handle_terminates_task_and_closes_stream() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let handshake_done = tokio::spawn(async move {
            let mut req = vec![0u8; b"0\0alice\0root\0sh\0".len()];
            server_io.read_exact(&mut req).await.unwrap();
            server_io.write_all(&[0u8]).await.unwrap();
            server_io
        });

        let (tx, _rx) = mpsc::unbounded_channel();
        let handle = attach_rsh_stream(client_io, "alice", "root", "sh", tx)
            .await
            .unwrap();
        let mut server_io = handshake_done.await.unwrap();

        drop(handle);
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_millis(250), server_io.read(&mut buf))
            .await
            .expect("rsh task leaked: server stream did not close on handle drop")
            .unwrap();
        assert_eq!(n, 0);
    }
}
