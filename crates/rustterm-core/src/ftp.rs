//! Pure-Rust async RFC 959 / RFC 2428 FTP client with EPSV/PASV passive mode,
//! Unix & Windows directory listing parsers, and remote file CRUD/edit support.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroize;

use crate::sftp::{join_remote_path, RemoteEntry, TransferProgress};

trait FtpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FtpStream for T {}

type BoxedStream = Box<dyn FtpStream>;
type DataConnector = Box<
    dyn Fn(u16) -> Pin<Box<dyn Future<Output = Result<BoxedStream, FtpError>> + Send>>
        + Send
        + Sync,
>;

const DEFAULT_TIMEOUT_SECS: u64 = 15;
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum FtpError {
    #[error("invalid FTP parameter: {0}")]
    InvalidParam(String),
    #[error("FTP connection failed: {0}")]
    ConnectFailed(String),
    #[error("FTP authentication failed ({code}): {message}")]
    AuthFailed { code: u16, message: String },
    #[error("FTP server returned error ({code}): {message}")]
    ServerError { code: u16, message: String },
    #[error("FTP protocol error: {0}")]
    Protocol(String),
    #[error("FTP I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("FTP operation timed out")]
    Timeout,
    #[error("FTP transfer cancelled by user")]
    Cancelled,
}

#[derive(Clone)]
pub struct FtpConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for FtpConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpConnectParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for FtpConnectParams {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn sanitize_ftp_arg(field: &str, value: &str) -> Result<(), FtpError> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(FtpError::InvalidParam(format!(
            "{field} must not contain CR, LF, or NUL"
        )));
    }
    Ok(())
}

struct FtpInner {
    reader: BufReader<tokio::io::ReadHalf<BoxedStream>>,
    writer: tokio::io::WriteHalf<BoxedStream>,
    open_data: DataConnector,
    timeout: Duration,
}

impl FtpInner {
    async fn read_response(&mut self) -> Result<(u16, String), FtpError> {
        let mut first_line = String::new();
        let n = tokio::time::timeout(self.timeout, self.reader.read_line(&mut first_line))
            .await
            .map_err(|_| FtpError::Timeout)??;
        if n == 0 {
            return Err(FtpError::Protocol("remote FTP server closed connection".into()));
        }
        let trimmed = first_line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.len() < 3 || !trimmed.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
            return Err(FtpError::Protocol(format!("malformed FTP reply: {trimmed}")));
        }
        let code_str = &trimmed[..3];
        let code: u16 = code_str
            .parse()
            .map_err(|_| FtpError::Protocol(format!("invalid FTP code: {code_str}")))?;

        let mut body = trimmed[3..].trim_start_matches([' ', '-']).to_string();
        if trimmed.as_bytes().get(3) == Some(&b'-') {
            let end_prefix = format!("{code_str} ");
            loop {
                let mut line = String::new();
                let m = tokio::time::timeout(self.timeout, self.reader.read_line(&mut line))
                    .await
                    .map_err(|_| FtpError::Timeout)??;
                if m == 0 {
                    break;
                }
                let t = line.trim_end_matches(&['\r', '\n'][..]);
                if !body.is_empty() {
                    body.push('\n');
                }
                if t.starts_with(&end_prefix) {
                    body.push_str(t[4..].trim());
                    break;
                } else {
                    body.push_str(t);
                }
            }
        }
        Ok((code, body))
    }

    async fn send_command(&mut self, cmd: &str) -> Result<(u16, String), FtpError> {
        sanitize_ftp_arg("command", cmd)?;
        let line = format!("{cmd}\r\n");
        tokio::time::timeout(self.timeout, self.writer.write_all(line.as_bytes()))
            .await
            .map_err(|_| FtpError::Timeout)??;
        tokio::time::timeout(self.timeout, self.writer.flush())
            .await
            .map_err(|_| FtpError::Timeout)??;
        self.read_response().await
    }

    async fn open_passive_data(&mut self) -> Result<BoxedStream, FtpError> {
        // Prefer RFC 2428 EPSV (IPv4/IPv6 + NAT friendly), fallback to RFC 959 PASV
        let port = if let Ok((229, msg)) = self.send_command("EPSV").await {
            parse_epsv_port(&msg).ok_or_else(|| {
                FtpError::Protocol(format!("could not parse EPSV response: {msg}"))
            })?
        } else {
            let (code, msg) = self.send_command("PASV").await?;
            if code != 227 {
                return Err(FtpError::ServerError { code, message: msg });
            }
            let (_ip, p) = parse_pasv_addr(&msg).ok_or_else(|| {
                FtpError::Protocol(format!("could not parse PASV response: {msg}"))
            })?;
            p
        };

        (self.open_data)(port).await
    }

    async fn pwd(&mut self) -> Result<String, FtpError> {
        let (code, msg) = self.send_command("PWD").await?;
        if code != 257 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(parse_pwd_reply(&msg))
    }

    async fn cwd_only(&mut self, path: &str) -> Result<(), FtpError> {
        if path != "." && !path.is_empty() {
            let (code, msg) = self.send_command(&format!("CWD {path}")).await?;
            if code != 250 {
                return Err(FtpError::ServerError { code, message: msg });
            }
        }
        Ok(())
    }

    async fn open_transfer(&mut self, verb: &str, arg: Option<&str>) -> Result<BoxedStream, FtpError> {
        let data = self.open_passive_data().await?;
        let cmd = match arg {
            Some(a) => format!("{verb} {a}"),
            None => verb.to_string(),
        };
        let (code, msg) = self.send_command(&cmd).await?;
        if code != 150 && code != 125 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(data)
    }

    async fn finish_transfer(&mut self) -> Result<(), FtpError> {
        let (done_code, done_msg) = self.read_response().await?;
        if done_code != 226 && done_code != 250 {
            return Err(FtpError::ServerError {
                code: done_code,
                message: done_msg,
            });
        }
        Ok(())
    }

    async fn list_dir(&mut self, path: &str) -> Result<Vec<RemoteEntry>, FtpError> {
        const MAX_FTP_LIST_BYTES: u64 = 16 * 1024 * 1024;
        self.cwd_only(path).await?;
        let data = self.open_transfer("LIST", None).await?;
        let mut raw = Vec::new();
        let mut limited = data.take(MAX_FTP_LIST_BYTES + 1);
        tokio::time::timeout(self.timeout, limited.read_to_end(&mut raw))
            .await
            .map_err(|_| FtpError::Timeout)??;
        drop(limited);
        if (raw.len() as u64) > MAX_FTP_LIST_BYTES {
            return Err(FtpError::Protocol(
                "FTP directory listing exceeds 16 MiB safety limit".into(),
            ));
        }
        self.finish_transfer().await?;

        let listing = String::from_utf8_lossy(&raw);
        let mut entries: Vec<RemoteEntry> = listing
            .lines()
            .filter_map(parse_ftp_list_line)
            .collect();
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    async fn delete_dir(&mut self, path: &str) -> Result<(), FtpError> {
        let (code, msg) = self.send_command(&format!("RMD {path}")).await?;
        if code != 250 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(())
    }

    async fn delete_file(&mut self, path: &str) -> Result<(), FtpError> {
        let (code, msg) = self.send_command(&format!("DELE {path}")).await?;
        if code != 250 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(())
    }

    async fn query_size(&mut self, remote_path: &str) -> Result<Option<u64>, FtpError> {
        let (code, msg) = self.send_command(&format!("SIZE {remote_path}")).await?;
        match code {
            213 => Ok(msg
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())),
            202 | 500 | 501 | 502 | 504 | 550 => Ok(None),
            _ => Err(FtpError::ServerError { code, message: msg }),
        }
    }
}

fn normalize_absolute_posix(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn parent_absolute_posix(abs_path: &str) -> &str {
    let trimmed = abs_path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &trimmed[..idx],
    }
}

fn is_same_or_descendant(candidate: &str, ancestor: &str) -> bool {
    let cand = normalize_absolute_posix(candidate);
    let anc = normalize_absolute_posix(ancestor);
    if anc == "/" {
        return true;
    }
    cand == anc || cand.starts_with(&format!("{anc}/"))
}

fn normalize_relative_segments(path: &str) -> Result<Vec<String>, FtpError> {
    let mut parts: Vec<String> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(FtpError::InvalidParam(
                        "cannot traverse above starting directory when PWD is unavailable".into(),
                    ));
                }
            }
            s => parts.push(s.to_string()),
        }
    }
    if parts.is_empty() {
        return Err(FtpError::Protocol(
            "cannot recursively delete '.' when PWD is unavailable".into(),
        ));
    }
    Ok(parts)
}

async fn delete_dir_recursive_abs(
    inner: &mut FtpInner,
    root_path: &str,
    original_cwd: Option<&str>,
) -> Result<(), FtpError> {
    let normalized_orig = original_cwd.map(normalize_absolute_posix);
    let mut stack = vec![(root_path.to_string(), false)];
    while let Some((dir_path, expanded)) = stack.pop() {
        if expanded {
            let safe_cwd = normalized_orig
                .as_deref()
                .filter(|orig| !is_same_or_descendant(orig, &dir_path))
                .unwrap_or_else(|| parent_absolute_posix(&dir_path));
            let _ = inner.cwd_only(safe_cwd).await;
            inner.delete_dir(&dir_path).await?;
            continue;
        }
        stack.push((dir_path.clone(), true));
        let entries = inner.list_dir(&dir_path).await?;
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let child_path = join_remote_path(&dir_path, &entry.name);
            if entry.is_dir {
                stack.push((child_path, false));
            } else {
                inner.delete_file(&child_path).await?;
            }
        }
    }
    Ok(())
}

async fn delete_dir_recursive_relative(
    inner: &mut FtpInner,
    path: &str,
) -> Result<(), FtpError> {
    let mut segments = normalize_relative_segments(path)?;
    let target_name = segments.pop().expect("non-empty segments verified above");

    let mut depth = 0usize;
    let res = async {
        for seg in &segments {
            inner.cwd_only(seg).await?;
            depth += 1;
        }
        let mut stack = vec![(target_name, false)];
        while let Some((dir_name, expanded)) = stack.pop() {
            if expanded {
                inner.cwd_only("..").await?;
                depth = depth.saturating_sub(1);
                inner.delete_dir(&dir_name).await?;
                continue;
            }
            inner.cwd_only(&dir_name).await?;
            depth += 1;
            stack.push((dir_name, true));
            let entries = inner.list_dir(".").await?;
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                if entry.is_dir {
                    stack.push((entry.name, false));
                } else {
                    inner.delete_file(&entry.name).await?;
                }
            }
        }
        Ok(())
    }
    .await;

    for _ in 0..depth {
        let _ = inner.cwd_only("..").await;
    }
    res
}

pub struct FtpClient {
    inner: Mutex<FtpInner>,
}

impl FtpClient {
    pub async fn connect(params: FtpConnectParams) -> Result<Self, FtpError> {
        let host = params.host.trim();
        if host.is_empty() {
            return Err(FtpError::InvalidParam("host must not be empty".into()));
        }
        if params.port == 0 {
            return Err(FtpError::InvalidParam("port must be non-zero".into()));
        }
        let user = if params.username.trim().is_empty() {
            "anonymous".to_string()
        } else {
            params.username.trim().to_string()
        };
        let pass = if params.username.trim().is_empty() && params.password.is_empty() {
            "rustterm@local".to_string()
        } else {
            params.password.clone()
        };
        sanitize_ftp_arg("username", &user)?;
        sanitize_ftp_arg("password", &pass)?;

        let timeout = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
        let stream = tokio::time::timeout(timeout, TcpStream::connect((host, params.port)))
            .await
            .map_err(|_| FtpError::Timeout)?
            .map_err(|e| FtpError::ConnectFailed(e.to_string()))?;
        let peer_ip: IpAddr = stream
            .peer_addr()
            .map_err(|e| FtpError::ConnectFailed(e.to_string()))?
            .ip();
        let connector: DataConnector = Box::new(move |port: u16| {
            Box::pin(async move {
                let data_addr = SocketAddr::new(peer_ip, port);
                let ds = tokio::time::timeout(timeout, TcpStream::connect(data_addr))
                    .await
                    .map_err(|_| FtpError::Timeout)?
                    .map_err(|e| {
                        FtpError::ConnectFailed(format!("passive data connect {data_addr}: {e}"))
                    })?;
                Ok(Box::new(ds) as BoxedStream)
            })
        });
        Self::connect_over_transport(Box::new(stream), connector, &user, &pass, timeout).await
    }

    async fn connect_over_transport(
        control: BoxedStream,
        open_data: DataConnector,
        user: &str,
        pass: &str,
        timeout: Duration,
    ) -> Result<Self, FtpError> {
        let (rh, wh) = tokio::io::split(control);
        let mut inner = FtpInner {
            reader: BufReader::new(rh),
            writer: wh,
            open_data,
            timeout,
        };

        let (code, msg) = inner.read_response().await?;
        if code != 220 {
            return Err(FtpError::ServerError { code, message: msg });
        }

        let (code, msg) = inner.send_command(&format!("USER {user}")).await?;
        if code == 331 {
            let (pcode, pmsg) = inner.send_command(&format!("PASS {pass}")).await?;
            if pcode != 230 {
                return Err(FtpError::AuthFailed {
                    code: pcode,
                    message: pmsg,
                });
            }
        } else if code != 230 {
            return Err(FtpError::AuthFailed { code, message: msg });
        }

        // Best-effort binary mode for exact byte preservation
        let _ = inner.send_command("TYPE I").await;

        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    pub async fn pwd(&self) -> Result<String, FtpError> {
        let mut inner = self.inner.lock().await;
        inner.pwd().await
    }

    pub async fn cwd(&self, path: &str) -> Result<String, FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        inner.cwd_only(path).await?;
        match inner.pwd().await {
            Ok(p) => Ok(p),
            Err(_) => Ok(path.to_string()),
        }
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>, FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        inner.list_dir(path).await
    }

    pub async fn mkdir(&self, path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        let (code, msg) = inner.send_command(&format!("MKD {path}")).await?;
        if code != 257 && code != 250 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(())
    }

    pub async fn delete_dir(&self, path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        inner.delete_dir(path).await
    }

    /// Recursively deletes a remote directory and all its descendants bottom-up.
    pub async fn delete_dir_recursive(&self, path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        let original_cwd = inner.pwd().await.ok().map(|p| normalize_absolute_posix(&p));

        if !path.starts_with('/') && original_cwd.is_none() {
            return delete_dir_recursive_relative(&mut inner, path).await;
        }

        let root_path = if path.starts_with('/') {
            normalize_absolute_posix(path)
        } else {
            let base = original_cwd.as_deref().unwrap_or("/");
            normalize_absolute_posix(&format!("{}/{}", base.trim_end_matches('/'), path))
        };
        if root_path == "/" {
            return Err(FtpError::InvalidParam(
                "refusing to recursively delete root directory '/'".into(),
            ));
        }

        let res = delete_dir_recursive_abs(&mut inner, &root_path, original_cwd.as_deref()).await;
        let restore_target = match original_cwd.as_deref() {
            Some(orig) if res.is_err() || !is_same_or_descendant(orig, &root_path) => orig,
            _ => parent_absolute_posix(&root_path),
        };
        if inner.cwd_only(restore_target).await.is_err() {
            let _ = inner.cwd_only(parent_absolute_posix(&root_path)).await;
        }
        res
    }

    pub async fn delete_file(&self, path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        inner.delete_file(path).await
    }

    /// Queries the byte length of a remote file via RFC 3659 `SIZE`.
    pub async fn size(&self, remote_path: &str) -> Result<Option<u64>, FtpError> {
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("TYPE I").await;
        inner.query_size(remote_path).await
    }

    /// Changes remote file permissions via `SITE CHMOD`.
    pub async fn chmod(&self, remote_path: &str, mode: u32) -> Result<(), FtpError> {
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let octal = mode & 0o7777;
        let (code, msg) = inner
            .send_command(&format!("SITE CHMOD {octal:03o} {remote_path}"))
            .await?;
        if code != 200 && code != 250 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(())
    }

    pub async fn rename(&self, old_path: &str, new_path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("old_path", old_path)?;
        sanitize_ftp_arg("new_path", new_path)?;
        let mut inner = self.inner.lock().await;
        let (code, msg) = inner.send_command(&format!("RNFR {old_path}")).await?;
        if code != 350 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        let (code2, msg2) = inner.send_command(&format!("RNTO {new_path}")).await?;
        if code2 != 250 {
            return Err(FtpError::ServerError {
                code: code2,
                message: msg2,
            });
        }
        Ok(())
    }

    pub async fn read_text(&self, remote_path: &str) -> Result<String, FtpError> {
        const MAX_TEXT_READ_BYTES: u64 = 8 * 1024 * 1024;
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("TYPE I").await;
        let data = inner.open_transfer("RETR", Some(remote_path)).await?;
        let mut raw = Vec::new();
        let mut limited = data.take(MAX_TEXT_READ_BYTES + 1);
        tokio::time::timeout(inner.timeout, limited.read_to_end(&mut raw))
            .await
            .map_err(|_| FtpError::Timeout)??;
        drop(limited);
        if (raw.len() as u64) > MAX_TEXT_READ_BYTES {
            return Err(FtpError::Protocol(
                "remote file exceeds 8 MiB quick-edit safety limit".into(),
            ));
        }
        inner.finish_transfer().await?;
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }

    pub async fn write_text(&self, remote_path: &str, content: &str) -> Result<(), FtpError> {
        self.upload_bytes(remote_path, content.as_bytes()).await?;
        Ok(())
    }

    /// Uploads raw bytes directly to a remote file in binary (`TYPE I`) mode.
    pub async fn upload_bytes(&self, remote_path: &str, data: &[u8]) -> Result<u64, FtpError> {
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("TYPE I").await;
        let mut data_conn = inner.open_transfer("STOR", Some(remote_path)).await?;
        for chunk in data.chunks(CHUNK_SIZE) {
            tokio::time::timeout(inner.timeout, data_conn.write_all(chunk))
                .await
                .map_err(|_| FtpError::Timeout)??;
        }
        let _ = data_conn.shutdown().await;
        drop(data_conn);
        inner.finish_transfer().await?;
        Ok(data.len() as u64)
    }

    /// Streams a local file to a remote FTP path in 64KB binary chunks with cancellation & progress.
    pub async fn upload_file<F>(
        &self,
        transfer_id: &str,
        local_path: &Path,
        remote_path: &str,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<u64, FtpError>
    where
        F: FnMut(TransferProgress),
    {
        sanitize_ftp_arg("remote_path", remote_path)?;
        if cancel.load(Ordering::Relaxed) {
            return Err(FtpError::Cancelled);
        }
        let mut src = tokio::fs::File::open(local_path).await?;
        let total_bytes = src.metadata().await?.len();
        let filename = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| remote_path.to_string());

        let mut inner = self.inner.lock().await;
        if cancel.load(Ordering::Relaxed) {
            return Err(FtpError::Cancelled);
        }
        let _ = inner.send_command("TYPE I").await;
        let mut data_conn = inner.open_transfer("STOR", Some(remote_path)).await?;

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = data_conn.shutdown().await;
                drop(data_conn);
                let _ = inner.read_response().await;
                return Err(FtpError::Cancelled);
            }
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            tokio::time::timeout(inner.timeout, data_conn.write_all(&buf[..n]))
                .await
                .map_err(|_| FtpError::Timeout)??;
            transferred += n as u64;
            on_progress(TransferProgress {
                transfer_id: transfer_id.to_string(),
                filename: filename.clone(),
                bytes_transferred: transferred,
                total_bytes,
                done: false,
            });
        }
        let _ = data_conn.shutdown().await;
        drop(data_conn);
        inner.finish_transfer().await?;
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            filename,
            bytes_transferred: transferred,
            total_bytes,
            done: true,
        });
        Ok(transferred)
    }

    /// Streams a remote FTP file to `local_path` in binary mode, cleaning up partial files on cancel.
    pub async fn download_file<F>(
        &self,
        transfer_id: &str,
        remote_path: &str,
        local_path: &Path,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<u64, FtpError>
    where
        F: FnMut(TransferProgress),
    {
        sanitize_ftp_arg("remote_path", remote_path)?;
        if cancel.load(Ordering::Relaxed) {
            return Err(FtpError::Cancelled);
        }
        let mut inner = self.inner.lock().await;
        if cancel.load(Ordering::Relaxed) {
            return Err(FtpError::Cancelled);
        }
        let _ = inner.send_command("TYPE I").await;
        let queried_total = match inner.query_size(remote_path).await {
            Ok(Some(size)) => size,
            Ok(None) | Err(FtpError::ServerError { .. }) => 0,
            Err(e) => return Err(e),
        };
        let mut data_conn = inner.open_transfer("RETR", Some(remote_path)).await?;

        let mut dst = match tokio::fs::File::create(local_path).await {
            Ok(f) => f,
            Err(e) => {
                drop(data_conn);
                let _ = inner.read_response().await;
                return Err(FtpError::Io(e));
            }
        };

        let filename = remote_path
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(remote_path)
            .to_string();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                drop(dst);
                let _ = tokio::fs::remove_file(local_path).await;
                drop(data_conn);
                let _ = inner.read_response().await;
                return Err(FtpError::Cancelled);
            }
            let n = tokio::time::timeout(inner.timeout, data_conn.read(&mut buf))
                .await
                .map_err(|_| FtpError::Timeout)??;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
            transferred += n as u64;
            on_progress(TransferProgress {
                transfer_id: transfer_id.to_string(),
                filename: filename.clone(),
                bytes_transferred: transferred,
                total_bytes: queried_total,
                done: false,
            });
        }
        dst.flush().await?;
        drop(dst);
        drop(data_conn);
        inner.finish_transfer().await?;
        let total_bytes = if queried_total == 0 {
            transferred
        } else {
            queried_total
        };
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            filename,
            bytes_transferred: transferred,
            total_bytes,
            done: true,
        });
        Ok(transferred)
    }

    pub async fn raw_command(&self, command: &str) -> Result<(u16, String), FtpError> {
        let mut inner = self.inner.lock().await;
        inner.send_command(command.trim()).await
    }

    pub async fn quit(&self) {
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("QUIT").await;
    }
}

/// Parses RFC 2428 `229 Entering Extended Passive Mode (|||12345|)`.
pub fn parse_epsv_port(msg: &str) -> Option<u16> {
    let start = msg.find('(')?;
    let end = msg[start + 1..].find(')')?;
    let inside = &msg[start + 1..start + 1 + end];
    let delim = inside.chars().next()?;
    let parts: Vec<&str> = inside.split(delim).collect();
    // Standard format: "" | "" | "" | "<port>" | ""
    if parts.len() < 4 {
        return None;
    }
    parts[3].parse::<u16>().ok().filter(|&p| p > 0)
}

/// Parses RFC 959 `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)`.
pub fn parse_pasv_addr(msg: &str) -> Option<(String, u16)> {
    let start = msg.find('(')?;
    let end = msg[start + 1..].find(')')?;
    let nums: Vec<u8> = msg[start + 1..start + 1 + end]
        .split(',')
        .map(|s| s.trim().parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if nums.len() != 6 {
        return None;
    }
    let ip = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
    let port = (u16::from(nums[4]) << 8) | u16::from(nums[5]);
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

/// Extracts quoted path from `257 "/pub/configs" is the current directory`.
pub fn parse_pwd_reply(msg: &str) -> String {
    if let Some(start) = msg.find('"') {
        let rest = &msg[start + 1..];
        let mut out = String::new();
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    out.push('"');
                } else {
                    break;
                }
            } else {
                out.push(ch);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    msg.split_whitespace().next().unwrap_or("/").to_string()
}

/// Parses a Unix permission string (e.g. `drwxr-xr-x` or `rwxr-xr-x`) into POSIX mode bits.
pub fn parse_unix_mode(perms: &str, is_dir: bool) -> u32 {
    let fallback = if is_dir { 0o040755 } else { 0o100644 };
    let bytes = perms.as_bytes();
    let perm_bytes = if (bytes.len() == 10
        || (bytes.len() == 11 && matches!(bytes[10], b'@' | b'+' | b'.')))
        && matches!(bytes[0], b'd' | b'-' | b'l' | b'c' | b'b' | b'p' | b's')
    {
        &bytes[1..10]
    } else if bytes.len() == 9 {
        bytes
    } else {
        return fallback;
    };

    let parse_triad =
        |triad: &[u8], shift: u32, special_char: (u8, u8), special_bit: u32| -> Option<u32> {
            let r = match triad[0] {
                b'r' => 0o4,
                b'-' => 0,
                _ => return None,
            };
            let w = match triad[1] {
                b'w' => 0o2,
                b'-' => 0,
                _ => return None,
            };
            let (x, special) = match triad[2] {
                b'x' => (0o1, 0),
                b'-' => (0, 0),
                c if c == special_char.0 => (0o1, special_bit),
                c if c == special_char.1 => (0, special_bit),
                _ => return None,
            };
            Some(((r | w | x) << shift) | special)
        };

    let Some(owner) = parse_triad(&perm_bytes[0..3], 6, (b's', b'S'), 0o4000) else {
        return fallback;
    };
    let Some(group) = parse_triad(&perm_bytes[3..6], 3, (b's', b'S'), 0o2000) else {
        return fallback;
    };
    let Some(other) = parse_triad(&perm_bytes[6..9], 0, (b't', b'T'), 0o1000) else {
        return fallback;
    };
    let file_type = if is_dir { 0o040000 } else { 0o100000 };
    file_type | owner | group | other
}

/// Parses a single Unix (`ls -l`) or Windows/DOS FTP `LIST` line into `RemoteEntry`.
pub fn parse_ftp_list_line(line: &str) -> Option<RemoteEntry> {
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
    if trimmed.is_empty() || trimmed.starts_with("total ") {
        return None;
    }

    // 1. Unix `ls -l` style: `drwxr-xr-x 2 user group 4096 Jan 01 12:00 My Folder`
    let first_byte = trimmed.as_bytes()[0];
    if trimmed.len() >= 10
        && matches!(first_byte, b'd' | b'-' | b'l' | b'c' | b'b' | b'p' | b's')
        && trimmed.as_bytes()[1..10]
            .iter()
            .all(|&b| matches!(b, b'r' | b'w' | b'x' | b'-' | b's' | b'S' | b't' | b'T'))
    {
        let mut iter = trimmed.split_whitespace();
        let perms = iter.next()?.to_string();
        let _links = iter.next()?;
        let _owner = iter.next()?;
        let _group = iter.next()?;
        let size_str = iter.next()?;
        let _month = iter.next()?;
        let _day = iter.next()?;
        let time_or_year = iter.next()?;
        // Preserve spaces inside filename by slicing after the 8th whitespace-delimited token
        let token_ptr = time_or_year.as_ptr() as usize - trimmed.as_ptr() as usize;
        let name_raw = trimmed[token_ptr + time_or_year.len()..].trim_start();
        let name = if first_byte == b'l' {
            name_raw.split(" -> ").next().unwrap_or(name_raw).to_string()
        } else {
            name_raw.to_string()
        };
        if name.is_empty() || name == "." || name == ".." {
            return None;
        }
        let is_dir = first_byte == b'd';
        let size = size_str.parse::<u64>().unwrap_or(0);
        let mode = parse_unix_mode(&perms, is_dir);
        return Some(RemoteEntry {
            name,
            is_dir,
            size,
            permissions: perms,
            mode,
        });
    }

    // 2. Windows / IIS DOS style: `01-15-26  03:20PM       <DIR>          configs`
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() >= 4 && tokens[0].contains('-') && tokens[1].contains(':') {
        let is_dir = tokens[2].eq_ignore_ascii_case("<DIR>");
        let size = if is_dir {
            0
        } else {
            tokens[2].parse::<u64>().unwrap_or(0)
        };
        let third_ptr = tokens[2].as_ptr() as usize - trimmed.as_ptr() as usize;
        let name = trimmed[third_ptr + tokens[2].len()..].trim_start().to_string();
        if name.is_empty() || name == "." || name == ".." {
            return None;
        }
        return Some(RemoteEntry {
            name,
            is_dir,
            size,
            permissions: if is_dir {
                "drwxr-xr-x".into()
            } else {
                "-rw-r--r--".into()
            },
            mode: if is_dir { 0o040755 } else { 0o100644 },
        });
    }

    // 3. Plain filename fallback (e.g. NLST or minimal embedded server)
    if trimmed == "." || trimmed == ".." {
        return None;
    }
    Some(RemoteEntry {
        name: trimmed.to_string(),
        is_dir: false,
        size: 0,
        permissions: "-rw-r--r--".into(),
        mode: 0o100644,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[test]
    fn parses_epsv_pasv_pwd_and_unix_dos_listings() {
        assert_eq!(parse_epsv_port("Entering Extended Passive Mode (|||54321|)"), Some(54321));
        assert_eq!(
            parse_pasv_addr("Entering Passive Mode (192,168,1,50,195,80)"),
            Some(("192.168.1.50".into(), 195 * 256 + 80))
        );
        assert_eq!(parse_pwd_reply("\"/var/ftp/pub\" is current dir"), "/var/ftp/pub");

        let dir_entry = parse_ftp_list_line("drwxr-xr-x 2 root root 4096 Dec 04 10:00 Cisco Configs").unwrap();
        assert!(dir_entry.is_dir);
        assert_eq!(dir_entry.name, "Cisco Configs");

        let file_entry = parse_ftp_list_line("-rw-r--r-- 1 admin admin 2048 Dec 04 10:05 startup.cfg").unwrap();
        assert!(!file_entry.is_dir);
        assert_eq!(file_entry.size, 2048);
        assert_eq!(file_entry.name, "startup.cfg");

        let dos_dir = parse_ftp_list_line("12-04-26  04:15PM       <DIR>          Firmware Images").unwrap();
        assert!(dos_dir.is_dir);
        assert_eq!(dos_dir.name, "Firmware Images");
    }

    #[tokio::test]
    async fn ftp_client_end_to_end_crud_over_duplex_stream() {
        let (client_ctrl, server_ctrl) = tokio::io::duplex(8192);
        let data_table: Arc<std::sync::Mutex<HashMap<u16, tokio::io::DuplexStream>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let server_data_table = Arc::clone(&data_table);

        let server = tokio::spawn(async move {
            let (rh, mut wh) = tokio::io::split(server_ctrl);
            let mut reader = BufReader::new(rh);
            let mut files: HashMap<String, String> = HashMap::new();
            let mut dirs: Vec<String> = vec!["backup".into()];
            let mut cwd = "/".to_string();
            let mut rename_from: Option<String> = None;
            let mut next_port: u16 = 41000;
            let mut pending_server_data: Option<tokio::io::DuplexStream> = None;

            wh.write_all(b"220-Welcome to Duplex FTP\r\n220 Ready\r\n")
                .await
                .unwrap();

            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let cmd_line = line.trim();
                let mut parts = cmd_line.splitn(2, ' ');
                let verb = parts.next().unwrap_or("").to_uppercase();
                let arg = parts.next().unwrap_or("").trim().to_string();

                match verb.as_str() {
                    "USER" => wh.write_all(b"331 Password required\r\n").await.unwrap(),
                    "PASS" => {
                        if arg == "secret123" {
                            wh.write_all(b"230 Login OK\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"530 Invalid credentials\r\n").await.unwrap();
                        }
                    }
                    "TYPE" => wh.write_all(b"200 Type set\r\n").await.unwrap(),
                    "PWD" => {
                        let r = format!("257 \"{cwd}\" is current directory\r\n");
                        wh.write_all(r.as_bytes()).await.unwrap();
                    }
                    "CWD" => {
                        cwd = if arg.starts_with('/') { arg } else { format!("/{arg}") };
                        wh.write_all(b"250 CWD successful\r\n").await.unwrap();
                    }
                    "EPSV" => {
                        let dp = next_port;
                        next_port += 1;
                        let (c_data, s_data) = tokio::io::duplex(8192);
                        server_data_table.lock().unwrap().insert(dp, c_data);
                        pending_server_data = Some(s_data);
                        let r = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        wh.write_all(r.as_bytes()).await.unwrap();
                    }
                    "LIST" => {
                        let mut ds = pending_server_data.take().unwrap();
                        wh.write_all(b"150 Opening data connection\r\n").await.unwrap();
                        let mut body = String::new();
                        for d in &dirs {
                            body.push_str(&format!(
                                "drwxr-xr-x 2 root root 4096 Dec 04 12:00 {d}\r\n"
                            ));
                        }
                        for (k, v) in &files {
                            body.push_str(&format!(
                                "-rw-r--r-- 1 root root {} Dec 04 12:00 {k}\r\n",
                                v.len()
                            ));
                        }
                        ds.write_all(body.as_bytes()).await.unwrap();
                        ds.shutdown().await.unwrap();
                        drop(ds);
                        wh.write_all(b"226 Transfer complete\r\n").await.unwrap();
                    }
                    "MKD" => {
                        dirs.push(arg.trim_start_matches('/').to_string());
                        wh.write_all(b"257 Directory created\r\n").await.unwrap();
                    }
                    "RMD" => {
                        let name = arg.trim_start_matches('/');
                        dirs.retain(|d| d != name);
                        wh.write_all(b"250 Directory removed\r\n").await.unwrap();
                    }
                    "STOR" => {
                        let mut ds = pending_server_data.take().unwrap();
                        wh.write_all(b"150 Ready to receive\r\n").await.unwrap();
                        let mut buf = String::new();
                        ds.read_to_string(&mut buf).await.unwrap();
                        files.insert(arg.trim_start_matches('/').to_string(), buf);
                        wh.write_all(b"226 Upload complete\r\n").await.unwrap();
                    }
                    "RETR" => {
                        let mut ds = pending_server_data.take().unwrap();
                        let key = arg.trim_start_matches('/');
                        if let Some(val) = files.get(key) {
                            wh.write_all(b"150 Sending file\r\n").await.unwrap();
                            ds.write_all(val.as_bytes()).await.unwrap();
                            ds.shutdown().await.unwrap();
                            drop(ds);
                            wh.write_all(b"226 Download complete\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"550 Not found\r\n").await.unwrap();
                        }
                    }
                    "RNFR" => {
                        rename_from = Some(arg.trim_start_matches('/').to_string());
                        wh.write_all(b"350 Ready for destination\r\n").await.unwrap();
                    }
                    "RNTO" => {
                        if let Some(old) = rename_from.take() {
                            if let Some(val) = files.remove(&old) {
                                files.insert(arg.trim_start_matches('/').to_string(), val);
                            }
                        }
                        wh.write_all(b"250 Rename successful\r\n").await.unwrap();
                    }
                    "DELE" => {
                        files.remove(arg.trim_start_matches('/'));
                        wh.write_all(b"250 Deleted\r\n").await.unwrap();
                    }
                    "SYST" => wh.write_all(b"215 UNIX Type: L8\r\n").await.unwrap(),
                    "QUIT" => {
                        wh.write_all(b"221 Goodbye\r\n").await.unwrap();
                        break;
                    }
                    _ => wh.write_all(b"502 Not implemented\r\n").await.unwrap(),
                }
            }
        });

        let client_data_table = Arc::clone(&data_table);
        let connector: DataConnector = Box::new(move |port: u16| {
            let tbl = Arc::clone(&client_data_table);
            Box::pin(async move {
                let ds = tbl
                    .lock()
                    .unwrap()
                    .remove(&port)
                    .ok_or_else(|| FtpError::ConnectFailed(format!("missing duplex port {port}")))?;
                Ok(Box::new(ds) as BoxedStream)
            })
        });

        let client = FtpClient::connect_over_transport(
            Box::new(client_ctrl),
            connector,
            "admin",
            "secret123",
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        assert_eq!(client.pwd().await.unwrap(), "/");
        client.mkdir("configs").await.unwrap();
        client.write_text("router.cfg", "hostname R1\n").await.unwrap();
        assert_eq!(client.read_text("router.cfg").await.unwrap(), "hostname R1\n");

        let entries = client.list_dir("/").await.unwrap();
        assert!(entries.iter().any(|e| e.name == "configs" && e.is_dir));
        assert!(entries.iter().any(|e| e.name == "router.cfg" && !e.is_dir));

        client.rename("router.cfg", "router-v2.cfg").await.unwrap();
        assert_eq!(client.read_text("router-v2.cfg").await.unwrap(), "hostname R1\n");

        let (code, syst) = client.raw_command("SYST").await.unwrap();
        assert_eq!(code, 215);
        assert!(syst.contains("UNIX"));

        client.delete_file("router-v2.cfg").await.unwrap();
        client.delete_dir("configs").await.unwrap();
        client.quit().await;

        server.await.unwrap();
    }

    #[derive(Default)]
    struct MockFtpBehavior {
        disable_pwd: bool,
        size_status_override: Option<u16>,
        locked_files: std::collections::BTreeSet<String>,
    }

    async fn spawn_mock_ftp(
        behavior: MockFtpBehavior,
    ) -> (
        FtpClient,
        Arc<std::sync::Mutex<Vec<(String, String)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::collections::BTreeSet;

        let (client_ctrl, server_ctrl) = tokio::io::duplex(8192);
        let data_table: Arc<std::sync::Mutex<HashMap<u16, tokio::io::DuplexStream>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let server_data_table = Arc::clone(&data_table);
        let chmod_log: Arc<std::sync::Mutex<Vec<(String, String)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_chmod_log = Arc::clone(&chmod_log);

        let server = tokio::spawn(async move {
            let (rh, mut wh) = tokio::io::split(server_ctrl);
            let mut reader = BufReader::new(rh);
            let mut files: HashMap<String, Vec<u8>> = HashMap::new();
            let mut dirs: BTreeSet<String> = BTreeSet::from(["/".to_string()]);
            let mut cwd = "/".to_string();
            let mut next_port: u16 = 42000;
            let mut pending_server_data: Option<tokio::io::DuplexStream> = None;

            let resolve_cwd = |cwd: &str, arg: &str| -> String {
                let raw = if arg.starts_with('/') {
                    arg.to_string()
                } else {
                    format!("{}/{}", cwd.trim_end_matches('/'), arg)
                };
                let mut parts: Vec<&str> = Vec::new();
                for seg in raw.split('/') {
                    match seg {
                        "" | "." => {}
                        ".." => {
                            parts.pop();
                        }
                        s => parts.push(s),
                    }
                }
                if parts.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", parts.join("/"))
                }
            };

            let resolve_entry = |cwd: &str, arg: &str| -> String {
                let raw = if arg.starts_with('/') {
                    arg.to_string()
                } else {
                    format!("{}/{}", cwd.trim_end_matches('/'), arg)
                };
                let parts: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
                if parts.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", parts.join("/"))
                }
            };

            wh.write_all(b"220 Ready\r\n").await.unwrap();

            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let cmd_line = line.trim_end_matches(&['\r', '\n'][..]);
                let mut parts = cmd_line.splitn(2, ' ');
                let verb = parts.next().unwrap_or("").to_uppercase();
                let arg = parts.next().unwrap_or("").to_string();

                match verb.as_str() {
                    "USER" => wh.write_all(b"331 Password required\r\n").await.unwrap(),
                    "PASS" => wh.write_all(b"230 Login OK\r\n").await.unwrap(),
                    "TYPE" => wh.write_all(b"200 Type set\r\n").await.unwrap(),
                    "PWD" => {
                        if behavior.disable_pwd {
                            wh.write_all(b"502 Command not implemented\r\n")
                                .await
                                .unwrap();
                        } else {
                            let r = format!("257 \"{cwd}\" is current directory\r\n");
                            wh.write_all(r.as_bytes()).await.unwrap();
                        }
                    }
                    "CWD" => {
                        let target = resolve_cwd(&cwd, arg.trim());
                        if dirs.contains(&target) {
                            cwd = target;
                            wh.write_all(b"250 CWD successful\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"550 Directory not found\r\n").await.unwrap();
                        }
                    }
                    "EPSV" => {
                        let dp = next_port;
                        next_port += 1;
                        let (c_data, s_data) = tokio::io::duplex(8192);
                        server_data_table.lock().unwrap().insert(dp, c_data);
                        pending_server_data = Some(s_data);
                        let r = format!("229 Entering Extended Passive Mode (|||{dp}|)\r\n");
                        wh.write_all(r.as_bytes()).await.unwrap();
                    }
                    "LIST" => {
                        let mut ds = pending_server_data.take().unwrap();
                        wh.write_all(b"150 Opening data connection\r\n").await.unwrap();
                        let prefix = if cwd == "/" {
                            "/".to_string()
                        } else {
                            format!("{cwd}/")
                        };
                        let mut body = String::from(
                            "drwxr-xr-x 2 root root 4096 Dec 04 12:00 .\r\n\
                             drwxr-xr-x 2 root root 4096 Dec 04 12:00 ..\r\n",
                        );
                        for d in &dirs {
                            if let Some(rest) = d.strip_prefix(&prefix) {
                                if !rest.is_empty() && !rest.contains('/') {
                                    body.push_str(&format!(
                                        "drwxr-xr-x 2 root root 4096 Dec 04 12:00 {rest}\r\n"
                                    ));
                                }
                            }
                        }
                        for (k, v) in &files {
                            if let Some(rest) = k.strip_prefix(&prefix) {
                                if !rest.is_empty() && !rest.contains('/') {
                                    body.push_str(&format!(
                                        "-rw-r--r-- 1 root root {} Dec 04 12:00 {rest}\r\n",
                                        v.len()
                                    ));
                                }
                            }
                        }
                        ds.write_all(body.as_bytes()).await.unwrap();
                        ds.shutdown().await.unwrap();
                        drop(ds);
                        wh.write_all(b"226 Transfer complete\r\n").await.unwrap();
                    }
                    "MKD" => {
                        let target = resolve_entry(&cwd, arg.trim());
                        dirs.insert(target);
                        wh.write_all(b"257 Directory created\r\n").await.unwrap();
                    }
                    "RMD" => {
                        let target = resolve_entry(&cwd, arg.trim());
                        let prefix = format!("{}/", target.trim_end_matches('/'));
                        let has_children = dirs.iter().any(|d| d.starts_with(&prefix))
                            || files.keys().any(|f| f.starts_with(&prefix));
                        if target == cwd || has_children {
                            wh.write_all(b"550 Directory not empty or busy\r\n")
                                .await
                                .unwrap();
                        } else if dirs.remove(&target) {
                            wh.write_all(b"250 Directory removed\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"550 Directory not found\r\n").await.unwrap();
                        }
                    }
                    "DELE" => {
                        let target = resolve_entry(&cwd, arg.trim());
                        if behavior.locked_files.contains(&target) {
                            wh.write_all(b"550 Permission denied\r\n").await.unwrap();
                        } else if files.remove(&target).is_some() {
                            wh.write_all(b"250 Deleted\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"550 File not found\r\n").await.unwrap();
                        }
                    }
                    "SIZE" => {
                        if let Some(code) = behavior.size_status_override {
                            let r = format!("{code} SIZE unsupported\r\n");
                            wh.write_all(r.as_bytes()).await.unwrap();
                        } else {
                            let target = resolve_entry(&cwd, arg.trim());
                            if let Some(val) = files.get(&target) {
                                let r = format!("213 {}\r\n", val.len());
                                wh.write_all(r.as_bytes()).await.unwrap();
                            } else {
                                wh.write_all(b"550 Not found\r\n").await.unwrap();
                            }
                        }
                    }
                    "SITE" => {
                        let mut site_parts = arg.splitn(3, ' ');
                        let sub = site_parts.next().unwrap_or("").to_uppercase();
                        let mode_str = site_parts.next().unwrap_or("");
                        let path_arg = site_parts.next().unwrap_or("");
                        if sub == "CHMOD" && !mode_str.is_empty() && !path_arg.is_empty() {
                            server_chmod_log
                                .lock()
                                .unwrap()
                                .push((mode_str.to_string(), path_arg.to_string()));
                            wh.write_all(b"200 SITE CHMOD ok\r\n").await.unwrap();
                        } else {
                            wh.write_all(b"500 Syntax error\r\n").await.unwrap();
                        }
                    }
                    "STOR" => {
                        let mut ds = pending_server_data.take().unwrap();
                        let target = resolve_entry(&cwd, arg.trim());
                        wh.write_all(b"150 Ready to receive\r\n").await.unwrap();
                        let mut buf = Vec::new();
                        ds.read_to_end(&mut buf).await.unwrap();
                        files.insert(target, buf);
                        wh.write_all(b"226 Upload complete\r\n").await.unwrap();
                    }
                    "RETR" => {
                        let mut ds = pending_server_data.take().unwrap();
                        let target = resolve_entry(&cwd, arg.trim());
                        if let Some(val) = files.get(&target) {
                            wh.write_all(b"150 Sending file\r\n").await.unwrap();
                            let write_res = ds.write_all(val).await;
                            let _ = ds.shutdown().await;
                            drop(ds);
                            if write_res.is_ok() {
                                wh.write_all(b"226 Download complete\r\n").await.unwrap();
                            } else {
                                wh.write_all(b"426 Transfer aborted\r\n").await.unwrap();
                            }
                        } else {
                            drop(ds);
                            wh.write_all(b"550 Not found\r\n").await.unwrap();
                        }
                    }
                    "QUIT" => {
                        wh.write_all(b"221 Goodbye\r\n").await.unwrap();
                        break;
                    }
                    _ => wh.write_all(b"502 Not implemented\r\n").await.unwrap(),
                }
            }
        });

        let client_data_table = Arc::clone(&data_table);
        let connector: DataConnector = Box::new(move |port: u16| {
            let tbl = Arc::clone(&client_data_table);
            Box::pin(async move {
                let ds = tbl
                    .lock()
                    .unwrap()
                    .remove(&port)
                    .ok_or_else(|| FtpError::ConnectFailed(format!("missing duplex port {port}")))?;
                Ok(Box::new(ds) as BoxedStream)
            })
        });

        let client = FtpClient::connect_over_transport(
            Box::new(client_ctrl),
            connector,
            "admin",
            "secret123",
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        (client, chmod_log, server)
    }

    #[tokio::test]
    async fn ftp_streams_binary_multichunk_and_zero_byte_files_cancels_and_deletes_recursively() {
        let (client, chmod_log, server) = spawn_mock_ftp(MockFtpBehavior::default()).await;

        let tmp = tempfile::tempdir().unwrap();

        // 1. 140KB binary payload with 0x00, 0xFF, \r\n round-trips bit-for-bit
        let payload: Vec<u8> = (0..(140 * 1024))
            .map(|i| match i % 5 {
                0 => 0x00,
                1 => 0xFF,
                2 => b'\r',
                3 => b'\n',
                _ => (i % 251) as u8,
            })
            .collect();
        let src_bin = tmp.path().join("firmware 140k.bin");
        std::fs::write(&src_bin, &payload).unwrap();

        let mut up_events = Vec::new();
        let uploaded = client
            .upload_file(
                "up-140k",
                &src_bin,
                "/firmware 140k.bin",
                Arc::new(AtomicBool::new(false)),
                |p| up_events.push(p),
            )
            .await
            .unwrap();
        assert_eq!(uploaded, payload.len() as u64);
        assert!(up_events.len() >= 3);
        assert!(up_events.last().unwrap().done);
        assert_eq!(up_events.last().unwrap().bytes_transferred, payload.len() as u64);
        assert_eq!(
            client.size("/firmware 140k.bin").await.unwrap(),
            Some(payload.len() as u64)
        );

        let dst_bin = tmp.path().join("downloaded 140k.bin");
        let mut dl_events = Vec::new();
        let downloaded = client
            .download_file(
                "dl-140k",
                "/firmware 140k.bin",
                &dst_bin,
                Arc::new(AtomicBool::new(false)),
                |p| dl_events.push(p),
            )
            .await
            .unwrap();
        assert_eq!(downloaded, payload.len() as u64);
        assert!(dl_events.last().unwrap().done);
        assert_eq!(dl_events.last().unwrap().total_bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&dst_bin).unwrap(), payload);

        // 2. 0-byte file succeeds with total_bytes == 0 and done == true
        let empty_src = tmp.path().join("zero.bin");
        std::fs::write(&empty_src, b"").unwrap();
        let mut zero_up = Vec::new();
        let z_up = client
            .upload_file(
                "up-zero",
                &empty_src,
                "/zero.bin",
                Arc::new(AtomicBool::new(false)),
                |p| zero_up.push(p),
            )
            .await
            .unwrap();
        assert_eq!(z_up, 0);
        assert_eq!(zero_up.len(), 1);
        assert_eq!(zero_up[0].total_bytes, 0);
        assert_eq!(zero_up[0].bytes_transferred, 0);
        assert!(zero_up[0].done);

        let empty_dst = tmp.path().join("zero_dl.bin");
        let mut zero_dl = Vec::new();
        let z_dl = client
            .download_file(
                "dl-zero",
                "/zero.bin",
                &empty_dst,
                Arc::new(AtomicBool::new(false)),
                |p| zero_dl.push(p),
            )
            .await
            .unwrap();
        assert_eq!(z_dl, 0);
        assert_eq!(zero_dl.len(), 1);
        assert_eq!(zero_dl[0].total_bytes, 0);
        assert!(zero_dl[0].done);
        assert_eq!(std::fs::read(&empty_dst).unwrap(), b"");

        // 3. Pre-cancelled and mid-transfer cancel leave no partial local file
        let pre_cancel_dst = tmp.path().join("pre_cancel.bin");
        let pre_res = client
            .download_file(
                "dl-pre-cancel",
                "/firmware 140k.bin",
                &pre_cancel_dst,
                Arc::new(AtomicBool::new(true)),
                |_| {},
            )
            .await;
        assert!(matches!(pre_res, Err(FtpError::Cancelled)));
        assert!(!pre_cancel_dst.exists());

        let mid_cancel_dst = tmp.path().join("mid_cancel.bin");
        let mid_cancel = Arc::new(AtomicBool::new(false));
        let mid_flag = Arc::clone(&mid_cancel);
        let mid_res = client
            .download_file(
                "dl-mid-cancel",
                "/firmware 140k.bin",
                &mid_cancel_dst,
                mid_cancel,
                move |_| {
                    mid_flag.store(true, Ordering::Relaxed);
                },
            )
            .await;
        assert!(matches!(mid_res, Err(FtpError::Cancelled)));
        assert!(!mid_cancel_dst.exists());

        let mid_up_cancel = Arc::new(AtomicBool::new(false));
        let mid_up_flag = Arc::clone(&mid_up_cancel);
        let mid_up_res = client
            .upload_file(
                "up-mid-cancel",
                &src_bin,
                "/aborted_up.bin",
                mid_up_cancel,
                move |_| {
                    mid_up_flag.store(true, Ordering::Relaxed);
                },
            )
            .await;
        assert!(matches!(mid_up_res, Err(FtpError::Cancelled)));

        // 4. delete_dir_recursive removes child files & nested dirs before parent RMD (absolute & relative)
        client.mkdir("/tree").await.unwrap();
        client.mkdir("/tree/sub").await.unwrap();
        assert_eq!(
            client.upload_bytes("/tree/root.bin", b"abc").await.unwrap(),
            3
        );
        assert_eq!(
            client
                .upload_bytes("/tree/sub/nested.bin", b"xyz")
                .await
                .unwrap(),
            3
        );
        client.delete_dir_recursive("/tree").await.unwrap();
        let root_entries = client.list_dir("/").await.unwrap();
        assert!(!root_entries.iter().any(|e| e.name == "tree"));

        client.mkdir("/work").await.unwrap();
        client.cwd("/work").await.unwrap();
        client.mkdir("rel_tree").await.unwrap();
        client.mkdir("rel_tree/inner").await.unwrap();
        client
            .upload_bytes("rel_tree/inner/data.bin", b"123")
            .await
            .unwrap();
        client.delete_dir_recursive("rel_tree").await.unwrap();
        assert_eq!(client.pwd().await.unwrap(), "/work");
        let work_entries = client.list_dir("/work").await.unwrap();
        assert!(!work_entries.iter().any(|e| e.name == "rel_tree"));

        // 5. chmod sends `SITE CHMOD 755 <path>` and rejects CR/LF/NUL injection across methods
        client.chmod("/firmware 140k.bin", 0o755).await.unwrap();
        assert_eq!(
            chmod_log.lock().unwrap().as_slice(),
            &[("755".to_string(), "/firmware 140k.bin".to_string())]
        );
        assert!(matches!(
            client.chmod("/bad\r\nSITE HACK", 0o755).await,
            Err(FtpError::InvalidParam(_))
        ));
        assert!(matches!(
            client.chmod("/bad\0file", 0o755).await,
            Err(FtpError::InvalidParam(_))
        ));
        assert!(matches!(
            client.size("/bad\nfile").await,
            Err(FtpError::InvalidParam(_))
        ));
        assert!(matches!(
            client.upload_bytes("/bad\rfile", b"x").await,
            Err(FtpError::InvalidParam(_))
        ));
        assert!(matches!(
            client.delete_dir_recursive("/bad\0dir").await,
            Err(FtpError::InvalidParam(_))
        ));

        client.quit().await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ftp_delete_dir_recursive_handles_trailing_slash_dot_error_restore_and_no_pwd() {
        // 1. Trailing slash when CWD == "/tree" and "." when CWD == "/work/target"
        let (client, _, server) = spawn_mock_ftp(MockFtpBehavior::default()).await;
        client.mkdir("/tree").await.unwrap();
        client.mkdir("/tree/sub").await.unwrap();
        client.upload_bytes("/tree/sub/a.bin", b"1").await.unwrap();
        client.cwd("/tree").await.unwrap();
        client.delete_dir_recursive("/tree/").await.unwrap();
        assert_eq!(client.pwd().await.unwrap(), "/");
        assert!(!client
            .list_dir("/")
            .await
            .unwrap()
            .iter()
            .any(|e| e.name == "tree"));

        client.mkdir("/work").await.unwrap();
        client.mkdir("/work/target").await.unwrap();
        client
            .upload_bytes("/work/target/b.bin", b"2")
            .await
            .unwrap();
        client.cwd("/work/target").await.unwrap();
        client.delete_dir_recursive(".").await.unwrap();
        assert_eq!(client.pwd().await.unwrap(), "/work");
        assert!(!client
            .list_dir("/work")
            .await
            .unwrap()
            .iter()
            .any(|e| e.name == "target"));
        client.quit().await;
        server.await.unwrap();

        // 2. Mid-recursion error restores original_cwd instead of leaving CWD inside victim tree
        let mut locked = std::collections::BTreeSet::new();
        locked.insert("/victim/sub/locked.bin".to_string());
        let (client, _, server) = spawn_mock_ftp(MockFtpBehavior {
            locked_files: locked,
            ..Default::default()
        })
        .await;
        client.mkdir("/safe").await.unwrap();
        client.mkdir("/victim").await.unwrap();
        client.mkdir("/victim/sub").await.unwrap();
        client
            .upload_bytes("/victim/sub/locked.bin", b"lock")
            .await
            .unwrap();
        client.cwd("/safe").await.unwrap();
        let err = client.delete_dir_recursive("/victim").await.unwrap_err();
        assert!(matches!(err, FtpError::ServerError { code: 550, .. }));
        assert_eq!(client.pwd().await.unwrap(), "/safe");
        client.quit().await;
        server.await.unwrap();

        // 3. Relative path traversal when PWD fails (502), including no rel/rel/sub and CWD unwind
        let mut locked_rel = std::collections::BTreeSet::new();
        locked_rel.insert("/sandbox/locked_tree/sub/locked.bin".to_string());
        let (client, _, server) = spawn_mock_ftp(MockFtpBehavior {
            disable_pwd: true,
            locked_files: locked_rel,
            ..Default::default()
        })
        .await;
        client.mkdir("/sandbox").await.unwrap();
        client.cwd("/sandbox").await.unwrap();
        client.mkdir("rel_dir").await.unwrap();
        client.mkdir("rel_dir/sub").await.unwrap();
        client
            .upload_bytes("rel_dir/sub/file.bin", b"ok")
            .await
            .unwrap();
        client.delete_dir_recursive("rel_dir").await.unwrap();
        let entries = client.list_dir(".").await.unwrap();
        assert!(!entries.iter().any(|e| e.name == "rel_dir"));

        // Mid-recursion error with PWD disabled also unwinds CWD back to /sandbox
        client.mkdir("locked_tree").await.unwrap();
        client.mkdir("locked_tree/sub").await.unwrap();
        client
            .upload_bytes("locked_tree/sub/locked.bin", b"x")
            .await
            .unwrap();
        let rel_err = client.delete_dir_recursive("locked_tree").await.unwrap_err();
        assert!(matches!(rel_err, FtpError::ServerError { code: 550, .. }));

        // Verify CWD returned to /sandbox by creating and listing a marker relative to CWD
        client.upload_bytes("marker.txt", b"here").await.unwrap();
        let sandbox_entries = client.list_dir("/sandbox").await.unwrap();
        assert!(sandbox_entries.iter().any(|e| e.name == "marker.txt"));
        client.quit().await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn ftp_download_file_falls_back_when_size_returns_501_or_202() {
        for status_code in [501u16, 202u16] {
            let (client, _, server) = spawn_mock_ftp(MockFtpBehavior {
                size_status_override: Some(status_code),
                ..Default::default()
            })
            .await;
            let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
            client.upload_bytes("/legacy.bin", &payload).await.unwrap();
            assert_eq!(client.size("/legacy.bin").await.unwrap(), None);

            let tmp = tempfile::tempdir().unwrap();
            let dst = tmp.path().join("legacy.bin");
            let mut events = Vec::new();
            let downloaded = client
                .download_file(
                    "dl-legacy",
                    "/legacy.bin",
                    &dst,
                    Arc::new(AtomicBool::new(false)),
                    |p| events.push(p),
                )
                .await
                .unwrap();
            assert_eq!(downloaded, payload.len() as u64);
            assert_eq!(std::fs::read(&dst).unwrap(), payload);
            let last = events.last().unwrap();
            assert!(last.done);
            assert_eq!(last.total_bytes, payload.len() as u64);
            client.quit().await;
            server.await.unwrap();
        }
    }

    #[test]
    fn parse_ftp_list_line_preserves_unix_mode_bits() {
        let exec = parse_ftp_list_line("-rwxr-xr-x 1 admin admin 512 Dec 04 10:00 run.sh").unwrap();
        assert_eq!(exec.permissions, "-rwxr-xr-x");
        assert_eq!(exec.mode, 0o100755);

        let private_key =
            parse_ftp_list_line("-rw------- 1 admin admin 128 Dec 04 10:00 id_rsa").unwrap();
        assert_eq!(private_key.permissions, "-rw-------");
        assert_eq!(private_key.mode, 0o100600);

        let dir_entry =
            parse_ftp_list_line("drwxr-x--- 2 root wheel 4096 Dec 04 10:00 secret").unwrap();
        assert!(dir_entry.is_dir);
        assert_eq!(dir_entry.permissions, "drwxr-x---");
        assert_eq!(dir_entry.mode, 0o040750);

        let special =
            parse_ftp_list_line("-rwsr-xr-t 1 root root 4096 Dec 04 10:00 suid_sticky").unwrap();
        assert_eq!(special.permissions, "-rwsr-xr-t");
        assert_eq!(special.mode, 0o105755);

        assert_eq!(parse_unix_mode("-rwxr-xr-x", false), 0o100755);
        assert_eq!(parse_unix_mode("-rw-------", false), 0o100600);
        assert_eq!(parse_unix_mode("drwxr-x---", true), 0o040750);
        assert_eq!(parse_unix_mode("-rwsr-xr-t", false), 0o105755);
        assert_eq!(parse_unix_mode("-rwSr-Sr-T", false), 0o107644);
        assert_eq!(parse_unix_mode("rwxr-xr-x", false), 0o100755);
        assert_eq!(parse_unix_mode("-rwxr-xr-x@", false), 0o100755);
        assert_eq!(parse_unix_mode("", false), 0o100644);
        assert_eq!(parse_unix_mode("", true), 0o040755);
        assert_eq!(parse_unix_mode("-rwx", false), 0o100644);
        assert_eq!(parse_unix_mode("-rwx", true), 0o040755);
        assert_eq!(parse_unix_mode("-badperms!", false), 0o100644);
        assert_eq!(parse_unix_mode("dbadperms!", true), 0o040755);
    }

    #[tokio::test]
    async fn ftp_download_file_propagates_size_timeout_and_falls_back_on_server_error() {
        let (client_ctrl, server_ctrl) = tokio::io::duplex(4096);
        let commands = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let server_commands = Arc::clone(&commands);

        let server = tokio::spawn(async move {
            let (rh, mut wh) = tokio::io::split(server_ctrl);
            let mut reader = BufReader::new(rh);
            wh.write_all(b"220 Ready\r\n").await.unwrap();
            let mut line = String::new();
            loop {
                line.clear();
                let n = match reader.read_line(&mut line).await {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if n == 0 {
                    break;
                }
                let cmd = line.trim().to_string();
                let verb = cmd.split_whitespace().next().unwrap_or("").to_uppercase();
                server_commands.lock().unwrap().push(cmd);
                match verb.as_str() {
                    "USER" => {
                        let _ = wh.write_all(b"331 Password required\r\n").await;
                    }
                    "PASS" => {
                        let _ = wh.write_all(b"230 Login OK\r\n").await;
                    }
                    "TYPE" => {
                        let _ = wh.write_all(b"200 Type set\r\n").await;
                    }
                    "SIZE" => {
                        // Stall slightly longer than client timeout (40ms), then reply so a
                        // client that swallows Timeout and proceeds to EPSV hits desync.
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        let _ = wh.write_all(b"550 Delayed size\r\n").await;
                    }
                    "EPSV" => {
                        let _ = wh.write_all(b"502 No EPSV\r\n").await;
                    }
                    "PASV" => {
                        let _ = wh.write_all(b"502 No PASV\r\n").await;
                    }
                    "QUIT" => {
                        let _ = wh.write_all(b"221 Bye\r\n").await;
                        break;
                    }
                    _ => {
                        let _ = wh.write_all(b"502 Not implemented\r\n").await;
                    }
                }
            }
        });

        let connector: DataConnector = Box::new(|port| {
            Box::pin(async move {
                Err(FtpError::ConnectFailed(format!(
                    "unexpected data connect {port}"
                )))
            })
        });

        let client = FtpClient::connect_over_transport(
            Box::new(client_ctrl),
            connector,
            "admin",
            "secret123",
            Duration::from_millis(40),
        )
        .await
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let dst = tmp.path().join("stalled.bin");
        let err = client
            .download_file(
                "dl-timeout",
                "/stalled.bin",
                &dst,
                Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, FtpError::Timeout),
            "expected Timeout from stalled SIZE, got {err:?}"
        );
        drop(client);
        let _ = server.await;
        let recorded = commands.lock().unwrap().clone();
        assert!(
            !recorded
                .iter()
                .any(|c| c.starts_with("EPSV") || c.starts_with("PASV") || c.starts_with("RETR")),
            "control channel desync: client kept sending {recorded:?} after SIZE timed out"
        );

        // ServerError from SIZE (e.g., 450) still falls back to 0 and downloads cleanly.
        let (client2, _, server2) = spawn_mock_ftp(MockFtpBehavior {
            size_status_override: Some(450),
            ..Default::default()
        })
        .await;
        client2.upload_bytes("/err450.bin", b"hello-450").await.unwrap();
        let dst2 = tmp.path().join("err450.bin");
        let bytes = client2
            .download_file(
                "dl-450",
                "/err450.bin",
                &dst2,
                Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(bytes, 9);
        assert_eq!(std::fs::read(&dst2).unwrap(), b"hello-450");
        client2.quit().await;
        server2.await.unwrap();
    }
}
