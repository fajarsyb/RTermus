//! Pure-Rust async RFC 959 / RFC 2428 FTP client with EPSV/PASV passive mode,
//! Unix & Windows directory listing parsers, and remote file CRUD/edit support.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroize;

use crate::sftp::RemoteEntry;

trait FtpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FtpStream for T {}

type BoxedStream = Box<dyn FtpStream>;
type DataConnector = Box<
    dyn Fn(u16) -> Pin<Box<dyn Future<Output = Result<BoxedStream, FtpError>> + Send>>
        + Send
        + Sync,
>;

const DEFAULT_TIMEOUT_SECS: u64 = 15;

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
        let (code, msg) = inner.send_command("PWD").await?;
        if code != 257 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(parse_pwd_reply(&msg))
    }

    pub async fn cwd(&self, path: &str) -> Result<String, FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        if path != "." && !path.is_empty() {
            let (code, msg) = inner.send_command(&format!("CWD {path}")).await?;
            if code != 250 {
                return Err(FtpError::ServerError { code, message: msg });
            }
        }
        let (code, msg) = inner.send_command("PWD").await?;
        if code == 257 {
            Ok(parse_pwd_reply(&msg))
        } else {
            Ok(path.to_string())
        }
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>, FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        if !path.is_empty() && path != "." {
            let (code, msg) = inner.send_command(&format!("CWD {path}")).await?;
            if code != 250 {
                return Err(FtpError::ServerError { code, message: msg });
            }
        }
        let mut data = inner.open_passive_data().await?;
        let (code, msg) = inner.send_command("LIST").await?;
        if code != 150 && code != 125 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        let mut raw = Vec::new();
        tokio::time::timeout(inner.timeout, data.read_to_end(&mut raw))
            .await
            .map_err(|_| FtpError::Timeout)??;
        drop(data);
        let (done_code, done_msg) = inner.read_response().await?;
        if done_code != 226 && done_code != 250 {
            return Err(FtpError::ServerError {
                code: done_code,
                message: done_msg,
            });
        }

        let listing = String::from_utf8_lossy(&raw);
        let mut entries: Vec<RemoteEntry> = listing
            .lines()
            .filter_map(parse_ftp_list_line)
            .collect();
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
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
        let (code, msg) = inner.send_command(&format!("RMD {path}")).await?;
        if code != 250 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        Ok(())
    }

    pub async fn delete_file(&self, path: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("path", path)?;
        let mut inner = self.inner.lock().await;
        let (code, msg) = inner.send_command(&format!("DELE {path}")).await?;
        if code != 250 {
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
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("TYPE I").await;
        let mut data = inner.open_passive_data().await?;
        let (code, msg) = inner.send_command(&format!("RETR {remote_path}")).await?;
        if code != 150 && code != 125 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        let mut raw = Vec::new();
        tokio::time::timeout(inner.timeout, data.read_to_end(&mut raw))
            .await
            .map_err(|_| FtpError::Timeout)??;
        drop(data);
        let (done_code, done_msg) = inner.read_response().await?;
        if done_code != 226 && done_code != 250 {
            return Err(FtpError::ServerError {
                code: done_code,
                message: done_msg,
            });
        }
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }

    pub async fn write_text(&self, remote_path: &str, content: &str) -> Result<(), FtpError> {
        sanitize_ftp_arg("remote_path", remote_path)?;
        let mut inner = self.inner.lock().await;
        let _ = inner.send_command("TYPE I").await;
        let mut data = inner.open_passive_data().await?;
        let (code, msg) = inner.send_command(&format!("STOR {remote_path}")).await?;
        if code != 150 && code != 125 {
            return Err(FtpError::ServerError { code, message: msg });
        }
        tokio::time::timeout(inner.timeout, data.write_all(content.as_bytes()))
            .await
            .map_err(|_| FtpError::Timeout)??;
        let _ = data.shutdown().await;
        drop(data);
        let (done_code, done_msg) = inner.read_response().await?;
        if done_code != 226 && done_code != 250 {
            return Err(FtpError::ServerError {
                code: done_code,
                message: done_msg,
            });
        }
        Ok(())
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
        return Some(RemoteEntry {
            name,
            is_dir,
            size,
            permissions: perms,
            mode: if is_dir { 0o040755 } else { 0o100644 },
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
}
