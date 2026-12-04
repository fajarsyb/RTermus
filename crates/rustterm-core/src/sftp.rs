//! Integrated SFTP client over multiplexed SSH channels, passive OSC 7 folder tracking,
//! cancellable chunked transfer engine, and quick remote text editing (FR-201..FR-205).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::ssh::SshHandle;

const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum SftpError {
    #[error("failed to open SFTP subsystem: {0}")]
    SubsystemFailed(String),
    #[error("SFTP operation failed: {0}")]
    Protocol(String),
    #[error("local I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("transfer cancelled by user")]
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: String,
    pub mode: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub filename: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub done: bool,
}

pub struct SftpClient {
    session: SftpSession,
}

impl SftpClient {
    /// Opens an SFTP subsystem channel multiplexed over an existing SSH session (FR-201).
    pub async fn open_from_ssh(ssh: &SshHandle) -> Result<Self, SftpError> {
        Self::open_from_raw(ssh.raw_handle()).await
    }

    /// Opens an SFTP subsystem channel from a cloned raw `russh` session handle (read lock, non-blocking for sibling tunnels).
    pub async fn open_from_raw(
        handle: crate::ssh::SharedSshClientHandle,
    ) -> Result<Self, SftpError> {
        let channel = handle
            .read()
            .await
            .channel_open_session()
            .await
            .map_err(|e| SftpError::SubsystemFailed(e.to_string()))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SftpError::SubsystemFailed(e.to_string()))?;
        let session = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| SftpError::SubsystemFailed(e.to_string()))?;
        Ok(Self { session })
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String, SftpError> {
        self.session
            .canonicalize(path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<RemoteEntry>, SftpError> {
        let read_dir = self
            .session
            .read_dir(path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        let mut entries: Vec<RemoteEntry> = read_dir
            .map(|entry| {
                let meta = entry.metadata();
                let is_dir = entry.file_type().is_dir();
                let mode = meta.permissions.unwrap_or(if is_dir { 0o040755 } else { 0o100644 });
                RemoteEntry {
                    name: entry.file_name(),
                    is_dir,
                    size: meta.size.unwrap_or(0),
                    permissions: format_permissions(mode, is_dir),
                    mode,
                }
            })
            .collect();
        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    pub async fn mkdir(&self, path: &str) -> Result<(), SftpError> {
        self.session
            .create_dir(path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    pub async fn rename(&self, old_path: &str, new_path: &str) -> Result<(), SftpError> {
        self.session
            .rename(old_path, new_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    pub async fn delete_file(&self, path: &str) -> Result<(), SftpError> {
        self.session
            .remove_file(path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    pub async fn delete_dir(&self, path: &str) -> Result<(), SftpError> {
        self.session
            .remove_dir(path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    pub async fn chmod(&self, path: &str, mode: u32) -> Result<(), SftpError> {
        let attrs = FileAttributes {
            permissions: Some(mode),
            ..Default::default()
        };
        self.session
            .set_metadata(path, attrs)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    /// Reads a remote UTF-8 text file for Quick Remote Edit (FR-205).
    pub async fn read_text(&self, remote_path: &str) -> Result<String, SftpError> {
        let bytes = self
            .session
            .read(remote_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Writes updated text content back to the remote file on save (FR-205).
    pub async fn write_text(&self, remote_path: &str, content: &str) -> Result<(), SftpError> {
        self.session
            .write(remote_path, content.as_bytes())
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))
    }

    /// Chunked, cancellable file upload with progress reporting (FR-203).
    pub async fn upload_file<F>(
        &self,
        transfer_id: &str,
        local_path: &Path,
        remote_path: &str,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<u64, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        let mut src = tokio::fs::File::open(local_path).await?;
        let total_bytes = src.metadata().await?.len();
        let filename = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| remote_path.to_string());

        let mut dst = self
            .session
            .create(remote_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(SftpError::Cancelled);
            }
            let n = src.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n])
                .await
                .map_err(|e| SftpError::Protocol(e.to_string()))?;
            transferred += n as u64;
            on_progress(TransferProgress {
                transfer_id: transfer_id.to_string(),
                filename: filename.clone(),
                bytes_transferred: transferred,
                total_bytes,
                done: false,
            });
        }
        dst.flush()
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            filename,
            bytes_transferred: transferred,
            total_bytes,
            done: true,
        });
        Ok(transferred)
    }

    /// Chunked, cancellable file download with progress reporting (FR-203).
    pub async fn download_file<F>(
        &self,
        transfer_id: &str,
        remote_path: &str,
        local_path: &Path,
        cancel: Arc<AtomicBool>,
        mut on_progress: F,
    ) -> Result<u64, SftpError>
    where
        F: FnMut(TransferProgress),
    {
        let meta = self
            .session
            .metadata(remote_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        let total_bytes = meta.size.unwrap_or(0);
        let filename = remote_path
            .rsplit('/')
            .next()
            .unwrap_or(remote_path)
            .to_string();

        let mut src = self
            .session
            .open(remote_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        let mut dst = tokio::fs::File::create(local_path).await?;

        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut transferred = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(SftpError::Cancelled);
            }
            let n = src
                .read(&mut buf)
                .await
                .map_err(|e| SftpError::Protocol(e.to_string()))?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await?;
            transferred += n as u64;
            on_progress(TransferProgress {
                transfer_id: transfer_id.to_string(),
                filename: filename.clone(),
                bytes_transferred: transferred,
                total_bytes,
                done: false,
            });
        }
        dst.flush().await?;
        on_progress(TransferProgress {
            transfer_id: transfer_id.to_string(),
            filename,
            bytes_transferred: transferred,
            total_bytes,
            done: true,
        });
        Ok(transferred)
    }
}

/// Formats a Unix mode bitmask into human-readable `drwxr-xr-x` / `-rw-r--r--`.
pub fn format_permissions(mode: u32, is_dir: bool) -> String {
    let mut out = String::with_capacity(10);
    out.push(if is_dir { 'd' } else { '-' });
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0b111;
        out.push(if bits & 4 != 0 { 'r' } else { '-' });
        out.push(if bits & 2 != 0 { 'w' } else { '-' });
        out.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    out
}

/// Passive OSC 7 terminal CWD parser for "Follow terminal folder" (FR-202).
/// Parses `\x1b]7;file://<hostname>/<path>\x07` or `\x1b]7;file://<hostname>/<path>\x1b\\`.
pub fn parse_osc7_cwd(chunk: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(chunk);
    let start = text.rfind("\x1b]7;file://")?;
    let rest = &text[start + "\x1b]7;file://".len()..];
    let end = rest
        .find('\x07')
        .or_else(|| rest.find("\x1b\\"))?;
    let uri_body = &rest[..end];
    let slash_idx = uri_body.find('/')?;
    let raw_path = &uri_body[slash_idx..];
    Some(percent_decode(raw_path))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Opt-in POSIX shell hook snippet for Linux hosts that don't emit OSC 7 natively (FR-202).
pub fn linux_osc7_prompt_hook() -> &'static str {
    r#"PROMPT_COMMAND='printf "\033]7;file://%s%s\007" "$HOSTNAME" "$PWD"'"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_permissions_correctly() {
        assert_eq!(format_permissions(0o040755, true), "drwxr-xr-x");
        assert_eq!(format_permissions(0o100644, false), "-rw-r--r--");
        assert_eq!(format_permissions(0o100600, false), "-rw-------");
    }

    #[test]
    fn parses_osc7_cwd_with_bel_st_and_percent_encoding() {
        let bel = b"output\x1b]7;file://prod-api-01/etc/nginx/sites-enabled\x07prompt$ ";
        assert_eq!(
            parse_osc7_cwd(bel).as_deref(),
            Some("/etc/nginx/sites-enabled")
        );

        let st = b"\x1b]7;file://host/home/ubuntu/my%20configs\x1b\\";
        assert_eq!(
            parse_osc7_cwd(st).as_deref(),
            Some("/home/ubuntu/my configs")
        );

        assert_eq!(parse_osc7_cwd(b"plain terminal output without osc7"), None);
    }
}
