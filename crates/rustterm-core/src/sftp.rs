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
            .filter_map(|entry| {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    return None;
                }
                let meta = entry.metadata();
                let is_dir = entry.file_type().is_dir();
                let mode = meta.permissions.unwrap_or(if is_dir { 0o040755 } else { 0o100644 });
                Some(RemoteEntry {
                    name,
                    is_dir,
                    size: meta.size.unwrap_or(0),
                    permissions: format_permissions(mode, is_dir),
                    mode,
                })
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

    /// Recursively deletes a directory and all its descendants bottom-up.
    pub async fn delete_dir_recursive(&self, path: &str) -> Result<(), SftpError> {
        validate_recursive_delete_path(path)?;
        let mut stack = vec![(path.to_string(), false)];
        while let Some((dir_path, expanded)) = stack.pop() {
            if expanded {
                self.delete_dir(&dir_path).await?;
                continue;
            }
            stack.push((dir_path.clone(), true));
            let entries = self.list_dir(&dir_path).await?;
            for entry in entries {
                if entry.name == "." || entry.name == ".." {
                    continue;
                }
                let child_path = join_remote_path(&dir_path, &entry.name);
                if entry.is_dir {
                    stack.push((child_path, false));
                } else {
                    self.delete_file(&child_path).await?;
                }
            }
        }
        Ok(())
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

    /// Reads a remote UTF-8 text file for Quick Remote Edit (FR-205), bounded to 8 MiB.
    pub async fn read_text(&self, remote_path: &str) -> Result<String, SftpError> {
        const MAX_TEXT_READ_BYTES: u64 = 8 * 1024 * 1024;
        if let Ok(meta) = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.session.metadata(remote_path),
        )
        .await
        .map_err(|_| SftpError::Protocol("timed out inspecting remote file metadata".into()))?
        {
            if meta.size.unwrap_or(0) > MAX_TEXT_READ_BYTES {
                return Err(SftpError::Protocol(
                    "remote file exceeds 8 MiB quick-edit safety limit".into(),
                ));
            }
        }
        let mut src = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.session.open(remote_path),
        )
        .await
        .map_err(|_| SftpError::Protocol("timed out opening remote file".into()))?
        .map_err(|e| SftpError::Protocol(e.to_string()))?;
        let mut bytes = Vec::new();
        let mut limited = (&mut src).take(MAX_TEXT_READ_BYTES + 1);
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            limited.read_to_end(&mut bytes),
        )
        .await
        .map_err(|_| SftpError::Protocol("timed out reading remote text file".into()))?
        .map_err(|e| SftpError::Protocol(e.to_string()))?;
        if (bytes.len() as u64) > MAX_TEXT_READ_BYTES {
            return Err(SftpError::Protocol(
                "remote file exceeds 8 MiB quick-edit safety limit".into(),
            ));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Writes updated text content back to the remote file on save (FR-205).
    pub async fn write_text(&self, remote_path: &str, content: &str) -> Result<(), SftpError> {
        self.upload_bytes(remote_path, content.as_bytes()).await?;
        Ok(())
    }

    /// Uploads raw bytes directly to a remote file, creating or truncating it.
    pub async fn upload_bytes(&self, remote_path: &str, data: &[u8]) -> Result<u64, SftpError> {
        let mut dst = self
            .session
            .create(remote_path)
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        if !data.is_empty() {
            dst.write_all(data)
                .await
                .map_err(|e| SftpError::Protocol(e.to_string()))?;
        }
        dst.flush()
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        dst.shutdown()
            .await
            .map_err(|e| SftpError::Protocol(e.to_string()))?;
        Ok(data.len() as u64)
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
        if cancel.load(Ordering::Relaxed) {
            return Err(SftpError::Cancelled);
        }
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
        dst.shutdown()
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
        if cancel.load(Ordering::Relaxed) {
            return Err(SftpError::Cancelled);
        }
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
                drop(dst);
                let _ = tokio::fs::remove_file(local_path).await;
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

/// Rejects unsafe recursive-delete paths before any SFTP request is sent.
fn validate_recursive_delete_path(path: &str) -> Result<(), SftpError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(SftpError::Protocol(
            "refusing to recursively delete empty path".into(),
        ));
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|seg| !seg.is_empty()).collect();
    if segments.contains(&"..") {
        return Err(SftpError::Protocol(
            "refusing to recursively delete path containing '..'".into(),
        ));
    }
    let has_real_segment = segments.iter().any(|&seg| seg != ".");
    if !has_real_segment || segments.last() == Some(&".") {
        return Err(SftpError::Protocol(format!(
            "refusing to recursively delete unsafe path '{trimmed}'"
        )));
    }
    Ok(())
}

/// Joins a remote POSIX directory path and child name without duplicate slashes.
pub fn join_remote_path(base: &str, child: &str) -> String {
    let child_clean = child.trim_start_matches('/');
    let trimmed_base = base.trim_end_matches('/');
    if base.starts_with('/') && trimmed_base.is_empty() {
        if child_clean.is_empty() {
            "/".to_string()
        } else {
            format!("/{child_clean}")
        }
    } else if trimmed_base.is_empty() || trimmed_base == "." {
        child_clean.to_string()
    } else if child_clean.is_empty() {
        trimmed_base.to_string()
    } else {
        format!("{trimmed_base}/{child_clean}")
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

    #[test]
    fn joins_remote_paths_without_duplicate_slashes_and_preserves_spaces() {
        assert_eq!(join_remote_path("/", "etc"), "/etc");
        assert_eq!(join_remote_path("///", "etc"), "/etc");
        assert_eq!(
            join_remote_path("/var/log/", "app log.txt"),
            "/var/log/app log.txt"
        );
        assert_eq!(
            join_remote_path("/var/log", "/café ☕.log"),
            "/var/log/café ☕.log"
        );
        assert_eq!(join_remote_path(".", "config.cfg"), "config.cfg");
        assert_eq!(join_remote_path("", "config.cfg"), "config.cfg");
    }

    #[derive(Default)]
    struct MockSftpFs {
        dirs: std::collections::BTreeSet<String>,
        files: std::collections::BTreeMap<String, Vec<u8>>,
        next_handle: u64,
        open_files: std::collections::HashMap<String, (String, bool)>,
        open_dirs: std::collections::HashMap<String, Option<Vec<russh_sftp::protocol::File>>>,
    }

    struct MockSftpServer {
        fs: Arc<tokio::sync::Mutex<MockSftpFs>>,
    }

    impl MockSftpServer {
        fn new() -> (Self, Arc<tokio::sync::Mutex<MockSftpFs>>) {
            let mut root = MockSftpFs::default();
            root.dirs.insert("/".to_string());
            let fs = Arc::new(tokio::sync::Mutex::new(root));
            (Self { fs: Arc::clone(&fs) }, fs)
        }
    }

    impl russh_sftp::server::Handler for MockSftpServer {
        type Error = russh_sftp::protocol::StatusCode;

        fn unimplemented(&self) -> Self::Error {
            russh_sftp::protocol::StatusCode::OpUnsupported
        }

        async fn open(
            &mut self,
            id: u32,
            filename: String,
            pflags: russh_sftp::protocol::OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<russh_sftp::protocol::Handle, Self::Error> {
            let mut fs = self.fs.lock().await;
            let write = pflags.contains(russh_sftp::protocol::OpenFlags::WRITE)
                || pflags.contains(russh_sftp::protocol::OpenFlags::CREATE);
            if write {
                if pflags.contains(russh_sftp::protocol::OpenFlags::TRUNCATE)
                    || !fs.files.contains_key(&filename)
                {
                    fs.files.insert(filename.clone(), Vec::new());
                }
            } else if !fs.files.contains_key(&filename) {
                return Err(russh_sftp::protocol::StatusCode::NoSuchFile);
            }
            fs.next_handle += 1;
            let handle = format!("f{}", fs.next_handle);
            fs.open_files.insert(handle.clone(), (filename, write));
            Ok(russh_sftp::protocol::Handle { id, handle })
        }

        async fn close(
            &mut self,
            id: u32,
            handle: String,
        ) -> Result<russh_sftp::protocol::Status, Self::Error> {
            let mut fs = self.fs.lock().await;
            fs.open_files.remove(&handle);
            fs.open_dirs.remove(&handle);
            Ok(russh_sftp::protocol::Status {
                id,
                status_code: russh_sftp::protocol::StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            len: u32,
        ) -> Result<russh_sftp::protocol::Data, Self::Error> {
            let fs = self.fs.lock().await;
            let (path, _) = fs
                .open_files
                .get(&handle)
                .ok_or(russh_sftp::protocol::StatusCode::Failure)?;
            let data = fs
                .files
                .get(path)
                .ok_or(russh_sftp::protocol::StatusCode::NoSuchFile)?;
            let start = offset as usize;
            if start >= data.len() {
                return Err(russh_sftp::protocol::StatusCode::Eof);
            }
            let end = usize::min(data.len(), start + len as usize);
            Ok(russh_sftp::protocol::Data {
                id,
                data: data[start..end].to_vec(),
            })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: String,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<russh_sftp::protocol::Status, Self::Error> {
            let mut fs = self.fs.lock().await;
            let (path, _) = fs
                .open_files
                .get(&handle)
                .cloned()
                .ok_or(russh_sftp::protocol::StatusCode::Failure)?;
            let buf = fs
                .files
                .get_mut(&path)
                .ok_or(russh_sftp::protocol::StatusCode::NoSuchFile)?;
            let start = offset as usize;
            let end = start + data.len();
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[start..end].copy_from_slice(&data);
            Ok(russh_sftp::protocol::Status {
                id,
                status_code: russh_sftp::protocol::StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            })
        }

        async fn stat(
            &mut self,
            id: u32,
            path: String,
        ) -> Result<russh_sftp::protocol::Attrs, Self::Error> {
            let fs = self.fs.lock().await;
            if fs.dirs.contains(&path) {
                Ok(russh_sftp::protocol::Attrs {
                    id,
                    attrs: FileAttributes {
                        permissions: Some(0o040755),
                        size: Some(0),
                        ..Default::default()
                    },
                })
            } else if let Some(data) = fs.files.get(&path) {
                Ok(russh_sftp::protocol::Attrs {
                    id,
                    attrs: FileAttributes {
                        permissions: Some(0o100644),
                        size: Some(data.len() as u64),
                        ..Default::default()
                    },
                })
            } else {
                Err(russh_sftp::protocol::StatusCode::NoSuchFile)
            }
        }

        async fn opendir(
            &mut self,
            id: u32,
            path: String,
        ) -> Result<russh_sftp::protocol::Handle, Self::Error> {
            let mut fs = self.fs.lock().await;
            if !fs.dirs.contains(&path) {
                return Err(russh_sftp::protocol::StatusCode::NoSuchFile);
            }
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{}/", path.trim_end_matches('/'))
            };
            let mut entries = vec![
                russh_sftp::protocol::File::new(
                    ".",
                    FileAttributes {
                        permissions: Some(0o040755),
                        ..Default::default()
                    },
                ),
                russh_sftp::protocol::File::new(
                    "..",
                    FileAttributes {
                        permissions: Some(0o040755),
                        ..Default::default()
                    },
                ),
            ];
            for dir in &fs.dirs {
                if let Some(rest) = dir.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        entries.push(russh_sftp::protocol::File::new(
                            rest,
                            FileAttributes {
                                permissions: Some(0o040755),
                                size: Some(0),
                                ..Default::default()
                            },
                        ));
                    }
                }
            }
            for (file, data) in &fs.files {
                if let Some(rest) = file.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        entries.push(russh_sftp::protocol::File::new(
                            rest,
                            FileAttributes {
                                permissions: Some(0o100644),
                                size: Some(data.len() as u64),
                                ..Default::default()
                            },
                        ));
                    }
                }
            }
            fs.next_handle += 1;
            let handle = format!("d{}", fs.next_handle);
            fs.open_dirs.insert(handle.clone(), Some(entries));
            Ok(russh_sftp::protocol::Handle { id, handle })
        }

        async fn readdir(
            &mut self,
            id: u32,
            handle: String,
        ) -> Result<russh_sftp::protocol::Name, Self::Error> {
            let mut fs = self.fs.lock().await;
            let slot = fs
                .open_dirs
                .get_mut(&handle)
                .ok_or(russh_sftp::protocol::StatusCode::Failure)?;
            match slot.take() {
                Some(files) => Ok(russh_sftp::protocol::Name { id, files }),
                None => Err(russh_sftp::protocol::StatusCode::Eof),
            }
        }

        async fn mkdir(
            &mut self,
            id: u32,
            path: String,
            _attrs: FileAttributes,
        ) -> Result<russh_sftp::protocol::Status, Self::Error> {
            let mut fs = self.fs.lock().await;
            fs.dirs.insert(path);
            Ok(russh_sftp::protocol::Status {
                id,
                status_code: russh_sftp::protocol::StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            })
        }

        async fn remove(
            &mut self,
            id: u32,
            filename: String,
        ) -> Result<russh_sftp::protocol::Status, Self::Error> {
            let mut fs = self.fs.lock().await;
            if fs.files.remove(&filename).is_none() {
                return Err(russh_sftp::protocol::StatusCode::NoSuchFile);
            }
            Ok(russh_sftp::protocol::Status {
                id,
                status_code: russh_sftp::protocol::StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            })
        }

        async fn rmdir(
            &mut self,
            id: u32,
            path: String,
        ) -> Result<russh_sftp::protocol::Status, Self::Error> {
            let mut fs = self.fs.lock().await;
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let has_children = fs.dirs.iter().any(|d| d.starts_with(&prefix))
                || fs.files.keys().any(|f| f.starts_with(&prefix));
            if has_children {
                return Err(russh_sftp::protocol::StatusCode::Failure);
            }
            if !fs.dirs.remove(&path) {
                return Err(russh_sftp::protocol::StatusCode::NoSuchFile);
            }
            Ok(russh_sftp::protocol::Status {
                id,
                status_code: russh_sftp::protocol::StatusCode::Ok,
                error_message: "Ok".into(),
                language_tag: "en-US".into(),
            })
        }
    }

    #[tokio::test]
    async fn sftp_upload_bytes_cancel_cleanup_and_recursive_delete() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (handler, fs) = MockSftpServer::new();
        russh_sftp::server::run(server_stream, handler).await;
        let session = SftpSession::new(client_stream).await.unwrap();
        let client = SftpClient { session };

        // 1. 140KB binary upload_bytes + 0-byte upload_bytes
        let payload: Vec<u8> = (0..(140 * 1024))
            .map(|i| match i % 5 {
                0 => 0x00,
                1 => 0xFF,
                2 => b'\r',
                3 => b'\n',
                _ => (i % 251) as u8,
            })
            .collect();
        let written = client.upload_bytes("/blob.bin", &payload).await.unwrap();
        assert_eq!(written, payload.len() as u64);
        assert_eq!(fs.lock().await.files.get("/blob.bin").unwrap(), &payload);

        let zero_written = client.upload_bytes("/empty.bin", b"").await.unwrap();
        assert_eq!(zero_written, 0);
        assert_eq!(fs.lock().await.files.get("/empty.bin").unwrap(), b"");

        // 2. Download round-trip & mid-transfer cancel cleanup
        let tmp = tempfile::tempdir().unwrap();
        let ok_local = tmp.path().join("blob.bin");
        let dl_bytes = client
            .download_file(
                "sftp-ok",
                "/blob.bin",
                &ok_local,
                Arc::new(AtomicBool::new(false)),
                |_| {},
            )
            .await
            .unwrap();
        assert_eq!(dl_bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&ok_local).unwrap(), payload);

        let cancel_local = tmp.path().join("partial.bin");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancel);
        let res = client
            .download_file("sftp-cancel", "/blob.bin", &cancel_local, cancel, move |_| {
                cancel_flag.store(true, Ordering::Relaxed);
            })
            .await;
        assert!(matches!(res, Err(SftpError::Cancelled)));
        assert!(!cancel_local.exists());

        // 3. Non-empty recursive delete
        client.mkdir("/tree").await.unwrap();
        client.mkdir("/tree/nested dir").await.unwrap();
        client.upload_bytes("/tree/top file.bin", b"top").await.unwrap();
        client
            .upload_bytes("/tree/nested dir/café ☕.bin", b"deep")
            .await
            .unwrap();

        client.delete_dir_recursive("/tree").await.unwrap();
        let guard = fs.lock().await;
        assert!(!guard.dirs.contains("/tree"));
        assert!(!guard.dirs.contains("/tree/nested dir"));
        assert!(!guard.files.contains_key("/tree/top file.bin"));
        assert!(!guard.files.contains_key("/tree/nested dir/café ☕.bin"));
    }

    #[tokio::test]
    async fn sftp_list_dir_omits_dot_entries_and_delete_dir_recursive_rejects_unsafe_paths() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (handler, fs) = MockSftpServer::new();
        russh_sftp::server::run(server_stream, handler).await;
        let session = SftpSession::new(client_stream).await.unwrap();
        let client = SftpClient { session };

        client.mkdir("/safe").await.unwrap();
        client.upload_bytes("/safe/keep.txt", b"keep").await.unwrap();
        client.upload_bytes("/top.txt", b"top").await.unwrap();

        // MockSftpServer emits "." and "..", which list_dir must filter out.
        let entries = client.list_dir("/").await.unwrap();
        assert!(
            !entries.iter().any(|e| e.name == "." || e.name == ".."),
            "list_dir must omit '.' and '..', got: {entries:?}"
        );
        assert!(entries.iter().any(|e| e.name == "safe" && e.is_dir));
        assert!(entries.iter().any(|e| e.name == "top.txt" && !e.is_dir));

        for unsafe_path in [
            "",
            "   ",
            "/",
            "///",
            ".",
            "./",
            "/.",
            "..",
            "/..",
            "/var/../etc",
            "a/../b",
        ] {
            let res = client.delete_dir_recursive(unsafe_path).await;
            assert!(
                matches!(res, Err(SftpError::Protocol(_))),
                "expected Protocol error for unsafe path {unsafe_path:?}, got {res:?}"
            );
        }

        let guard = fs.lock().await;
        assert!(guard.dirs.contains("/"));
        assert!(guard.dirs.contains("/safe"));
        assert_eq!(guard.files.get("/safe/keep.txt").unwrap(), b"keep");
        assert_eq!(guard.files.get("/top.txt").unwrap(), b"top");
    }
}
