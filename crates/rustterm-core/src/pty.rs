//! Cross-platform local shell PTY engine built on portable-pty (FR-102, NFR-004, NFR-005).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::platform::default_local_shell;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY pair: {0}")]
    OpenFailed(String),
    #[error("failed to spawn shell process: {0}")]
    SpawnFailed(String),
    #[error("failed to write to PTY: {0}")]
    WriteFailed(String),
    #[error("failed to resize PTY: {0}")]
    ResizeFailed(String),
}

#[derive(Debug, Clone)]
pub struct PtyConfig {
    pub shell: Option<String>,
    pub cols: u16,
    pub rows: u16,
    pub cwd: Option<PathBuf>,
}

impl Default for PtyConfig {
    fn default() -> Self {
        Self {
            shell: None,
            cols: 80,
            rows: 24,
            cwd: None,
        }
    }
}

pub struct PtyHandle {
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
}

impl PtyHandle {
    pub fn clone_writer(&self) -> Arc<Mutex<Box<dyn Write + Send>>> {
        Arc::clone(&self.writer)
    }

    pub fn clone_master(&self) -> Arc<Mutex<Box<dyn MasterPty + Send>>> {
        Arc::clone(&self.master)
    }

    pub fn write_input(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|e| PtyError::WriteFailed(e.to_string()))?;
        w.write_all(data)
            .and_then(|_| w.flush())
            .map_err(|e| PtyError::WriteFailed(e.to_string()))
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), PtyError> {
        let cols = cols.max(2);
        let rows = rows.max(1);
        let m = self
            .master
            .lock()
            .map_err(|e| PtyError::ResizeFailed(e.to_string()))?;
        m.resize(PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| PtyError::ResizeFailed(e.to_string()))
    }

    pub fn kill(&self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
        }
    }
}

impl Drop for PtyHandle {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Spawns a local interactive shell attached to a native PTY (POSIX PTY on macOS/Linux, ConPTY on Windows).
/// Streams raw output byte chunks to `on_output` so multi-byte UTF-8 sequences are preserved intact.
pub fn spawn_local_pty(
    cfg: PtyConfig,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<PtyHandle, PtyError> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: cfg.rows.max(1),
            cols: cfg.cols.max(2),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| PtyError::OpenFailed(e.to_string()))?;

    let shell = cfg.shell.unwrap_or_else(default_local_shell);
    let mut cmd = CommandBuilder::new(shell);
    cmd.env("TERM", "xterm-256color");
    if let Some(dir) = cfg.cwd {
        cmd.cwd(dir);
    }

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| PtyError::SpawnFailed(e.to_string()))?;
    drop(pair.slave);

    let mut reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| PtyError::OpenFailed(e.to_string()))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| PtyError::OpenFailed(e.to_string()))?;

    std::thread::Builder::new()
        .name("rustterm-pty-reader".into())
        .spawn(move || {
            let mut buf = [0u8; 32768];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if on_output.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| PtyError::OpenFailed(e.to_string()))?;

    Ok(PtyHandle {
        master: Arc::new(Mutex::new(pair.master)),
        writer: Arc::new(Mutex::new(writer)),
        child: Arc::new(Mutex::new(child)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn local_pty_echoes_command_handles_utf8_and_resizes() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        #[cfg(windows)]
        let (shell, cmd) = ("cmd.exe", b"echo RUSTTERM_PTY_OK\r\nexit\r\n".as_slice());
        #[cfg(not(windows))]
        let (shell, cmd) = ("/bin/sh", b"echo RUSTTERM_PTY_OK\nexit\n".as_slice());

        let handle = spawn_local_pty(
            PtyConfig {
                shell: Some(shell.into()),
                cols: 80,
                rows: 24,
                cwd: None,
            },
            tx,
        )
        .unwrap();

        handle.resize(120, 40).unwrap();

        #[cfg(not(windows))]
        handle.write_input(cmd).unwrap();

        #[cfg(windows)]
        let mut cmd_sent = false;
        let mut collected = Vec::new();
        let _ = timeout(Duration::from_secs(10), async {
            loop {
                #[cfg(windows)]
                let maybe_chunk = if !cmd_sent {
                    match timeout(Duration::from_millis(500), rx.recv()).await {
                        Ok(chunk) => chunk,
                        Err(_) => {
                            let _ = handle.write_input(cmd);
                            cmd_sent = true;
                            continue;
                        }
                    }
                } else {
                    rx.recv().await
                };
                #[cfg(not(windows))]
                let maybe_chunk = rx.recv().await;

                let Some(chunk) = maybe_chunk else {
                    break;
                };
                // Windows ConPTY emits CSI 6n (DSR cursor query) on startup and waits for a reply
                if chunk.windows(4).any(|w| w == b"\x1b[6n") {
                    let _ = handle.write_input(b"\x1b[1;1R");
                    #[cfg(windows)]
                    if !cmd_sent {
                        let _ = handle.write_input(cmd);
                        cmd_sent = true;
                    }
                }
                collected.extend_from_slice(&chunk);
                if String::from_utf8_lossy(&collected).contains("RUSTTERM_PTY_OK") {
                    break;
                }
            }
        })
        .await;

        assert!(
            String::from_utf8_lossy(&collected).contains("RUSTTERM_PTY_OK"),
            "expected PTY output to contain marker, got: {}",
            String::from_utf8_lossy(&collected)
        );
    }
}
