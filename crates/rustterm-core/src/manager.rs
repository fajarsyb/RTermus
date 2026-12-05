//! Isolated per-tab session registry and Multi-Execution fan-out (FR-101, FR-304, NFR-005).

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use portable_pty::{MasterPty, PtySize};
use serialport::SerialPort;
use thiserror::Error;

use crate::pty::PtyHandle;
use crate::serial::SerialHandle;
use crate::ssh::SshHandle;

#[derive(Debug, Error)]
pub enum ManagerError {
    #[error("tab '{0}' not found")]
    TabNotFound(String),
    #[error("write failed on tab '{tab_id}': {reason}")]
    WriteFailed { tab_id: String, reason: String },
    #[error("resize failed on tab '{tab_id}': {reason}")]
    ResizeFailed { tab_id: String, reason: String },
}

pub enum ActiveSession {
    Pty(PtyHandle),
    Ssh(SshHandle),
    Serial(SerialHandle),
    /// Generic channel-backed session (Telnet, or test double).
    Channel {
        write_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        resize_tx: Option<tokio::sync::mpsc::UnboundedSender<(u16, u16)>>,
    },
}

#[derive(Default)]
pub struct SessionManager {
    sessions: Mutex<HashMap<String, ActiveSession>>,
    output_taps: Mutex<HashMap<String, tokio::sync::broadcast::Sender<Vec<u8>>>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &self,
        tab_id: String,
        session: ActiveSession,
    ) -> tokio::sync::broadcast::Sender<Vec<u8>> {
        let (tap_tx, _) = tokio::sync::broadcast::channel(256);
        self.insert_with_tap(tab_id, session, tap_tx.clone());
        tap_tx
    }

    /// Inserts a session using a pre-allocated output tap sender (useful when an event pump
    /// starts before handshake completes, such as SSH). Shuts down any overwritten session outside lock.
    pub fn insert_with_tap(
        &self,
        tab_id: String,
        session: ActiveSession,
        tap_tx: tokio::sync::broadcast::Sender<Vec<u8>>,
    ) {
        self.output_taps
            .lock()
            .expect("output taps mutex poisoned")
            .insert(tab_id.clone(), tap_tx);
        let prev = self
            .sessions
            .lock()
            .expect("session manager mutex poisoned")
            .insert(tab_id, session);
        if let Some(old) = prev {
            match old {
                ActiveSession::Ssh(h) => h.disconnect(),
                ActiveSession::Serial(h) => h.close(),
                ActiveSession::Pty(_) | ActiveSession::Channel { .. } => {}
            }
        }
    }

    /// Registers an output tap channel before the session finishes connecting and returns the sender.
    pub fn reserve_output_tap(&self, tab_id: String) -> tokio::sync::broadcast::Sender<Vec<u8>> {
        let (tap_tx, _) = tokio::sync::broadcast::channel(256);
        self.output_taps
            .lock()
            .expect("output taps mutex poisoned")
            .insert(tab_id, tap_tx.clone());
        tap_tx
    }

    pub fn publish_output(&self, tab_id: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let guard = self.output_taps.lock().expect("output taps mutex poisoned");
        if let Some(tx) = guard.get(tab_id) {
            if tx.receiver_count() > 0 {
                let _ = tx.send(data.to_vec());
            }
        }
    }

    pub fn subscribe_output(
        &self,
        tab_id: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Vec<u8>>, ManagerError> {
        let guard = self.output_taps.lock().expect("output taps mutex poisoned");
        guard
            .get(tab_id)
            .map(|tx| tx.subscribe())
            .ok_or_else(|| ManagerError::TabNotFound(tab_id.to_string()))
    }

    pub fn list_tab_ids(&self) -> Vec<String> {
        self.sessions
            .lock()
            .expect("session manager mutex poisoned")
            .keys()
            .cloned()
            .collect()
    }

    pub fn get_ssh_raw_handle(
        &self,
        tab_id: &str,
    ) -> Option<crate::ssh::SharedSshClientHandle> {
        let guard = self.sessions.lock().expect("session manager mutex poisoned");
        match guard.get(tab_id) {
            Some(ActiveSession::Ssh(h)) => Some(h.raw_handle()),
            _ => None,
        }
    }

    pub fn get_ssh_remote_forwards(
        &self,
        tab_id: &str,
    ) -> Option<crate::ssh::RemoteForwardTable> {
        let guard = self.sessions.lock().expect("session manager mutex poisoned");
        match guard.get(tab_id) {
            Some(ActiveSession::Ssh(h)) => Some(h.remote_forwards()),
            _ => None,
        }
    }

    pub fn write(&self, tab_id: &str, data: &[u8]) -> Result<(), ManagerError> {
        enum WriteTarget {
            Pty(Arc<Mutex<Box<dyn Write + Send>>>),
            Serial(Arc<Mutex<Box<dyn SerialPort>>>),
            Channel(tokio::sync::mpsc::UnboundedSender<Vec<u8>>),
            SshDone(Result<(), String>),
        }

        // Clone per-tab handle and release the global sessions mutex BEFORE performing any blocking I/O
        let target = {
            let guard = self.sessions.lock().expect("session manager mutex poisoned");
            let sess = guard
                .get(tab_id)
                .ok_or_else(|| ManagerError::TabNotFound(tab_id.to_string()))?;
            match sess {
                ActiveSession::Pty(h) => WriteTarget::Pty(h.clone_writer()),
                ActiveSession::Serial(h) => WriteTarget::Serial(h.clone_writer()),
                ActiveSession::Channel { write_tx, .. } => WriteTarget::Channel(write_tx.clone()),
                ActiveSession::Ssh(h) => {
                    WriteTarget::SshDone(h.write_input(data.to_vec()).map_err(|e| e.to_string()))
                }
            }
        };

        match target {
            WriteTarget::Pty(writer) => {
                let mut w = writer.lock().map_err(|e| ManagerError::WriteFailed {
                    tab_id: tab_id.to_string(),
                    reason: e.to_string(),
                })?;
                w.write_all(data)
                    .and_then(|_| w.flush())
                    .map_err(|e| ManagerError::WriteFailed {
                        tab_id: tab_id.to_string(),
                        reason: e.to_string(),
                    })
            }
            WriteTarget::Serial(writer) => {
                let mut w = writer.lock().map_err(|e| ManagerError::WriteFailed {
                    tab_id: tab_id.to_string(),
                    reason: e.to_string(),
                })?;
                w.write_all(data)
                    .and_then(|_| w.flush())
                    .map_err(|e| ManagerError::WriteFailed {
                        tab_id: tab_id.to_string(),
                        reason: e.to_string(),
                    })
            }
            WriteTarget::Channel(write_tx) => {
                write_tx
                    .send(data.to_vec())
                    .map_err(|_| ManagerError::WriteFailed {
                        tab_id: tab_id.to_string(),
                        reason: "channel closed".into(),
                    })
            }
            WriteTarget::SshDone(res) => res.map_err(|reason| ManagerError::WriteFailed {
                tab_id: tab_id.to_string(),
                reason,
            }),
        }
    }

    /// Multi-Execution Mode fan-out (FR-304): broadcasts input to all targeted tabs,
    /// returning per-tab results so one failed/closed tab never aborts sibling tabs (NFR-005).
    pub fn broadcast(&self, target_tab_ids: &[String], data: &[u8]) -> Vec<(String, Result<(), ManagerError>)> {
        target_tab_ids
            .iter()
            .map(|id| (id.clone(), self.write(id, data)))
            .collect()
    }

    pub fn resize(&self, tab_id: &str, cols: u16, rows: u16) -> Result<(), ManagerError> {
        enum ResizeTarget {
            Pty(Arc<Mutex<Box<dyn MasterPty + Send>>>),
            Done(Result<(), String>),
        }

        let target = {
            let guard = self.sessions.lock().expect("session manager mutex poisoned");
            let sess = guard
                .get(tab_id)
                .ok_or_else(|| ManagerError::TabNotFound(tab_id.to_string()))?;

            match sess {
                ActiveSession::Pty(h) => ResizeTarget::Pty(h.clone_master()),
                ActiveSession::Ssh(h) => {
                    ResizeTarget::Done(h.resize(cols, rows).map_err(|e| e.to_string()))
                }
                ActiveSession::Serial(_) => ResizeTarget::Done(Ok(())),
                ActiveSession::Channel { resize_tx, .. } => {
                    if let Some(tx) = resize_tx {
                        let _ = tx.send((cols, rows));
                    }
                    ResizeTarget::Done(Ok(()))
                }
            }
        };

        match target {
            ResizeTarget::Pty(master) => {
                let m = master.lock().map_err(|e| ManagerError::ResizeFailed {
                    tab_id: tab_id.to_string(),
                    reason: e.to_string(),
                })?;
                m.resize(PtySize {
                    rows: rows.max(1),
                    cols: cols.max(2),
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|e| ManagerError::ResizeFailed {
                    tab_id: tab_id.to_string(),
                    reason: e.to_string(),
                })
            }
            ResizeTarget::Done(res) => res.map_err(|reason| ManagerError::ResizeFailed {
                tab_id: tab_id.to_string(),
                reason,
            }),
        }
    }

    pub fn close(&self, tab_id: &str) -> Result<(), ManagerError> {
        self.output_taps
            .lock()
            .expect("output taps mutex poisoned")
            .remove(tab_id);
        let removed = self
            .sessions
            .lock()
            .expect("session manager mutex poisoned")
            .remove(tab_id)
            .ok_or_else(|| ManagerError::TabNotFound(tab_id.to_string()))?;

        match removed {
            ActiveSession::Ssh(h) => h.disconnect(),
            ActiveSession::Serial(h) => h.close(),
            ActiveSession::Pty(_) | ActiveSession::Channel { .. } => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn isolates_sibling_tabs_and_broadcasts_multiexec() {
        let mgr = SessionManager::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, mut rx2) = mpsc::unbounded_channel();

        mgr.insert("tab-1".into(), ActiveSession::Channel { write_tx: tx1, resize_tx: None });
        mgr.insert("tab-2".into(), ActiveSession::Channel { write_tx: tx2, resize_tx: None });

        let results = mgr.broadcast(&["tab-1".into(), "tab-2".into(), "missing".into()], b"show version\n");
        assert!(results[0].1.is_ok());
        assert!(results[1].1.is_ok());
        assert!(matches!(results[2].1, Err(ManagerError::TabNotFound(_))));
        assert_eq!(rx1.try_recv().unwrap(), b"show version\n");
        assert_eq!(rx2.try_recv().unwrap(), b"show version\n");

        // Closing tab-1 must leave tab-2 healthy
        mgr.close("tab-1").unwrap();
        assert!(matches!(mgr.write("tab-1", b"x"), Err(ManagerError::TabNotFound(_))));
        assert!(mgr.write("tab-2", b"still-alive\n").is_ok());
        assert_eq!(rx2.try_recv().unwrap(), b"still-alive\n");
    }

    #[test]
    fn output_tap_publishes_to_subscribers_and_closes_on_tab_close() {
        let mgr = SessionManager::new();
        let (tx1, _rx1) = mpsc::unbounded_channel();
        mgr.insert("tab-tap".into(), ActiveSession::Channel { write_tx: tx1, resize_tx: None });

        let mut sub = mgr.subscribe_output("tab-tap").unwrap();
        mgr.publish_output("tab-tap", b"Router# ");
        assert_eq!(sub.try_recv().unwrap(), b"Router# ");

        mgr.close("tab-tap").unwrap();
        assert!(matches!(mgr.subscribe_output("tab-tap"), Err(ManagerError::TabNotFound(_))));
    }

    #[test]
    fn inserting_duplicate_tab_id_closes_previous_session_and_returns_direct_tap() {
        let mgr = SessionManager::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, _rx2) = mpsc::unbounded_channel();

        let _tap1 = mgr.insert("tab-dup".into(), ActiveSession::Channel { write_tx: tx1, resize_tx: None });
        let tap2 = mgr.insert("tab-dup".into(), ActiveSession::Channel { write_tx: tx2, resize_tx: None });

        // Overwritten first session's sender was dropped -> receiver sees Disconnected
        assert!(matches!(rx1.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)));

        let mut sub = mgr.subscribe_output("tab-dup").unwrap();
        let _ = tap2.send(b"direct-tap".to_vec());
        assert_eq!(sub.try_recv().unwrap(), b"direct-tap");
    }
}
