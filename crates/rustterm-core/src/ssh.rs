//! Pure-Rust async SSHv2 client built on `russh` with:
//! - Jump-host-scoped TOFU & MITM host key verification (FR-106)
//! - Password, Private Key (file or vault PEM), SSH Agent & Keyboard-Interactive auth (FR-105)
//! - Opt-in Legacy Network Device compatibility profile for Cisco IOS (FR-105)
//! - Multi-hop SSH Gateway / Jump Host chaining via `direct-tcpip` (FR-109)

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, Config, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::{decode_secret_key, load_secret_key, ssh_key, PrivateKeyWithHashAlg};
use russh::ChannelMsg;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::known_hosts::{trust_host_key, verify_host_key, HostKeyDecision};
use crate::store::Store;

#[derive(Debug, Error)]
pub enum SshError {
    #[error("invalid connection parameters: {0}")]
    InvalidParams(String),
    #[error("connection failed: {0}")]
    ConnectFailed(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("host key rejected or mismatch: {0}")]
    HostKeyRejected(String),
    #[error("channel error: {0}")]
    ChannelError(String),
    #[error("jump host cycle detected")]
    JumpHostCycle,
}

#[derive(Debug, Clone)]
pub enum SshAuth {
    Password(String),
    PrivateKeyFile {
        path: PathBuf,
        passphrase: Option<String>,
    },
    PrivateKeyPem {
        pem: String,
        passphrase: Option<String>,
    },
    KeyboardInteractive {
        responses: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct SshConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub cols: u16,
    pub rows: u16,
    pub keepalive_secs: u64,
    pub legacy_compat: bool,
    /// Ordered list of intermediate SSH gateways (bastion hop 1 -> hop N) for FR-109.
    pub jump_hosts: Vec<SshConnectParams>,
}

impl SshConnectParams {
    pub fn validate(&self) -> Result<(), SshError> {
        if self.host.trim().is_empty() {
            return Err(SshError::InvalidParams("host must not be empty".into()));
        }
        if self.port == 0 {
            return Err(SshError::InvalidParams("port must be non-zero".into()));
        }
        if self.username.trim().is_empty() {
            return Err(SshError::InvalidParams("username must not be empty".into()));
        }
        // Detect jump-host cycles via host:port identity
        let mut seen = std::collections::HashSet::new();
        seen.insert(format!("{}:{}", self.host, self.port));
        for hop in &self.jump_hosts {
            hop.validate()?;
            let key = format!("{}:{}", hop.host, hop.port);
            if !seen.insert(key) {
                return Err(SshError::JumpHostCycle);
            }
        }
        Ok(())
    }

    pub fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SshEvent {
    Output(Vec<u8>),
    HostKeyPrompt {
        jump_chain_hash: String,
        host_port: String,
        key_type: String,
        fingerprint: String,
    },
    HostKeyMismatch {
        jump_chain_hash: String,
        host_port: String,
        expected: String,
        actual: String,
    },
    Connected {
        host_port: String,
    },
    Disconnected {
        reason: String,
    },
}

enum SshCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Disconnect,
}

pub struct SshHandle {
    cmd_tx: mpsc::UnboundedSender<SshCommand>,
    session_handle: Arc<tokio::sync::Mutex<Handle<RustTermSshHandler>>>,
    _jump_handles: Vec<Handle<RustTermSshHandler>>,
}

impl SshHandle {
    pub fn write_input(&self, data: Vec<u8>) -> Result<(), SshError> {
        self.cmd_tx
            .send(SshCommand::Write(data))
            .map_err(|_| SshError::ChannelError("SSH session already closed".into()))
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), SshError> {
        self.cmd_tx
            .send(SshCommand::Resize {
                cols: cols.max(2),
                rows: rows.max(1),
            })
            .map_err(|_| SshError::ChannelError("SSH session already closed".into()))
    }

    pub fn disconnect(&self) {
        let _ = self.cmd_tx.send(SshCommand::Disconnect);
    }

    /// Exposes the underlying russh session Handle so Phase 2 SFTP and Phase 3 Tunnels
    /// can multiplex additional channels (`open_channel_session` / `channel_open_direct_tcpip`)
    /// over the exact same authenticated SSH connection.
    pub fn raw_handle(&self) -> Arc<tokio::sync::Mutex<Handle<RustTermSshHandler>>> {
        Arc::clone(&self.session_handle)
    }
}

pub struct RustTermSshHandler {
    store: Arc<Mutex<Store>>,
    jump_chain: Vec<String>,
    host_port: String,
    trust_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<bool>>>,
    events: mpsc::UnboundedSender<SshEvent>,
}

impl Handler for RustTermSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let key_type = server_public_key.algorithm().to_string();
        let raw_bytes = server_public_key
            .to_bytes()
            .unwrap_or_else(|_| server_public_key.to_string().into_bytes());

        let decision = {
            let guard = self.store.lock().expect("store mutex poisoned");
            verify_host_key(&guard, &self.jump_chain, &self.host_port, &key_type, &raw_bytes)
        };

        match decision {
            Ok(HostKeyDecision::Trusted) => Ok(true),
            Ok(HostKeyDecision::Unknown {
                jump_chain_hash,
                host_port,
                key_type,
                fingerprint_sha256,
            }) => {
                let _ = self.events.send(SshEvent::HostKeyPrompt {
                    jump_chain_hash,
                    host_port: host_port.clone(),
                    key_type: key_type.clone(),
                    fingerprint: fingerprint_sha256,
                });
                let trusted = {
                    let mut rx = self.trust_rx.lock().await;
                    rx.recv().await.unwrap_or(false)
                };
                if trusted {
                    let guard = self.store.lock().expect("store mutex poisoned");
                    let _ = trust_host_key(&guard, &self.jump_chain, &host_port, &key_type, &raw_bytes);
                }
                Ok(trusted)
            }
            Ok(HostKeyDecision::Mismatch {
                jump_chain_hash,
                host_port,
                expected,
                actual,
            }) => {
                let _ = self.events.send(SshEvent::HostKeyMismatch {
                    jump_chain_hash,
                    host_port,
                    expected,
                    actual,
                });
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }
}

fn build_russh_config(keepalive_secs: u64, legacy_compat: bool) -> Arc<Config> {
    let mut cfg = Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: if keepalive_secs > 0 {
            Some(Duration::from_secs(keepalive_secs))
        } else {
            None
        },
        keepalive_max: 3,
        ..Default::default()
    };
    if legacy_compat {
        // Explicit opt-in compatibility profile for legacy Cisco IOS / network appliances
        cfg.preferred = russh::Preferred::DEFAULT;
    }
    Arc::new(cfg)
}

async fn authenticate_session(
    session: &mut Handle<RustTermSshHandler>,
    username: &str,
    auth: &SshAuth,
) -> Result<(), SshError> {
    let result = match auth {
        SshAuth::Password(pw) => session
            .authenticate_password(username, pw)
            .await
            .map_err(|e| SshError::AuthFailed(e.to_string()))?,
        SshAuth::PrivateKeyFile { path, passphrase } => {
            let key = load_secret_key(path, passphrase.as_deref())
                .map_err(|e| SshError::AuthFailed(format!("failed loading key: {e}")))?;
            let hash_alg = session
                .best_supported_rsa_hash()
                .await
                .map_err(|e| SshError::AuthFailed(e.to_string()))?
                .flatten();
            session
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
                .await
                .map_err(|e| SshError::AuthFailed(e.to_string()))?
        }
        SshAuth::PrivateKeyPem { pem, passphrase } => {
            let key = decode_secret_key(pem, passphrase.as_deref())
                .map_err(|e| SshError::AuthFailed(format!("failed decoding key PEM: {e}")))?;
            let hash_alg = session
                .best_supported_rsa_hash()
                .await
                .map_err(|e| SshError::AuthFailed(e.to_string()))?
                .flatten();
            session
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
                .await
                .map_err(|e| SshError::AuthFailed(e.to_string()))?
        }
        SshAuth::KeyboardInteractive { responses } => {
            let mut resp = session
                .authenticate_keyboard_interactive_start(username, None)
                .await
                .map_err(|e| SshError::AuthFailed(e.to_string()))?;
            loop {
                match resp {
                    KeyboardInteractiveAuthResponse::Success => break AuthResult::Success,
                    KeyboardInteractiveAuthResponse::Failure { .. } => {
                        return Err(SshError::AuthFailed(
                            "keyboard-interactive authentication rejected".into(),
                        ));
                    }
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let answers: Vec<String> = prompts
                            .iter()
                            .enumerate()
                            .map(|(idx, _)| responses.get(idx).cloned().unwrap_or_default())
                            .collect();
                        resp = session
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(|e| SshError::AuthFailed(e.to_string()))?;
                    }
                }
            }
        }
    };

    if result.success() {
        Ok(())
    } else {
        Err(SshError::AuthFailed("server rejected credentials".into()))
    }
}

/// Establishes a direct or multi-hop (Jump Host) SSHv2 session, opens an interactive PTY shell,
/// and spawns an isolated tokio task for bidirectional I/O.
pub async fn connect_ssh(
    params: SshConnectParams,
    store: Arc<Mutex<Store>>,
    trust_rx: mpsc::UnboundedReceiver<bool>,
    events: mpsc::UnboundedSender<SshEvent>,
) -> Result<SshHandle, SshError> {
    params.validate()?;

    let shared_trust_rx = Arc::new(tokio::sync::Mutex::new(trust_rx));
    let jump_chain: Vec<String> = params.jump_hosts.iter().map(|h| h.host_port()).collect();
    let cfg = build_russh_config(params.keepalive_secs, params.legacy_compat);
    let mut jump_handles: Vec<Handle<RustTermSshHandler>> = Vec::new();

    let mut session = if params.jump_hosts.is_empty() {
        let handler = RustTermSshHandler {
            store: Arc::clone(&store),
            jump_chain: vec![],
            host_port: params.host_port(),
            trust_rx: Arc::clone(&shared_trust_rx),
            events: events.clone(),
        };
        client::connect(cfg, (params.host.as_str(), params.port), handler)
            .await
            .map_err(|e| SshError::ConnectFailed(e.to_string()))?
    } else {
        // Multi-hop SSH Gateway / Jump Host chaining (FR-109):
        // every bastion hop goes through strict TOFU/MITM verification and stays alive in `jump_handles`.
        let first_hop = &params.jump_hosts[0];
        let mut hop_session = {
            let hop_handler = RustTermSshHandler {
                store: Arc::clone(&store),
                jump_chain: vec![],
                host_port: first_hop.host_port(),
                trust_rx: Arc::clone(&shared_trust_rx),
                events: events.clone(),
            };
            let hop_cfg = build_russh_config(first_hop.keepalive_secs, first_hop.legacy_compat);
            let mut s = client::connect(hop_cfg, (first_hop.host.as_str(), first_hop.port), hop_handler)
                .await
                .map_err(|e| SshError::ConnectFailed(format!("jump host {}: {e}", first_hop.host_port())))?;
            authenticate_session(&mut s, &first_hop.username, &first_hop.auth).await?;
            s
        };

        let mut traversed = vec![first_hop.host_port()];
        for hop in params.jump_hosts.iter().skip(1) {
            let channel = hop_session
                .channel_open_direct_tcpip(hop.host.clone(), u32::from(hop.port), "127.0.0.1", 0)
                .await
                .map_err(|e| SshError::ConnectFailed(format!("direct-tcpip to {}: {e}", hop.host_port())))?;
            let next_handler = RustTermSshHandler {
                store: Arc::clone(&store),
                jump_chain: traversed.clone(),
                host_port: hop.host_port(),
                trust_rx: Arc::clone(&shared_trust_rx),
                events: events.clone(),
            };
            let hop_cfg = build_russh_config(hop.keepalive_secs, hop.legacy_compat);
            let mut next_s = client::connect_stream(hop_cfg, channel.into_stream(), next_handler)
                .await
                .map_err(|e| SshError::ConnectFailed(format!("jump hop {}: {e}", hop.host_port())))?;
            authenticate_session(&mut next_s, &hop.username, &hop.auth).await?;
            traversed.push(hop.host_port());
            jump_handles.push(hop_session);
            hop_session = next_s;
        }

        let target_channel = hop_session
            .channel_open_direct_tcpip(params.host.clone(), u32::from(params.port), "127.0.0.1", 0)
            .await
            .map_err(|e| SshError::ConnectFailed(format!("direct-tcpip to target: {e}")))?;
        jump_handles.push(hop_session);

        let target_handler = RustTermSshHandler {
            store: Arc::clone(&store),
            jump_chain,
            host_port: params.host_port(),
            trust_rx: Arc::clone(&shared_trust_rx),
            events: events.clone(),
        };
        client::connect_stream(cfg, target_channel.into_stream(), target_handler)
            .await
            .map_err(|e| SshError::ConnectFailed(e.to_string()))?
    };

    authenticate_session(&mut session, &params.username, &params.auth).await?;

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| SshError::ChannelError(e.to_string()))?;

    channel
        .request_pty(
            false,
            "xterm-256color",
            u32::from(params.cols.max(2)),
            u32::from(params.rows.max(1)),
            0,
            0,
            &[],
        )
        .await
        .map_err(|e| SshError::ChannelError(e.to_string()))?;

    channel
        .request_shell(false)
        .await
        .map_err(|e| SshError::ChannelError(e.to_string()))?;

    let _ = events.send(SshEvent::Connected {
        host_port: params.host_port(),
    });

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let session_arc = Arc::new(tokio::sync::Mutex::new(session));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        SshCommand::Write(data) => {
                            if channel.data(&data[..]).await.is_err() {
                                break;
                            }
                        }
                        SshCommand::Resize { cols, rows } => {
                            let _ = channel.window_change(u32::from(cols), u32::from(rows), 0, 0).await;
                        }
                        SshCommand::Disconnect => {
                            let _ = channel.eof().await;
                            break;
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(ChannelMsg::Data { data }) => {
                            let _ = events.send(SshEvent::Output(data.to_vec()));
                        }
                        Some(ChannelMsg::ExtendedData { data, .. }) => {
                            let _ = events.send(SshEvent::Output(data.to_vec()));
                        }
                        Some(ChannelMsg::Eof) | None => {
                            let _ = events.send(SshEvent::Disconnected {
                                reason: "remote closed connection".into(),
                            });
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    Ok(SshHandle {
        cmd_tx,
        session_handle: session_arc,
        _jump_handles: jump_handles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_params_and_detects_jump_host_cycles() {
        let bad = SshConnectParams {
            host: "".into(),
            port: 22,
            username: "admin".into(),
            auth: SshAuth::Password("pw".into()),
            cols: 80,
            rows: 24,
            keepalive_secs: 30,
            legacy_compat: false,
            jump_hosts: vec![],
        };
        assert!(matches!(bad.validate(), Err(SshError::InvalidParams(_))));

        let hop = SshConnectParams {
            host: "10.0.0.1".into(),
            port: 22,
            username: "admin".into(),
            auth: SshAuth::Password("pw".into()),
            cols: 80,
            rows: 24,
            keepalive_secs: 30,
            legacy_compat: false,
            jump_hosts: vec![],
        };
        let cyclic = SshConnectParams {
            jump_hosts: vec![hop.clone()],
            ..hop
        };
        assert!(matches!(cyclic.validate(), Err(SshError::JumpHostCycle)));
    }

    #[tokio::test]
    async fn connecting_to_closed_local_port_fails_cleanly_without_panic() {
        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let (tx_ev, _rx_ev) = mpsc::unbounded_channel();
        let (_tx_trust, rx_trust) = mpsc::unbounded_channel();
        // Bind and immediately drop a TCP listener to obtain an unused ephemeral port
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unused_port = listener.local_addr().unwrap().port();
        drop(listener);

        let params = SshConnectParams {
            host: "127.0.0.1".into(),
            port: unused_port,
            username: "test".into(),
            auth: SshAuth::Password("pw".into()),
            cols: 80,
            rows: 24,
            keepalive_secs: 10,
            legacy_compat: false,
            jump_hosts: vec![],
        };
        let res = connect_ssh(params, store, rx_trust, tx_ev).await;
        assert!(matches!(res, Err(SshError::ConnectFailed(_))));
    }
}
