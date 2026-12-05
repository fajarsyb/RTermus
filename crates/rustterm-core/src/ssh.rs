//! Pure-Rust async SSHv2 client built on `russh` with:
//! - Jump-host-scoped TOFU & MITM host key verification on EVERY hop (FR-106)
//! - Password, Private Key (file with `~` expansion or vault PEM), SSH Agent & Keyboard-Interactive auth (FR-105)
//! - Opt-in Legacy Network Device compatibility profile for Cisco IOS (FR-105)
//! - Multi-hop SSH Gateway / Jump Host chaining via `direct-tcpip` (FR-109)
//! - Concurrent RwLock handle multiplexing for SFTP & Local/Remote/Dynamic Tunnels (FR-201, FR-303)

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, Config, Handle, Handler, KeyboardInteractiveAuthResponse, Msg};
use russh::keys::{decode_secret_key, load_secret_key, ssh_key, PrivateKeyWithHashAlg};
use russh::{Channel, ChannelMsg};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, RwLock};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::known_hosts::{trust_host_key, verify_host_key, HostKeyDecision};
use crate::store::Store;

pub type SharedSshClientHandle = Arc<RwLock<Handle<RustTermSshHandler>>>;
pub type RemoteForwardTable = Arc<Mutex<HashMap<u32, String>>>;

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

/// Expands a leading `~` or `~/` to the current user's OS home directory across macOS, Linux, and Windows.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" || s.starts_with("~/") || s.starts_with("~\\") {
        if let Some(base) = directories::BaseDirs::new() {
            if s.len() <= 2 {
                return base.home_dir().to_path_buf();
            }
            return base.home_dir().join(&s[2..]);
        }
    }
    path.to_path_buf()
}

#[derive(Clone)]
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
    Agent,
    KeyboardInteractive {
        responses: Vec<String>,
    },
}

impl Drop for SshAuth {
    fn drop(&mut self) {
        match self {
            SshAuth::Password(pw) => pw.zeroize(),
            SshAuth::PrivateKeyFile { passphrase, .. } => {
                if let Some(pw) = passphrase {
                    pw.zeroize();
                }
            }
            SshAuth::PrivateKeyPem { pem, passphrase } => {
                pem.zeroize();
                if let Some(pw) = passphrase {
                    pw.zeroize();
                }
            }
            SshAuth::Agent => {}
            SshAuth::KeyboardInteractive { responses } => {
                for r in responses {
                    r.zeroize();
                }
            }
        }
    }
}

impl std::fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshAuth::Password(_) => f.write_str("SshAuth::Password([REDACTED])"),
            SshAuth::PrivateKeyFile { path, passphrase } => f
                .debug_struct("SshAuth::PrivateKeyFile")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            SshAuth::PrivateKeyPem { passphrase, .. } => f
                .debug_struct("SshAuth::PrivateKeyPem")
                .field("pem", &"[REDACTED]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            SshAuth::Agent => f.write_str("SshAuth::Agent"),
            SshAuth::KeyboardInteractive { responses } => f
                .debug_struct("SshAuth::KeyboardInteractive")
                .field("responses_count", &responses.len())
                .finish(),
        }
    }
}

#[derive(Clone)]
pub struct SshConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub cols: u16,
    pub rows: u16,
    pub keepalive_secs: u64,
    pub legacy_compat: bool,
    /// When true, unrecognized SSH host keys are rejected automatically without prompting.
    pub strict_tofu: bool,
    /// Ordered list of intermediate SSH gateways (bastion hop 1 -> hop N) for FR-109.
    pub jump_hosts: Vec<SshConnectParams>,
}

impl std::fmt::Debug for SshConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshConnectParams")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("legacy_compat", &self.legacy_compat)
            .field("jump_hosts_len", &self.jump_hosts.len())
            .finish()
    }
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

/// Correlated per-hop host-key verification challenge carrying a single-use `oneshot` responder.
pub struct HostKeyChallenge {
    pub challenge_id: String,
    pub jump_chain_hash: String,
    pub host_port: String,
    pub key_type: String,
    pub fingerprint: String,
    pub responder: oneshot::Sender<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SshEvent {
    Output(Vec<u8>),
    HostKeyPrompt {
        challenge_id: String,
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
    session_handle: SharedSshClientHandle,
    remote_forwards: RemoteForwardTable,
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

    pub fn raw_handle(&self) -> SharedSshClientHandle {
        Arc::clone(&self.session_handle)
    }

    pub fn remote_forwards(&self) -> RemoteForwardTable {
        Arc::clone(&self.remote_forwards)
    }
}

pub struct RustTermSshHandler {
    store: Arc<Mutex<Store>>,
    jump_chain: Vec<String>,
    host_port: String,
    challenge_tx: mpsc::UnboundedSender<HostKeyChallenge>,
    events: mpsc::UnboundedSender<SshEvent>,
    remote_forwards: RemoteForwardTable,
    strict_tofu: bool,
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
                if self.strict_tofu {
                    let _ = self.events.send(SshEvent::HostKeyMismatch {
                        jump_chain_hash,
                        host_port,
                        expected: "Strict TOFU enabled (pre-trusted host key required)".into(),
                        actual: fingerprint_sha256,
                    });
                    return Ok(false);
                }
                let challenge_id = Uuid::new_v4().to_string();
                let (resp_tx, resp_rx) = oneshot::channel();
                if self
                    .challenge_tx
                    .send(HostKeyChallenge {
                        challenge_id: challenge_id.clone(),
                        jump_chain_hash: jump_chain_hash.clone(),
                        host_port: host_port.clone(),
                        key_type: key_type.clone(),
                        fingerprint: fingerprint_sha256.clone(),
                        responder: resp_tx,
                    })
                    .is_err()
                {
                    return Ok(false);
                }
                let _ = self.events.send(SshEvent::HostKeyPrompt {
                    challenge_id,
                    jump_chain_hash,
                    host_port: host_port.clone(),
                    key_type: key_type.clone(),
                    fingerprint: fingerprint_sha256,
                });
                // Bound user prompt wait so abandoned prompts never hang tasks indefinitely
                let trusted = tokio::time::timeout(Duration::from_secs(120), resp_rx)
                    .await
                    .ok()
                    .and_then(|res| res.ok())
                    .unwrap_or(false);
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

    /// Handles incoming Remote Port Forwarding (`-R`) connections from the remote SSH server (FR-303).
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = {
            let guard = self.remote_forwards.lock().expect("remote_forwards mutex");
            guard.get(&connected_port).cloned()
        };
        if let Some(local_target) = target {
            tokio::spawn(async move {
                if let Ok(mut local_stream) = tokio::net::TcpStream::connect(&local_target).await {
                    let mut remote_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut remote_stream, &mut local_stream).await;
                }
            });
        }
        Ok(())
    }
}

pub fn build_russh_config(keepalive_secs: u64, legacy_compat: bool) -> Arc<Config> {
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
        // Explicit opt-in compatibility profile for legacy Cisco IOS / network appliances (FR-105)
        let mut kex = russh::Preferred::DEFAULT.kex.to_vec();
        if !kex.contains(&russh::kex::DH_G14_SHA1) {
            kex.push(russh::kex::DH_G14_SHA1);
        }
        if !kex.contains(&russh::kex::DH_G1_SHA1) {
            kex.push(russh::kex::DH_G1_SHA1);
        }
        let mut keys = russh::Preferred::DEFAULT.key.to_vec();
        let legacy_rsa = ssh_key::Algorithm::Rsa { hash: None };
        if !keys.contains(&legacy_rsa) {
            keys.push(legacy_rsa);
        }
        cfg.preferred = russh::Preferred {
            kex: Cow::Owned(kex),
            key: Cow::Owned(keys),
            ..russh::Preferred::DEFAULT
        };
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
            let expanded = expand_tilde(path);
            let key = load_secret_key(&expanded, passphrase.as_deref())
                .map_err(|e| SshError::AuthFailed(format!("failed loading key '{}': {e}", expanded.display())))?;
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
        SshAuth::Agent => {
            #[cfg(unix)]
            {
                let mut agent = russh::keys::agent::client::AgentClient::connect_env()
                    .await
                    .map_err(|e| SshError::AuthFailed(format!("SSH agent unavailable: {e}")))?;
                let identities = agent
                    .request_identities()
                    .await
                    .map_err(|e| SshError::AuthFailed(format!("SSH agent identities failed: {e}")))?;
                let hash_alg = session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| SshError::AuthFailed(e.to_string()))?
                    .flatten();
                let mut authed = false;
                for pubkey in identities {
                    if let Ok(res) = session
                        .authenticate_publickey_with(username, pubkey, hash_alg, &mut agent)
                        .await
                    {
                        if res.success() {
                            authed = true;
                            break;
                        }
                    }
                }
                if authed {
                    AuthResult::Success
                } else {
                    return Err(SshError::AuthFailed("SSH agent had no accepted identities".into()));
                }
            }
            #[cfg(not(unix))]
            {
                return Err(SshError::AuthFailed(
                    "SSH Agent auth on this OS requires key import or private key file".into(),
                ));
            }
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

/// Authenticates a direct or multi-hop (Jump Host) SSHv2 transport session without
/// opening a PTY/shell channel (shared by interactive SSH and standalone SFTP).
async fn establish_ssh_transport(
    params: &SshConnectParams,
    store: Arc<Mutex<Store>>,
    challenge_tx: mpsc::UnboundedSender<HostKeyChallenge>,
    events: mpsc::UnboundedSender<SshEvent>,
) -> Result<
    (
        Handle<RustTermSshHandler>,
        Vec<Handle<RustTermSshHandler>>,
        RemoteForwardTable,
    ),
    SshError,
> {
    params.validate()?;

    let remote_forwards: RemoteForwardTable = Arc::new(Mutex::new(HashMap::new()));
    let jump_chain: Vec<String> = params.jump_hosts.iter().map(|h| h.host_port()).collect();
    let cfg = build_russh_config(params.keepalive_secs, params.legacy_compat);
    let mut jump_handles: Vec<Handle<RustTermSshHandler>> = Vec::new();

    let mut session = if params.jump_hosts.is_empty() {
        let handler = RustTermSshHandler {
            store: Arc::clone(&store),
            jump_chain: vec![],
            host_port: params.host_port(),
            challenge_tx: challenge_tx.clone(),
            events: events.clone(),
            remote_forwards: Arc::clone(&remote_forwards),
            strict_tofu: params.strict_tofu,
        };
        client::connect(cfg, (params.host.as_str(), params.port), handler)
            .await
            .map_err(|e| SshError::ConnectFailed(e.to_string()))?
    } else {
        let first_hop = &params.jump_hosts[0];
        let mut hop_session = {
            let hop_handler = RustTermSshHandler {
                store: Arc::clone(&store),
                jump_chain: vec![],
                host_port: first_hop.host_port(),
                challenge_tx: challenge_tx.clone(),
                events: events.clone(),
                remote_forwards: Arc::new(Mutex::new(HashMap::new())),
                strict_tofu: first_hop.strict_tofu || params.strict_tofu,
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
                challenge_tx: challenge_tx.clone(),
                events: events.clone(),
                remote_forwards: Arc::new(Mutex::new(HashMap::new())),
                strict_tofu: hop.strict_tofu || params.strict_tofu,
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
            challenge_tx,
            events: events.clone(),
            remote_forwards: Arc::clone(&remote_forwards),
            strict_tofu: params.strict_tofu,
        };
        client::connect_stream(cfg, target_channel.into_stream(), target_handler)
            .await
            .map_err(|e| SshError::ConnectFailed(e.to_string()))?
    };

    authenticate_session(&mut session, &params.username, &params.auth).await?;
    Ok((session, jump_handles, remote_forwards))
}

/// Establishes an SSHv2 transport session dedicated to SFTP (does not request a PTY/shell),
/// allowing connections to `ForceCommand internal-sftp` / SFTP-only accounts as well as standard hosts.
pub async fn connect_ssh_sftp_only(
    params: SshConnectParams,
    store: Arc<Mutex<Store>>,
    challenge_tx: mpsc::UnboundedSender<HostKeyChallenge>,
    events: mpsc::UnboundedSender<SshEvent>,
) -> Result<SshHandle, SshError> {
    let (session, jump_handles, remote_forwards) =
        establish_ssh_transport(&params, store, challenge_tx, events.clone()).await?;

    let _ = events.send(SshEvent::Connected {
        host_port: params.host_port(),
    });

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let session_arc = Arc::new(RwLock::new(session));
    let session_for_close = Arc::clone(&session_arc);

    tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            if matches!(cmd, SshCommand::Disconnect) {
                let _ = session_for_close
                    .write()
                    .await
                    .disconnect(russh::Disconnect::ByApplication, "closed", "en")
                    .await;
                break;
            }
        }
    });

    Ok(SshHandle {
        cmd_tx,
        session_handle: session_arc,
        remote_forwards,
        _jump_handles: jump_handles,
    })
}

/// Establishes a direct or multi-hop (Jump Host) SSHv2 session, opens an interactive PTY shell,
/// and spawns an isolated tokio task for bidirectional I/O.
pub async fn connect_ssh(
    params: SshConnectParams,
    store: Arc<Mutex<Store>>,
    challenge_tx: mpsc::UnboundedSender<HostKeyChallenge>,
    events: mpsc::UnboundedSender<SshEvent>,
) -> Result<SshHandle, SshError> {
    let (session, jump_handles, remote_forwards) =
        establish_ssh_transport(&params, store, challenge_tx, events.clone()).await?;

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
    let session_arc = Arc::new(RwLock::new(session));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        let _ = channel.eof().await;
                        break;
                    };
                    match cmd {
                        SshCommand::Write(data) => {
                            if let Err(e) = channel.data(&data[..]).await {
                                let _ = events.send(SshEvent::Disconnected {
                                    reason: format!("channel write error: {e}"),
                                });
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
                        Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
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
        remote_forwards,
        _jump_handles: jump_handles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets_and_legacy_compat_adds_cisco_kex() {
        let auth = SshAuth::Password("TopSecretPw99!".into());
        let dbg = format!("{auth:?}");
        assert!(!dbg.contains("TopSecretPw99!"));
        assert!(dbg.contains("REDACTED"));

        let legacy = build_russh_config(30, true);
        assert!(legacy.preferred.kex.contains(&russh::kex::DH_G14_SHA1));
        assert!(legacy.preferred.key.contains(&ssh_key::Algorithm::Rsa { hash: None }));

        let expanded = expand_tilde(Path::new("~/.ssh/id_ed25519"));
        assert!(!expanded.to_string_lossy().starts_with('~'));
    }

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
            strict_tofu: false,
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
            strict_tofu: false,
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
        let (tx_challenge, _rx_challenge) = mpsc::unbounded_channel();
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
            strict_tofu: false,
            jump_hosts: vec![],
        };
        let res = connect_ssh(params, store, tx_challenge, tx_ev).await;
        assert!(matches!(res, Err(SshError::ConnectFailed(_))));
    }

    #[tokio::test]
    async fn host_key_challenge_uses_correlated_oneshot_and_strict_tofu_rejects_unknown() {
        use russh::keys::ssh_key::{Algorithm, PrivateKey};

        let store = Arc::new(Mutex::new(Store::open_in_memory().unwrap()));
        let key1 = PrivateKey::random(&mut rand::rngs::OsRng, Algorithm::Ed25519).unwrap();
        let pub1 = key1.public_key().clone();

        // 1. Strict TOFU rejects unknown host keys immediately without sending a prompt challenge
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let (ch_tx, mut ch_rx) = mpsc::unbounded_channel::<HostKeyChallenge>();
        let mut strict_handler = RustTermSshHandler {
            store: Arc::clone(&store),
            jump_chain: vec![],
            host_port: "192.0.2.50:22".into(),
            challenge_tx: ch_tx.clone(),
            events: ev_tx.clone(),
            remote_forwards: Arc::new(Mutex::new(HashMap::new())),
            strict_tofu: true,
        };
        assert!(!strict_handler.check_server_key(&pub1).await.unwrap());
        assert!(ch_rx.try_recv().is_err(), "strict TOFU must not emit interactive challenge");

        // 2. Non-strict TOFU issues correlated challenge_id oneshot responder
        let mut interactive_handler = RustTermSshHandler {
            store: Arc::clone(&store),
            jump_chain: vec![],
            host_port: "192.0.2.50:22".into(),
            challenge_tx: ch_tx,
            events: ev_tx,
            remote_forwards: Arc::new(Mutex::new(HashMap::new())),
            strict_tofu: false,
        };
        let check_task = tokio::spawn(async move { interactive_handler.check_server_key(&pub1).await.unwrap() });
        let challenge = ch_rx.recv().await.unwrap();
        assert!(!challenge.challenge_id.is_empty());
        assert_eq!(challenge.host_port, "192.0.2.50:22");
        let _ = challenge.responder.send(true);
        assert!(check_task.await.unwrap());

        // Event stream carried the matching challenge_id
        let mut saw_matching_id = false;
        while let Ok(ev) = ev_rx.try_recv() {
            if let SshEvent::HostKeyPrompt { challenge_id, .. } = ev {
                if challenge_id == challenge.challenge_id {
                    saw_matching_id = true;
                }
            }
        }
        assert!(saw_matching_id);
    }
}
