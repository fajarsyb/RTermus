//! Tauri v2 IPC Command Layer bridging the React/xterm.js UI to `rustterm-core`.
//!
//! Covers all 4 PRD phases:
//! - Phase 1: Vault (Argon2id + AES-256-GCM DEK + Auto-Lock), Folders/Sessions/KnownHosts, Local PTY, SSHv2 + Jump Hosts
//! - Phase 2: Multiplexed SFTP (list, read/write remote text, mkdir, delete, chmod) & OSC 7 CWD sync
//! - Phase 3: Serial RS232, Telnet, SSH Tunnels (-L / -D), MultiExec Broadcast, Snippets/Macros
//! - Phase 4: Built-in Daemons (TFTP/HTTP/Syslog), SSH KeyGen, Subnet Calc & Scanner, Text Diff, X11, Packages, Customizer

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rustterm_core::crypto::{decrypt_secret, encrypt_secret, DataEncryptionKey};
use rustterm_core::customizer::{
    export_encrypted_profile, import_encrypted_profile, WorkspaceProfileBundle, WorkspaceSettings,
};
use rustterm_core::daemons::{
    start_http_server, start_syslog_receiver, start_tftp_server, DaemonLogEvent, RunningDaemon,
};
use rustterm_core::highlighter::highlight_line;
use rustterm_core::logger::SessionLogger;
use rustterm_core::manager::{ActiveSession, SessionManager};
use rustterm_core::packages::{build_install_command, curated_network_packages, CliPackageEntry};
use rustterm_core::platform::{app_data_dir, default_logs_dir, vault_db_path};
use rustterm_core::pty::{spawn_local_pty, PtyConfig};
use rustterm_core::remote_desktop::{detect_local_x11, ExternalCommandSpec, X11Environment};
use rustterm_core::serial::{
    list_serial_ports as core_list_serial_ports, open_serial, SerialConfig, SerialPortInfo,
};
use rustterm_core::sftp::{parse_osc7_cwd, RemoteEntry, SftpClient};
use rustterm_core::ssh::{connect_ssh, SshAuth, SshConnectParams, SshEvent};
use rustterm_core::store::{
    AuthType, Folder, KnownHostRecord, Protocol, SessionRecord, Store, StoredSnippet, StoredTunnel,
};
use rustterm_core::telnet::connect_telnet;
use rustterm_core::tools::{
    calculate_ipv4_subnet, diff_text, generate_ssh_keypair, scan_subnet_ports, DiffLine,
    GeneratedKeyPair, HostScanResult, KeyAlgorithm, SubnetCalculation,
};
use rustterm_core::tunnels::{start_dynamic_socks5_raw, start_local_tunnel_raw, RunningTunnel};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::mpsc;
use uuid::Uuid;

pub struct AppState {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub store: Arc<Mutex<Store>>,
    pub dek: Arc<Mutex<Option<DataEncryptionKey>>>,
    pub last_activity: Arc<Mutex<Instant>>,
    pub autolock_minutes: Arc<Mutex<u64>>,
    pub sessions: Arc<SessionManager>,
    pub pending_trust: Arc<Mutex<HashMap<String, mpsc::UnboundedSender<bool>>>>,
    pub running_tunnels: Arc<Mutex<HashMap<String, RunningTunnel>>>,
    pub running_daemons: Arc<Mutex<HashMap<String, RunningDaemon>>>,
}

impl AppState {
    pub fn open_default() -> Result<Self, String> {
        let data_dir = app_data_dir();
        let logs_dir = default_logs_dir();
        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(&logs_dir).map_err(|e| e.to_string())?;
        let store = Store::open(&vault_db_path()).map_err(|e| e.to_string())?;
        Ok(Self::from_parts(data_dir, logs_dir, store))
    }

    pub fn from_parts(data_dir: PathBuf, logs_dir: PathBuf, store: Store) -> Self {
        Self {
            data_dir,
            logs_dir,
            store: Arc::new(Mutex::new(store)),
            dek: Arc::new(Mutex::new(None)),
            last_activity: Arc::new(Mutex::new(Instant::now())),
            autolock_minutes: Arc::new(Mutex::new(15)),
            sessions: Arc::new(SessionManager::new()),
            pending_trust: Arc::new(Mutex::new(HashMap::new())),
            running_tunnels: Arc::new(Mutex::new(HashMap::new())),
            running_daemons: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn touch(&self) {
        if let Ok(mut guard) = self.last_activity.lock() {
            *guard = Instant::now();
        }
    }

    /// Locks the vault (drops & zeroizes DEK via `ZeroizeOnDrop`) without interrupting active sessions.
    pub fn lock_vault_now(&self) -> bool {
        if let Ok(mut guard) = self.dek.lock() {
            let was_unlocked = guard.is_some();
            *guard = None;
            return was_unlocked;
        }
        false
    }

    pub fn check_idle_autolock(&self) -> bool {
        let timeout_mins = *self.autolock_minutes.lock().expect("autolock mutex");
        if timeout_mins == 0 {
            return false;
        }
        let elapsed = self
            .last_activity
            .lock()
            .expect("activity mutex")
            .elapsed();
        if elapsed >= Duration::from_secs(timeout_mins * 60) {
            return self.lock_vault_now();
        }
        false
    }
}

// =========================================================================
// Event Payloads emitted to Frontend
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct TerminalOutputPayload {
    pub tab_id: String,
    pub data: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostKeyPromptPayload {
    pub tab_id: String,
    pub jump_chain_hash: String,
    pub host_port: String,
    pub key_type: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostKeyMismatchPayload {
    pub tab_id: String,
    pub jump_chain_hash: String,
    pub host_port: String,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatusResponse {
    pub initialized: bool,
    pub unlocked: bool,
    pub autolock_minutes: u64,
}

// =========================================================================
// 1. Vault Lifecycle Commands (FR-104, NFR-002)
// =========================================================================

#[tauri::command]
pub fn vault_status(state: State<'_, AppState>) -> Result<VaultStatusResponse, String> {
    let initialized = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .is_vault_initialized()
        .map_err(|e| e.to_string())?;
    let unlocked = state.dek.lock().map_err(|e| e.to_string())?.is_some();
    let autolock_minutes = *state.autolock_minutes.lock().map_err(|e| e.to_string())?;
    Ok(VaultStatusResponse {
        initialized,
        unlocked,
        autolock_minutes,
    })
}

#[tauri::command]
pub fn vault_init(state: State<'_, AppState>, master_password: String) -> Result<bool, String> {
    if master_password.len() < 8 {
        return Err("Master password must be at least 8 characters".into());
    }
    let dek = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .initialize_vault(&master_password)
        .map_err(|e| e.to_string())?;
    *state.dek.lock().map_err(|e| e.to_string())? = Some(dek);
    state.touch();
    Ok(true)
}

#[tauri::command]
pub fn vault_unlock(state: State<'_, AppState>, master_password: String) -> Result<bool, String> {
    let dek = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .unlock_vault(&master_password)
        .map_err(|e| e.to_string())?;
    *state.dek.lock().map_err(|e| e.to_string())? = Some(dek);
    state.touch();
    Ok(true)
}

#[tauri::command]
pub fn vault_lock(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    let locked = state.lock_vault_now();
    let _ = app.emit("vault:locked", ());
    Ok(locked)
}

#[tauri::command]
pub fn vault_rotate_password(
    state: State<'_, AppState>,
    new_password: String,
) -> Result<bool, String> {
    if new_password.len() < 8 {
        return Err("New master password must be at least 8 characters".into());
    }
    let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
    let dek = dek_guard
        .as_ref()
        .ok_or_else(|| "Vault is locked; unlock before rotating master password".to_string())?;
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .rotate_master_password(dek, &new_password)
        .map_err(|e| e.to_string())?;
    state.touch();
    Ok(true)
}

#[tauri::command]
pub fn set_vault_timeout_minutes(state: State<'_, AppState>, minutes: u64) -> Result<u64, String> {
    *state.autolock_minutes.lock().map_err(|e| e.to_string())? = minutes;
    state.touch();
    Ok(minutes)
}

// =========================================================================
// 2. Folders, Sessions & Known Hosts Commands (FR-103, FR-106)
// =========================================================================

#[tauri::command]
pub fn list_folders(state: State<'_, AppState>) -> Result<Vec<Folder>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_folders()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn create_folder(
    state: State<'_, AppState>,
    parent_id: Option<String>,
    name: String,
    sort_order: Option<i32>,
) -> Result<Folder, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .create_folder(parent_id.as_deref(), &name, sort_order.unwrap_or(0))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_folder(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .delete_folder(&id)
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertSessionInput {
    pub id: Option<String>,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub jump_host_id: Option<String>,
    pub auth_type: AuthType,
    pub ssh_key_id: Option<String>,
    pub plaintext_secret: Option<String>,
    pub legacy_compat: Option<bool>,
    pub options_json: Option<String>,
}

#[tauri::command]
pub fn list_sessions(state: State<'_, AppState>) -> Result<Vec<SessionRecord>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_sessions()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn search_sessions(
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<SessionRecord>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .search_sessions(&query)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn upsert_session(
    state: State<'_, AppState>,
    input: UpsertSessionInput,
) -> Result<SessionRecord, String> {
    state.touch();
    let encrypted_secret = match input.plaintext_secret {
        Some(secret) if !secret.is_empty() => {
            let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
            let dek = dek_guard
                .as_ref()
                .ok_or_else(|| "Vault must be unlocked to store session credentials".to_string())?;
            Some(encrypt_secret(dek, secret.as_bytes()).map_err(|e| e.to_string())?)
        }
        _ => None,
    };

    let now = Utc::now();
    let rec = SessionRecord {
        id: input.id.unwrap_or_else(|| Uuid::new_v4().to_string()),
        folder_id: input.folder_id,
        name: input.name,
        protocol: input.protocol,
        host: input.host,
        port: input.port,
        username: input.username,
        jump_host_id: input.jump_host_id,
        auth_type: input.auth_type,
        ssh_key_id: input.ssh_key_id,
        encrypted_secret,
        legacy_compat: input.legacy_compat.unwrap_or(false),
        options_json: input.options_json.unwrap_or_else(|| "{}".into()),
        created_at: now,
        updated_at: now,
    };

    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .upsert_session(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

#[tauri::command]
pub fn delete_session(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .delete_session(&id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_known_hosts(state: State<'_, AppState>) -> Result<Vec<KnownHostRecord>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_known_hosts()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remove_known_host(
    state: State<'_, AppState>,
    jump_chain_hash: String,
    host_port: String,
) -> Result<bool, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .remove_known_host(&jump_chain_hash, &host_port)
        .map_err(|e| e.to_string())
}

// =========================================================================
// 3. Terminal Sessions: Local PTY, SSHv2 (+ Jump Host), Serial, Telnet, MultiExec
// =========================================================================

fn spawn_output_pump(
    app: AppHandle,
    tab_id: String,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    syntax_highlight: bool,
    mut logger: Option<SessionLogger>,
) {
    tokio::spawn(async move {
        while let Some(chunk) = rx.recv().await {
            if let Some(ref mut log) = logger {
                let _ = log.write_chunk(&chunk);
            }
            let cwd = parse_osc7_cwd(&chunk);
            let text = String::from_utf8_lossy(&chunk);
            let rendered = highlight_line(&text, syntax_highlight);
            let _ = app.emit(
                "terminal:output",
                TerminalOutputPayload {
                    tab_id: tab_id.clone(),
                    data: rendered,
                    cwd,
                },
            );
        }
        let _ = app.emit("terminal:closed", tab_id);
    });
}

#[tauri::command]
pub fn open_local_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: Option<String>,
    shell: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
    syntax_highlight: Option<bool>,
    logging_enabled: Option<bool>,
) -> Result<String, String> {
    let tid = tab_id.unwrap_or_else(|| format!("pty-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();

    let handle = spawn_local_pty(
        PtyConfig {
            shell,
            cols: cols.unwrap_or(100),
            rows: rows.unwrap_or(30),
            cwd: None,
        },
        tx,
    )
    .map_err(|e| e.to_string())?;

    let logger = if logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &tid).ok()
    } else {
        None
    };

    state
        .sessions
        .insert(tid.clone(), ActiveSession::Pty(handle));
    spawn_output_pump(app, tid.clone(), rx, syntax_highlight.unwrap_or(true), logger);
    Ok(tid)
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenSshTabInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub saved_session_id: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub legacy_compat: Option<bool>,
    pub syntax_highlight: Option<bool>,
    pub logging_enabled: Option<bool>,
}

#[tauri::command]
pub async fn open_ssh_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    input: OpenSshTabInput,
) -> Result<String, String> {
    state.touch();
    let tid = input
        .tab_id
        .unwrap_or_else(|| format!("ssh-{}", Uuid::new_v4()));

    let auth = if let Some(ref key_path) = input.private_key_path {
        SshAuth::PrivateKeyFile {
            path: PathBuf::from(key_path),
            passphrase: input.private_key_passphrase.clone(),
        }
    } else if let Some(ref pw) = input.password {
        SshAuth::Password(pw.clone())
    } else if let Some(ref sid) = input.saved_session_id {
        let maybe_rec = state
            .store
            .lock()
            .map_err(|e| e.to_string())?
            .get_session(sid)
            .map_err(|e| e.to_string())?;
        if let Some(rec) = maybe_rec {
            if let Some(blob) = rec.encrypted_secret {
                let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
                let dek = dek_guard
                    .as_ref()
                    .ok_or_else(|| "Vault is locked; unlock to use saved credentials".to_string())?;
                let plain = decrypt_secret(dek, &blob).map_err(|e| e.to_string())?;
                SshAuth::Password(String::from_utf8_lossy(&plain).into_owned())
            } else {
                return Err("No credentials provided for SSH session".into());
            }
        } else {
            return Err("Saved session not found".into());
        }
    } else {
        return Err("Provide either password, private_key_path, or saved_session_id".into());
    };

    let params = SshConnectParams {
        host: input.host.clone(),
        port: input.port,
        username: input.username.clone(),
        auth,
        cols: input.cols.unwrap_or(100),
        rows: input.rows.unwrap_or(30),
        keepalive_secs: 30,
        legacy_compat: input.legacy_compat.unwrap_or(false),
        jump_hosts: vec![],
    };

    let (trust_tx, trust_rx) = mpsc::unbounded_channel();
    state
        .pending_trust
        .lock()
        .map_err(|e| e.to_string())?
        .insert(tid.clone(), trust_tx);

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let app_events = app.clone();
    let tab_events = tid.clone();
    let highlight_on = input.syntax_highlight.unwrap_or(true);
    let mut logger = if input.logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &input.host).ok()
    } else {
        None
    };

    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                SshEvent::Output(bytes) => {
                    if let Some(ref mut log) = logger {
                        let _ = log.write_chunk(&bytes);
                    }
                    let cwd = parse_osc7_cwd(&bytes);
                    let text = String::from_utf8_lossy(&bytes);
                    let rendered = highlight_line(&text, highlight_on);
                    let _ = app_events.emit(
                        "terminal:output",
                        TerminalOutputPayload {
                            tab_id: tab_events.clone(),
                            data: rendered,
                            cwd,
                        },
                    );
                }
                SshEvent::HostKeyPrompt {
                    jump_chain_hash,
                    host_port,
                    key_type,
                    fingerprint,
                } => {
                    let _ = app_events.emit(
                        "ssh:host_key_prompt",
                        HostKeyPromptPayload {
                            tab_id: tab_events.clone(),
                            jump_chain_hash,
                            host_port,
                            key_type,
                            fingerprint,
                        },
                    );
                }
                SshEvent::HostKeyMismatch {
                    jump_chain_hash,
                    host_port,
                    expected,
                    actual,
                } => {
                    let _ = app_events.emit(
                        "ssh:host_key_mismatch",
                        HostKeyMismatchPayload {
                            tab_id: tab_events.clone(),
                            jump_chain_hash,
                            host_port,
                            expected,
                            actual,
                        },
                    );
                }
                SshEvent::Connected { host_port } => {
                    let _ = app_events.emit("ssh:connected", (tab_events.clone(), host_port));
                }
                SshEvent::Disconnected { reason } => {
                    let _ = app_events.emit("terminal:closed", (tab_events.clone(), reason));
                }
            }
        }
    });

    let res = connect_ssh(params, Arc::clone(&state.store), trust_rx, ev_tx).await;
    let _ = state
        .pending_trust
        .lock()
        .map(|mut m| m.remove(&tid));

    let handle = res.map_err(|e| e.to_string())?;
    state
        .sessions
        .insert(tid.clone(), ActiveSession::Ssh(handle));
    Ok(tid)
}

#[tauri::command]
pub fn respond_host_key(
    state: State<'_, AppState>,
    tab_id: String,
    trust: bool,
) -> Result<bool, String> {
    let guard = state.pending_trust.lock().map_err(|e| e.to_string())?;
    if let Some(tx) = guard.get(&tab_id) {
        tx.send(trust).map_err(|e| e.to_string())?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub fn list_serial_ports() -> Vec<SerialPortInfo> {
    core_list_serial_ports()
}

#[tauri::command]
pub fn open_serial_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: Option<String>,
    config: SerialConfig,
    syntax_highlight: Option<bool>,
) -> Result<String, String> {
    let tid = tab_id.unwrap_or_else(|| format!("serial-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = open_serial(config, tx).map_err(|e| e.to_string())?;
    state
        .sessions
        .insert(tid.clone(), ActiveSession::Serial(handle));
    spawn_output_pump(app, tid.clone(), rx, syntax_highlight.unwrap_or(true), None);
    Ok(tid)
}

#[tauri::command]
pub async fn open_telnet_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: Option<String>,
    host: String,
    port: u16,
    syntax_highlight: Option<bool>,
) -> Result<String, String> {
    let tid = tab_id.unwrap_or_else(|| format!("telnet-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = connect_telnet(&host, port, tx)
        .await
        .map_err(|e| e.to_string())?;
    state.sessions.insert(
        tid.clone(),
        ActiveSession::Channel {
            write_tx: handle.into_channel(),
            resize_tx: None,
        },
    );
    spawn_output_pump(app, tid.clone(), rx, syntax_highlight.unwrap_or(true), None);
    Ok(tid)
}

#[tauri::command]
pub fn tab_write(state: State<'_, AppState>, tab_id: String, data: String) -> Result<(), String> {
    state.touch();
    state
        .sessions
        .write(&tab_id, data.as_bytes())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn tab_broadcast(
    state: State<'_, AppState>,
    tab_ids: Vec<String>,
    data: String,
) -> Vec<(String, Option<String>)> {
    state.touch();
    state
        .sessions
        .broadcast(&tab_ids, data.as_bytes())
        .into_iter()
        .map(|(id, r)| (id, r.err().map(|e| e.to_string())))
        .collect()
}

#[tauri::command]
pub fn tab_resize(
    state: State<'_, AppState>,
    tab_id: String,
    cols: u16,
    rows: u16,
) -> Result<(), String> {
    state
        .sessions
        .resize(&tab_id, cols, rows)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn tab_close(state: State<'_, AppState>, tab_id: String) -> Result<(), String> {
    state.sessions.close(&tab_id).map_err(|e| e.to_string())
}

// =========================================================================
// 4. Multiplexed SFTP Commands (FR-201..FR-205)
// =========================================================================

async fn open_tab_sftp(state: &AppState, tab_id: &str) -> Result<SftpClient, String> {
    let handle = state
        .sessions
        .get_ssh_raw_handle(tab_id)
        .ok_or_else(|| format!("Tab '{tab_id}' is not an active SSH session"))?;
    SftpClient::open_from_raw(handle)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_list_dir(
    state: State<'_, AppState>,
    tab_id: String,
    path: String,
) -> Result<Vec<RemoteEntry>, String> {
    let client = open_tab_sftp(&state, &tab_id).await?;
    client.list_dir(&path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_read_text(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<String, String> {
    let client = open_tab_sftp(&state, &tab_id).await?;
    client
        .read_text(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_write_text(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    content: String,
) -> Result<(), String> {
    let client = open_tab_sftp(&state, &tab_id).await?;
    client
        .write_text(&remote_path, &content)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_mkdir(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = open_tab_sftp(&state, &tab_id).await?;
    client.mkdir(&remote_path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_delete_file(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = open_tab_sftp(&state, &tab_id).await?;
    client
        .delete_file(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

// =========================================================================
// 5. Tunnels & Snippets (FR-303, FR-305)
// =========================================================================

#[tauri::command]
pub fn list_tunnels(state: State<'_, AppState>) -> Result<Vec<StoredTunnel>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_tunnels()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn start_tunnel(
    state: State<'_, AppState>,
    tunnel_id: String,
    ssh_tab_id: String,
    mode: String,
    local_bind: String,
    remote_host: Option<String>,
    remote_port: Option<u16>,
) -> Result<String, String> {
    let handle = state
        .sessions
        .get_ssh_raw_handle(&ssh_tab_id)
        .ok_or_else(|| format!("SSH tab '{ssh_tab_id}' not active"))?;

    let running = match mode.as_str() {
        "local" => start_local_tunnel_raw(
            handle,
            &local_bind,
            remote_host.unwrap_or_else(|| "127.0.0.1".into()),
            remote_port.unwrap_or(80),
        )
        .await
        .map_err(|e| e.to_string())?,
        "dynamic" => start_dynamic_socks5_raw(handle, &local_bind)
            .await
            .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported tunnel mode: {other}")),
    };

    let bound = running
        .local_addr
        .map(|a| a.to_string())
        .unwrap_or(local_bind);
    state
        .running_tunnels
        .lock()
        .map_err(|e| e.to_string())?
        .insert(tunnel_id, running);
    Ok(bound)
}

#[tauri::command]
pub fn stop_tunnel(state: State<'_, AppState>, tunnel_id: String) -> Result<bool, String> {
    let removed = state
        .running_tunnels
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&tunnel_id);
    Ok(removed.is_some())
}

#[tauri::command]
pub fn list_snippets(state: State<'_, AppState>) -> Result<Vec<StoredSnippet>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_snippets()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn upsert_snippet(
    state: State<'_, AppState>,
    snippet: StoredSnippet,
) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .upsert_snippet(&snippet)
        .map_err(|e| e.to_string())
}

// =========================================================================
// 6. Phase 4: Daemons, Tools, Diff, X11, Packages & Customizer (FR-401..FR-409)
// =========================================================================

#[tauri::command]
pub async fn start_daemon(
    app: AppHandle,
    state: State<'_, AppState>,
    kind: String,
    bind: String,
    root_dir: Option<String>,
) -> Result<String, String> {
    let (log_tx, mut log_rx) = mpsc::unbounded_channel::<DaemonLogEvent>();
    let app_logs = app.clone();
    tokio::spawn(async move {
        while let Some(ev) = log_rx.recv().await {
            let _ = app_logs.emit("daemon:log", ev);
        }
    });

    let root = root_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| state.data_dir.join("daemon-root"));
    let _ = std::fs::create_dir_all(&root);

    let daemon = match kind.to_lowercase().as_str() {
        "tftp" => start_tftp_server(&bind, root, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        "http" => start_http_server(&bind, root, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        "syslog" => start_syslog_receiver(&bind, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported daemon kind: {other}")),
    };

    let bound = daemon.bind_addr.to_string();
    state
        .running_daemons
        .lock()
        .map_err(|e| e.to_string())?
        .insert(kind.to_lowercase(), daemon);
    Ok(bound)
}

#[tauri::command]
pub fn stop_daemon(state: State<'_, AppState>, kind: String) -> Result<bool, String> {
    let removed = state
        .running_daemons
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&kind.to_lowercase());
    Ok(removed.is_some())
}

#[tauri::command]
pub fn generate_ssh_key(
    algorithm: KeyAlgorithm,
    comment: String,
    passphrase: Option<String>,
) -> Result<GeneratedKeyPair, String> {
    generate_ssh_keypair(algorithm, &comment, passphrase.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn calculate_subnet(cidr: String) -> Result<SubnetCalculation, String> {
    calculate_ipv4_subnet(&cidr).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn scan_subnet(
    cidr: String,
    ports: Vec<u16>,
    timeout_ms: Option<u64>,
) -> Result<Vec<HostScanResult>, String> {
    let target_ports = if ports.is_empty() {
        vec![22, 23, 80, 443, 3389]
    } else {
        ports
    };
    scan_subnet_ports(&cidr, &target_ports, timeout_ms.unwrap_or(250), 64)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn diff_text_cmd(old_text: String, new_text: String) -> Vec<DiffLine> {
    diff_text(&old_text, &new_text)
}

#[tauri::command]
pub fn detect_x11() -> X11Environment {
    detect_local_x11()
}

#[derive(Debug, Clone, Serialize)]
pub struct PackageCatalogItem {
    pub entry: CliPackageEntry,
    pub install_cmd: ExternalCommandSpec,
}

#[tauri::command]
pub fn list_packages() -> Vec<PackageCatalogItem> {
    curated_network_packages()
        .into_iter()
        .map(|entry| {
            let install_cmd = build_install_command(&entry);
            PackageCatalogItem { entry, install_cmd }
        })
        .collect()
}

#[tauri::command]
pub fn export_profile_bundle(
    state: State<'_, AppState>,
    profile_name: String,
    passphrase: String,
    strip_secrets: bool,
) -> Result<String, String> {
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    let bytes = export_encrypted_profile(
        &guard,
        &profile_name,
        WorkspaceSettings::default(),
        vec![],
        &passphrase,
        strip_secrets,
    )
    .map_err(|e| e.to_string())?;
    Ok(B64.encode(bytes))
}

#[tauri::command]
pub fn import_profile_bundle(
    state: State<'_, AppState>,
    bundle_b64: String,
    passphrase: String,
) -> Result<WorkspaceProfileBundle, String> {
    let bytes = B64.decode(bundle_b64).map_err(|e| e.to_string())?;
    let guard = state.store.lock().map_err(|e| e.to_string())?;
    import_encrypted_profile(&guard, &bytes, &passphrase).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> AppState {
        let store = Store::open_in_memory().expect("in-memory store");
        AppState::from_parts(app_data_dir(), default_logs_dir(), store)
    }

    #[test]
    fn app_state_locks_vault_without_dropping_active_sessions() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("SuperSecret#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        let (tx, mut rx) = mpsc::unbounded_channel();
        state.sessions.insert(
            "tab-live".into(),
            ActiveSession::Channel {
                write_tx: tx,
                resize_tx: None,
            },
        );

        // Lock vault: DEK must be cleared, but live terminal tab stays operational!
        assert!(state.lock_vault_now());
        assert!(state.dek.lock().unwrap().is_none());
        state.sessions.write("tab-live", b"still running\n").unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"still running\n");
    }

    #[test]
    fn idle_autolock_triggers_when_elapsed_exceeds_timeout() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("MasterKey#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);
        *state.autolock_minutes.lock().unwrap() = 1;
        *state.last_activity.lock().unwrap() = Instant::now() - Duration::from_secs(120);

        assert!(state.check_idle_autolock());
        assert!(state.dek.lock().unwrap().is_none());
    }
}
