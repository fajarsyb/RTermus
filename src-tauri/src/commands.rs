//! Tauri v2 IPC Command Layer bridging the React/xterm.js UI to `rustterm-core`.
//!
//! Hardened against audit findings:
//! - Non-blocking async `spawn_blocking` for Argon2id & RSA KeyGen (never freezes UI thread)
//! - Redacted `Debug` + `Zeroize` on all secret-bearing inputs
//! - Preserves encrypted credentials on session edit unless explicitly cleared
//! - Full multi-hop `jump_host_id` resolution & `AuthType` dispatch (Password, KeyFile, ImportedKey, Agent, KbdInt)
//! - Cached multiplexed `SftpClient` per SSH tab + Local (`-L`), Remote (`-R`), Dynamic (`-D`) tunnels
//! - Stateful UTF-8 stream decoder + ~12ms terminal frame coalescing + unified `terminal:closed` event

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::Utc;
use rustterm_core::crypto::{
    decrypt_secret, derive_master_key, encrypt_secret, generate_dek, generate_salt, unwrap_dek,
    wrap_dek, DataEncryptionKey,
};
use rustterm_core::customizer::{
    apply_profile_bundle_import, build_profile_bundle_snapshot, import_plain_json_profile,
    seal_profile_bundle, unseal_profile_bundle, ImportSummary, WorkspaceSettings,
    MIN_EXPORT_PASSPHRASE_LEN,
};
use rustterm_core::daemons::{
    generate_ephemeral_ftp_password, start_ftp_server_with_root, start_http_server,
    start_syslog_receiver, start_tftp_server, DaemonLogEvent, RunningDaemon,
};
use rustterm_core::ftp::{FtpClient, FtpConnectParams, FtpError};
use rustterm_core::highlighter::highlight_line;
use rustterm_core::local_fs::{
    default_local_dirs, list_local_dir, safe_download_target, DefaultLocalDirs, LocalEntry,
};
use rustterm_core::logger::{sanitize_log_filename, SessionLogger};
use rustterm_core::macros::{run_macro_with_progress, MacroDefinition, MacroError};
use rustterm_core::manager::{ActiveSession, SessionManager};
use rustterm_core::packages::{build_install_command, curated_network_packages, CliPackageEntry};
use rustterm_core::platform::{
    app_data_dir, default_logs_dir, set_private_dir_perms, set_private_file_perms, vault_db_path,
};
use rustterm_core::pty::{spawn_local_pty, PtyConfig};
use rustterm_core::remote_desktop::{
    build_external_xdmcp_command, build_rdp_command_with_options, build_vnc_command_with_options,
    detect_local_x11, detect_remote_client, probe_rdp, probe_vnc, probe_xdmcp,
    spawn_external_command, write_temp_rdp_file, ExternalCommandSpec, RdpLaunchOptions,
    RemoteClientStatus, RemoteProbeResult, VncLaunchOptions, X11Environment, XdmcpLaunchOptions,
    XdmcpMode,
};
use rustterm_core::remote_viewer::{
    format_colon_fingerprint, parse_dom_key, parse_special_combo, run_rdp_viewer, run_vnc_viewer,
    RdpViewerParams, ViewerEvent, ViewerInputEvent, ViewerMouseButton, VncViewerParams,
};
use rustterm_core::rsh::{connect_rsh, RshConfig};
use rustterm_core::serial::{
    list_serial_ports as core_list_serial_ports, open_serial, SerialConfig, SerialPortInfo,
};
use rustterm_core::sftp::{
    parse_osc7_cwd, RemoteEntry, SftpClient, SftpError, TransferProgress,
};
use rustterm_core::ssh::{
    connect_ssh, connect_ssh_sftp_only, expand_tilde, HostKeyChallenge, SshAuth, SshConnectParams,
    SshEvent,
};
use rustterm_core::store::{
    AuthType, Folder, KnownHostRecord, Protocol, SessionRecord, Store, StoredSnippet, StoredTunnel,
};
use rustterm_core::telnet::connect_telnet;
use rustterm_core::tools::{
    calculate_ipv4_subnet, diff_text, generate_ssh_keypair, scan_subnet_ports, DiffLine,
    GeneratedKeyPair, HostScanResult, KeyAlgorithm, SubnetCalculation,
};
use rustterm_core::tunnels::{
    start_dynamic_socks5_raw, start_local_tunnel_raw, start_remote_tunnel_raw, RunningTunnel,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::{broadcast, mpsc, oneshot, Semaphore};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub struct TrackedTunnel {
    pub ssh_tab_id: String,
    pub _handle: RunningTunnel,
}

pub struct PendingHostKeyChallenge {
    pub tab_id: String,
    pub host_port: String,
    pub fingerprint: String,
    pub responder: oneshot::Sender<bool>,
}

pub type ViewerSessionMap = Arc<Mutex<HashMap<String, mpsc::Sender<ViewerInputEvent>>>>;
pub type TransferRegistry = Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>;

pub struct AppState {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub store: Arc<Mutex<Store>>,
    pub dek: Arc<Mutex<Option<DataEncryptionKey>>>,
    pub vault_kdf_sem: Arc<Semaphore>,
    pub boot_instant: Instant,
    pub last_activity_secs: Arc<AtomicU64>,
    pub autolock_minutes: Arc<Mutex<u64>>,
    pub sessions: Arc<SessionManager>,
    pub sftp_clients: Arc<tokio::sync::Mutex<HashMap<String, Arc<SftpClient>>>>,
    pub ftp_clients: Arc<tokio::sync::Mutex<HashMap<String, Arc<FtpClient>>>>,
    pub active_transfers: TransferRegistry,
    pub active_macros: TransferRegistry,
    pub pending_trust: Arc<Mutex<HashMap<String, PendingHostKeyChallenge>>>,
    pub running_tunnels: Arc<Mutex<HashMap<String, TrackedTunnel>>>,
    pub running_daemons: Arc<Mutex<HashMap<String, RunningDaemon>>>,
    pub viewer_sessions: ViewerSessionMap,
    pub viewer_auto_sync: Arc<Mutex<HashMap<String, bool>>>,
    pub shared_clipboard: Arc<Mutex<String>>,
}

impl AppState {
    pub fn open_default() -> Result<Self, String> {
        let data_dir = app_data_dir();
        let logs_dir = default_logs_dir();
        std::fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        let _ = set_private_dir_perms(&data_dir);
        std::fs::create_dir_all(&logs_dir).map_err(|e| e.to_string())?;
        let _ = set_private_dir_perms(&logs_dir);
        let store = Store::open(&vault_db_path()).map_err(|e| e.to_string())?;
        Ok(Self::from_parts(data_dir, logs_dir, store))
    }

    pub fn from_parts(data_dir: PathBuf, logs_dir: PathBuf, store: Store) -> Self {
        let initial_autolock = store
            .get_setting("vault_autolock_minutes")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|m| m.min(1440))
            .unwrap_or(15);
        Self {
            data_dir,
            logs_dir,
            store: Arc::new(Mutex::new(store)),
            dek: Arc::new(Mutex::new(None)),
            vault_kdf_sem: Arc::new(Semaphore::new(1)),
            boot_instant: Instant::now(),
            last_activity_secs: Arc::new(AtomicU64::new(0)),
            autolock_minutes: Arc::new(Mutex::new(initial_autolock)),
            sessions: Arc::new(SessionManager::new()),
            sftp_clients: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            ftp_clients: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            active_transfers: Arc::new(Mutex::new(HashMap::new())),
            active_macros: Arc::new(Mutex::new(HashMap::new())),
            pending_trust: Arc::new(Mutex::new(HashMap::new())),
            running_tunnels: Arc::new(Mutex::new(HashMap::new())),
            running_daemons: Arc::new(Mutex::new(HashMap::new())),
            viewer_sessions: Arc::new(Mutex::new(HashMap::new())),
            viewer_auto_sync: Arc::new(Mutex::new(HashMap::new())),
            shared_clipboard: Arc::new(Mutex::new(String::new())),
        }
    }

    /// Registers an active file transfer and returns its cancellation token.
    pub fn register_transfer(&self, transfer_id: &str) -> Arc<AtomicBool> {
        let token = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = self.active_transfers.lock() {
            guard.insert(transfer_id.to_string(), Arc::clone(&token));
        }
        token
    }

    /// Marks an active transfer as cancelled if still registered; returns whether it existed.
    pub fn cancel_transfer_inner(&self, transfer_id: &str) -> bool {
        if let Ok(guard) = self.active_transfers.lock() {
            if let Some(token) = guard.get(transfer_id) {
                token.store(true, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Removes a completed, failed, or cancelled transfer token from the active registry.
    pub fn finish_transfer(&self, transfer_id: &str) {
        remove_transfer_entry(&self.active_transfers, transfer_id);
    }

    /// Cancels and removes any pending SSH TOFU host-key prompts owned by `tab_id`
    /// so closing a tab mid-handshake unblocks `check_server_key` immediately.
    pub fn purge_pending_trust_for_tab(&self, tab_id: &str) {
        let mut removed = Vec::new();
        if let Ok(mut guard) = self.pending_trust.lock() {
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, entry)| entry.tab_id == tab_id)
                .map(|(k, _)| k.clone())
                .collect();
            for key in keys {
                if let Some(entry) = guard.remove(&key) {
                    removed.push(entry);
                }
            }
        }
        for entry in removed {
            let _ = entry.responder.send(false);
        }
    }

    pub fn register_viewer(
        &self,
        tab_id: String,
        tx: mpsc::Sender<ViewerInputEvent>,
        auto_sync: bool,
    ) {
        if let Ok(mut guard) = self.viewer_sessions.lock() {
            if let Some(prev) = guard.insert(tab_id.clone(), tx) {
                let _ = prev.try_send(ViewerInputEvent::Disconnect);
            }
        }
        if let Ok(mut sync_guard) = self.viewer_auto_sync.lock() {
            sync_guard.insert(tab_id, auto_sync);
        }
    }

    pub fn unregister_viewer(&self, tab_id: &str) {
        if let Ok(mut guard) = self.viewer_sessions.lock() {
            if let Some(tx) = guard.remove(tab_id) {
                let _ = tx.try_send(ViewerInputEvent::Disconnect);
            }
        }
        if let Ok(mut sync_guard) = self.viewer_auto_sync.lock() {
            sync_guard.remove(tab_id);
        }
    }

    /// Updates the shared clipboard buffer and pushes `text` to active RDP/VNC viewers.
    ///
    /// - When `force_all` is `false` (automatic cross-remote bridge), forwards to every active
    ///   viewer tab other than `source_tab_id` that has `auto_sync = true`.
    /// - When `force_all` is `true` (explicit "Sync to All Remotes" action), pushes to every
    ///   active viewer tab regardless of `auto_sync`.
    pub fn broadcast_remote_clipboard(
        &self,
        source_tab_id: Option<&str>,
        text: &str,
        force_all: bool,
    ) -> Vec<String> {
        if let Ok(mut clip) = self.shared_clipboard.lock() {
            *clip = text.to_string();
        }
        let targets: Vec<(String, mpsc::Sender<ViewerInputEvent>)> = {
            let sessions = match self.viewer_sessions.lock() {
                Ok(g) => g,
                Err(_) => return Vec::new(),
            };
            let sync_map = self.viewer_auto_sync.lock().ok();
            sessions
                .iter()
                .filter(|(tid, _)| source_tab_id != Some(tid.as_str()))
                .filter(|(tid, _)| {
                    force_all
                        || sync_map
                            .as_ref()
                            .and_then(|m| m.get(tid.as_str()).copied())
                            .unwrap_or(false)
                })
                .map(|(tid, tx)| (tid.clone(), tx.clone()))
                .collect()
        };

        let mut delivered = Vec::new();
        for (tid, tx) in targets {
            if tx
                .try_send(ViewerInputEvent::ClipboardText(text.to_string()))
                .is_ok()
            {
                delivered.push(tid);
            }
        }
        delivered
    }

    pub fn touch(&self) {
        let secs = self.boot_instant.elapsed().as_secs();
        self.last_activity_secs.store(secs, Ordering::Relaxed);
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
        let now_secs = self.boot_instant.elapsed().as_secs();
        let last_secs = self.last_activity_secs.load(Ordering::Relaxed);
        let idle_secs = now_secs.saturating_sub(last_secs);
        let threshold_secs = timeout_mins.min(1440).saturating_mul(60);
        if idle_secs >= threshold_secs {
            return self.lock_vault_now();
        }
        false
    }

    pub fn get_app_settings_inner(&self) -> Result<AppSettingsDto, String> {
        let map = self
            .store
            .lock()
            .map_err(|e| e.to_string())?
            .list_settings()
            .map_err(|e| e.to_string())?;
        let parse_bool = |k: &str, default: bool| {
            map.get(k)
                .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
                .unwrap_or(default)
        };
        let vault_autolock_minutes = map
            .get("vault_autolock_minutes")
            .and_then(|v| v.parse::<u64>().ok())
            .map(|m| m.min(1440))
            .unwrap_or_else(|| *self.autolock_minutes.lock().expect("autolock mutex"));
        let font_size = map
            .get("font_size")
            .and_then(|v| v.parse::<u16>().ok())
            .map(|n| n.clamp(9, 28))
            .unwrap_or(13);
        let scrollback_lines = map
            .get("scrollback_lines")
            .and_then(|v| v.parse::<u32>().ok())
            .map(|n| n.clamp(500, 100_000))
            .unwrap_or(10_000);
        Ok(AppSettingsDto {
            strict_tofu: parse_bool("strict_tofu", false),
            vault_autolock_minutes,
            font_size,
            scrollback_lines,
            copy_on_select: parse_bool("copy_on_select", true),
        })
    }

    pub fn save_app_settings_inner(&self, input: AppSettingsDto) -> Result<AppSettingsDto, String> {
        let clamped = AppSettingsDto {
            strict_tofu: input.strict_tofu,
            vault_autolock_minutes: input.vault_autolock_minutes.min(1440),
            font_size: input.font_size.clamp(9, 28),
            scrollback_lines: input.scrollback_lines.clamp(500, 100_000),
            copy_on_select: input.copy_on_select,
        };
        {
            let store = self.store.lock().map_err(|e| e.to_string())?;
            store
                .set_setting("strict_tofu", if clamped.strict_tofu { "true" } else { "false" })
                .map_err(|e| e.to_string())?;
            store
                .set_setting(
                    "vault_autolock_minutes",
                    &clamped.vault_autolock_minutes.to_string(),
                )
                .map_err(|e| e.to_string())?;
            store
                .set_setting("font_size", &clamped.font_size.to_string())
                .map_err(|e| e.to_string())?;
            store
                .set_setting("scrollback_lines", &clamped.scrollback_lines.to_string())
                .map_err(|e| e.to_string())?;
            store
                .set_setting(
                    "copy_on_select",
                    if clamped.copy_on_select { "true" } else { "false" },
                )
                .map_err(|e| e.to_string())?;
        }
        *self.autolock_minutes.lock().map_err(|e| e.to_string())? = clamped.vault_autolock_minutes;
        self.touch();
        Ok(clamped)
    }

    /// Stops all tunnels associated with `tab_id`.
    pub fn stop_tunnels_for_tab(&self, tab_id: &str) {
        if let Ok(mut guard) = self.running_tunnels.lock() {
            guard.retain(|_, t| t.ssh_tab_id != tab_id);
        }
    }

    /// Helper used by both `upsert_session` command and unit tests so credential preservation is verified directly.
    pub fn upsert_session_inner(&self, mut input: UpsertSessionInput) -> Result<SessionSummaryDto, String> {
        self.touch();

        let existing = if let Some(ref id) = input.id {
            self.store
                .lock()
                .map_err(|e| e.to_string())?
                .get_session(id)
                .map_err(|e| e.to_string())?
        } else {
            None
        };

        let encrypted_secret = if input.clear_secret.unwrap_or(false) {
            None
        } else if let Some(ref mut secret) = input.plaintext_secret {
            if secret.is_empty() {
                existing.as_ref().and_then(|e| e.encrypted_secret.clone())
            } else {
                let dek_guard = self.dek.lock().map_err(|e| e.to_string())?;
                let dek = dek_guard
                    .as_ref()
                    .ok_or_else(|| "Vault must be unlocked to store session credentials".to_string())?;
                let ct = encrypt_secret(dek, secret.as_bytes()).map_err(|e| e.to_string())?;
                secret.zeroize();
                Some(ct)
            }
        } else {
            existing.as_ref().and_then(|e| e.encrypted_secret.clone())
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
            created_at: existing.map(|e| e.created_at).unwrap_or(now),
            updated_at: now,
        };

        self.store
            .lock()
            .map_err(|e| e.to_string())?
            .upsert_session(&rec)
            .map_err(|e| e.to_string())?;
        Ok(SessionSummaryDto::from(rec))
    }

    /// Clones a saved session server-side, preserving its encrypted credential blob without
    /// ever decrypting or exposing plaintext secrets to the WebView.
    pub fn clone_session_inner(
        &self,
        id: &str,
        new_name: Option<String>,
    ) -> Result<SessionSummaryDto, String> {
        self.touch();
        let store = self.store.lock().map_err(|e| e.to_string())?;
        let mut rec = store
            .get_session(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Session '{id}' not found"))?;
        let now = Utc::now();
        rec.id = Uuid::new_v4().to_string();
        rec.name = new_name
            .filter(|n| !n.trim().is_empty())
            .unwrap_or_else(|| format!("{} (Copy)", rec.name));
        rec.created_at = now;
        rec.updated_at = now;
        store.upsert_session(&rec).map_err(|e| e.to_string())?;
        Ok(SessionSummaryDto::from(rec))
    }

    /// Moves a session into a target group (`Some(folder_id)`) or back to root (`None`)
    /// while preserving every other field including encrypted credentials.
    pub fn move_session_to_folder_inner(
        &self,
        id: &str,
        folder_id: Option<String>,
    ) -> Result<SessionSummaryDto, String> {
        self.touch();
        let store = self.store.lock().map_err(|e| e.to_string())?;
        let mut rec = store
            .get_session(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Session '{id}' not found"))?;
        rec.folder_id = folder_id;
        rec.updated_at = Utc::now();
        store.upsert_session(&rec).map_err(|e| e.to_string())?;
        Ok(SessionSummaryDto::from(rec))
    }
}

pub use rustterm_core::highlighter::Utf8StreamDecoder;

// =========================================================================
// Event Payloads & DTOs
// =========================================================================

#[derive(Debug, Clone, Serialize)]
pub struct TerminalOutputPayload {
    pub tab_id: String,
    pub data: String,
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TerminalClosedPayload {
    pub tab_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostKeyPromptPayload {
    pub challenge_id: String,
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

/// Safe session summary returned to WebView (never sends encrypted ciphertext blobs over IPC).
#[derive(Debug, Clone, Serialize)]
pub struct SessionSummaryDto {
    pub id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub protocol: Protocol,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub jump_host_id: Option<String>,
    pub auth_type: AuthType,
    pub ssh_key_id: Option<String>,
    pub has_secret: bool,
    pub legacy_compat: bool,
    pub options_json: String,
}

impl From<SessionRecord> for SessionSummaryDto {
    fn from(r: SessionRecord) -> Self {
        Self {
            id: r.id,
            folder_id: r.folder_id,
            name: r.name,
            protocol: r.protocol,
            host: r.host,
            port: r.port,
            username: r.username,
            jump_host_id: r.jump_host_id,
            auth_type: r.auth_type,
            ssh_key_id: r.ssh_key_id,
            has_secret: r.encrypted_secret.is_some(),
            legacy_compat: r.legacy_compat,
            options_json: r.options_json,
        }
    }
}

// =========================================================================
// 1. Vault Lifecycle Commands (Async spawn_blocking for Argon2id — I6)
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettingsDto {
    pub strict_tofu: bool,
    pub vault_autolock_minutes: u64,
    pub font_size: u16,
    pub scrollback_lines: u32,
    pub copy_on_select: bool,
}

#[tauri::command]
pub fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettingsDto, String> {
    state.get_app_settings_inner()
}

#[tauri::command]
pub fn save_app_settings(
    state: State<'_, AppState>,
    settings: AppSettingsDto,
) -> Result<AppSettingsDto, String> {
    state.save_app_settings_inner(settings)
}

#[tauri::command]
pub async fn vault_init(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<bool, String> {
    let master_password = Zeroizing::new(master_password);
    if master_password.len() < 8 {
        return Err("Master password must be at least 8 characters".into());
    }
    let _permit = state
        .vault_kdf_sem
        .acquire()
        .await
        .map_err(|e| e.to_string())?;
    {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        if store.is_vault_initialized().map_err(|e| e.to_string())? {
            return Err("vault already initialized".into());
        }
    }

    // Run Argon2id KDF and AES-GCM wrapping OUTSIDE Mutex<Store>
    let (salt, wrapped_dek, verifier, dek) = tokio::task::spawn_blocking(move || {
        let salt = generate_salt();
        let kek = derive_master_key(&master_password, &salt).map_err(|e| e.to_string())?;
        let dek = generate_dek();
        let wrapped_dek = wrap_dek(&kek, &dek).map_err(|e| e.to_string())?;
        let verifier = encrypt_secret(&dek, b"RUSTTERM_VAULT_V1").map_err(|e| e.to_string())?;
        Ok::<_, String>((salt, wrapped_dek, verifier, dek))
    })
    .await
    .map_err(|e| e.to_string())??;

    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .write_vault_meta_init(&salt, &wrapped_dek, &verifier)
        .map_err(|e| e.to_string())?;
    *state.dek.lock().map_err(|e| e.to_string())? = Some(dek);
    state.touch();
    Ok(true)
}

#[tauri::command]
pub async fn vault_unlock(
    state: State<'_, AppState>,
    master_password: String,
) -> Result<bool, String> {
    let master_password = Zeroizing::new(master_password);
    let _permit = state
        .vault_kdf_sem
        .acquire()
        .await
        .map_err(|e| e.to_string())?;
    let meta = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .read_vault_meta()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "vault is not initialized".to_string())?;

    // Run Argon2id KDF and AES-GCM verification OUTSIDE Mutex<Store>
    let dek = tokio::task::spawn_blocking(move || {
        let kek = derive_master_key(&master_password, &meta.salt).map_err(|e| e.to_string())?;
        let dek = unwrap_dek(&kek, &meta.wrapped_dek).map_err(|e| e.to_string())?;
        let check = decrypt_secret(&dek, &meta.verifier).map_err(|e| e.to_string())?;
        if &*check != b"RUSTTERM_VAULT_V1" {
            return Err("invalid master password or corrupted vault ciphertext".into());
        }
        Ok::<_, String>(dek)
    })
    .await
    .map_err(|e| e.to_string())??;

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
pub async fn vault_rotate_password(
    state: State<'_, AppState>,
    new_password: String,
) -> Result<bool, String> {
    let new_password = Zeroizing::new(new_password);
    if new_password.len() < 8 {
        return Err("New master password must be at least 8 characters".into());
    }
    let _permit = state
        .vault_kdf_sem
        .acquire()
        .await
        .map_err(|e| e.to_string())?;
    let current_dek = {
        let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
        dek_guard
            .as_ref()
            .cloned()
            .ok_or_else(|| "Vault is locked; unlock before rotating master password".to_string())?
    };

    // Run Argon2id KDF OUTSIDE Mutex<Store> and Mutex<dek>
    let (new_salt, new_wrapped) = tokio::task::spawn_blocking(move || {
        let new_salt = generate_salt();
        let new_kek = derive_master_key(&new_password, &new_salt).map_err(|e| e.to_string())?;
        let new_wrapped = wrap_dek(&new_kek, &current_dek).map_err(|e| e.to_string())?;
        Ok::<_, String>((new_salt, new_wrapped))
    })
    .await
    .map_err(|e| e.to_string())??;

    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .write_vault_meta_rotated(&new_salt, &new_wrapped)
        .map_err(|e| e.to_string())?;
    state.touch();
    Ok(true)
}

#[tauri::command]
pub fn set_vault_timeout_minutes(state: State<'_, AppState>, minutes: u64) -> Result<u64, String> {
    let clamped = minutes.min(1440);
    *state.autolock_minutes.lock().map_err(|e| e.to_string())? = clamped;
    let _ = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .set_setting("vault_autolock_minutes", &clamped.to_string());
    state.touch();
    Ok(clamped)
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

#[derive(Clone, Deserialize)]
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
    pub clear_secret: Option<bool>,
    pub legacy_compat: Option<bool>,
    pub options_json: Option<String>,
}

impl std::fmt::Debug for UpsertSessionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpsertSessionInput")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("plaintext_secret", &self.plaintext_secret.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[tauri::command]
pub fn list_sessions(state: State<'_, AppState>) -> Result<Vec<SessionSummaryDto>, String> {
    Ok(state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_sessions()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(SessionSummaryDto::from)
        .collect())
}

#[tauri::command]
pub fn search_sessions(
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<SessionSummaryDto>, String> {
    Ok(state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .search_sessions(&query)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(SessionSummaryDto::from)
        .collect())
}

#[tauri::command]
pub fn upsert_session(
    state: State<'_, AppState>,
    input: UpsertSessionInput,
) -> Result<SessionSummaryDto, String> {
    state.upsert_session_inner(input)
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
pub fn clone_session(
    state: State<'_, AppState>,
    id: String,
    new_name: Option<String>,
) -> Result<SessionSummaryDto, String> {
    state.clone_session_inner(&id, new_name)
}

#[tauri::command]
pub fn move_session_to_folder(
    state: State<'_, AppState>,
    id: String,
    folder_id: Option<String>,
) -> Result<SessionSummaryDto, String> {
    state.move_session_to_folder_inner(&id, folder_id)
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

fn finalize_output_pump_session(sessions: &SessionManager, tab_id: &str) {
    let _ = sessions.close(tab_id);
}

fn spawn_output_pump(
    app: AppHandle,
    sessions: Arc<SessionManager>,
    output_tap: broadcast::Sender<Vec<u8>>,
    tab_id: String,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    syntax_highlight: bool,
    mut logger: Option<SessionLogger>,
) {
    tauri::async_runtime::spawn(async move {
        let mut utf8 = Utf8StreamDecoder::default();
        let mut batch = Vec::<u8>::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(12));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                maybe_chunk = rx.recv() => {
                    match maybe_chunk {
                        Some(chunk) => {
                            if !chunk.is_empty() && output_tap.receiver_count() > 0 {
                                let _ = output_tap.send(chunk.clone());
                            }
                            batch.extend_from_slice(&chunk);
                        }
                        None => {
                            if !batch.is_empty() {
                                if let Some(ref mut log) = logger {
                                    let _ = log.write_chunk(&batch);
                                }
                                let cwd = parse_osc7_cwd(&batch);
                                let text = utf8.push(&batch);
                                let rendered = highlight_line(&text, syntax_highlight);
                                let _ = app.emit(
                                    "terminal:output",
                                    TerminalOutputPayload { tab_id: tab_id.clone(), data: rendered, cwd },
                                );
                            }
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !batch.is_empty() {
                        if let Some(ref mut log) = logger {
                            let _ = log.write_chunk(&batch);
                        }
                        let cwd = parse_osc7_cwd(&batch);
                        let text = utf8.push(&batch);
                        batch.clear();
                        if !text.is_empty() || cwd.is_some() {
                            let rendered = highlight_line(&text, syntax_highlight);
                            let _ = app.emit(
                                "terminal:output",
                                TerminalOutputPayload { tab_id: tab_id.clone(), data: rendered, cwd },
                            );
                        }
                    }
                }
            }
        }
        finalize_output_pump_session(&sessions, &tab_id);
        let _ = app.emit(
            "terminal:closed",
            TerminalClosedPayload {
                tab_id,
                reason: "process exited".into(),
            },
        );
    });
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OpenLocalTabInput {
    pub tab_id: Option<String>,
    pub shell: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub syntax_highlight: Option<bool>,
    pub logging_enabled: Option<bool>,
}

#[tauri::command]
pub async fn open_local_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    input: Option<OpenLocalTabInput>,
) -> Result<String, String> {
    let opts = input.unwrap_or_default();
    let tid = opts.tab_id.unwrap_or_else(|| format!("pty-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();

    let handle = spawn_local_pty(
        PtyConfig {
            shell: opts.shell,
            cols: opts.cols.unwrap_or(100),
            rows: opts.rows.unwrap_or(30),
            cwd: None,
        },
        tx,
    )
    .map_err(|e| e.to_string())?;

    let logger = if opts.logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &tid).ok()
    } else {
        None
    };

    let output_tap = state
        .sessions
        .insert(tid.clone(), ActiveSession::Pty(handle));
    spawn_output_pump(
        app,
        Arc::clone(&state.sessions),
        output_tap,
        tid.clone(),
        rx,
        opts.syntax_highlight.unwrap_or(true),
        logger,
    );
    Ok(tid)
}

#[derive(Clone, Deserialize)]
pub struct OpenSshTabInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key_path: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub use_agent: Option<bool>,
    pub saved_session_id: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub legacy_compat: Option<bool>,
    pub syntax_highlight: Option<bool>,
    pub logging_enabled: Option<bool>,
}

impl Drop for OpenSshTabInput {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.password {
            pw.zeroize();
        }
        if let Some(ref mut pp) = self.private_key_passphrase {
            pp.zeroize();
        }
    }
}

impl std::fmt::Debug for OpenSshTabInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenSshTabInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("private_key_path", &self.private_key_path)
            .field("private_key_passphrase", &self.private_key_passphrase.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn build_auth_from_record(
    store: &Store,
    dek_opt: Option<&DataEncryptionKey>,
    rec: &SessionRecord,
) -> Result<SshAuth, String> {
    let key_path_from_opts: Option<String> = serde_json::from_str::<serde_json::Value>(&rec.options_json)
        .ok()
        .and_then(|v| v.get("keyPath").or_else(|| v.get("key_path")).and_then(|s| s.as_str()).map(str::to_string));

    match rec.auth_type {
        AuthType::Agent => Ok(SshAuth::Agent),
        AuthType::PrivateKey => {
            let path_str = key_path_from_opts
                .ok_or_else(|| format!("Session '{}' missing private key path", rec.name))?;
            let passphrase = match rec.encrypted_secret {
                Some(ref blob) => {
                    let dek = dek_opt
                        .ok_or_else(|| "Vault is locked; unlock to decrypt key passphrase".to_string())?;
                    let plain = decrypt_secret(dek, blob).map_err(|e| e.to_string())?;
                    Some(String::from_utf8_lossy(&plain).into_owned())
                }
                None => None,
            };
            Ok(SshAuth::PrivateKeyFile {
                path: PathBuf::from(path_str),
                passphrase,
            })
        }
        AuthType::ImportedKey => {
            let key_id = rec
                .ssh_key_id
                .as_deref()
                .ok_or_else(|| format!("Session '{}' missing ssh_key_id", rec.name))?;
            let dek = dek_opt
                .ok_or_else(|| "Vault is locked; unlock to decrypt imported SSH key".to_string())?;
            let key_rec = store
                .get_ssh_key(key_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("Imported SSH key '{key_id}' not found"))?;
            let pem_bytes = decrypt_secret(dek, &key_rec.encrypted_pem).map_err(|e| e.to_string())?;
            let passphrase = match key_rec.encrypted_passphrase {
                Some(ref blob) => {
                    let pw = decrypt_secret(dek, blob).map_err(|e| e.to_string())?;
                    Some(String::from_utf8_lossy(&pw).into_owned())
                }
                None => None,
            };
            Ok(SshAuth::PrivateKeyPem {
                pem: String::from_utf8_lossy(&pem_bytes).into_owned(),
                passphrase,
            })
        }
        AuthType::Password | AuthType::KeyboardInteractive => {
            let blob = rec
                .encrypted_secret
                .as_ref()
                .ok_or_else(|| format!("Session '{}' has no saved secret", rec.name))?;
            let dek = dek_opt
                .ok_or_else(|| "Vault is locked; unlock to use saved credentials".to_string())?;
            let plain = decrypt_secret(dek, blob).map_err(|e| e.to_string())?;
            let pw = String::from_utf8_lossy(&plain).into_owned();
            if rec.auth_type == AuthType::KeyboardInteractive {
                Ok(SshAuth::KeyboardInteractive { responses: vec![pw] })
            } else {
                Ok(SshAuth::Password(pw))
            }
        }
        AuthType::None => Err(format!("Session '{}' has no SSH authentication method configured", rec.name)),
    }
}

/// Resolves the full ordered jump-host chain (`outermost bastion -> ... -> immediate gateway`) for a saved session (FR-109).
pub fn resolve_jump_host_chain(
    store: &Store,
    dek_opt: Option<&DataEncryptionKey>,
    start_jump_id: Option<&str>,
    cols: u16,
    rows: u16,
) -> Result<Vec<SshConnectParams>, String> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut cur = start_jump_id.map(str::to_string);

    while let Some(jid) = cur {
        if !visited.insert(jid.clone()) {
            return Err("Circular jump host chain detected in saved sessions".into());
        }
        let hop_rec = store
            .get_session(&jid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Jump host session '{jid}' not found"))?;
        let auth = build_auth_from_record(store, dek_opt, &hop_rec)?;
        chain.push(SshConnectParams {
            host: hop_rec
                .host
                .clone()
                .ok_or_else(|| format!("Jump host '{}' missing host", hop_rec.name))?,
            port: hop_rec.port.unwrap_or(22),
            username: hop_rec.username.clone().unwrap_or_else(|| "root".into()),
            auth,
            cols,
            rows,
            keepalive_secs: 30,
            legacy_compat: hop_rec.legacy_compat,
            strict_tofu: false,
            jump_hosts: vec![],
        });
        cur = hop_rec.jump_host_id;
    }

    // Reverse so index 0 is outermost bastion and last element is direct gateway to target
    chain.reverse();
    Ok(chain)
}

#[derive(Debug, Clone, Serialize)]
pub struct OpenFileTabResponse {
    pub tab_id: String,
    pub initial_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FtpRawReplyDto {
    pub code: u16,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LaunchRemoteDesktopResult {
    pub command_preview: String,
    pub launched: bool,
    pub message: String,
}

fn resolve_ssh_params(
    state: &AppState,
    input: &OpenSshTabInput,
    cols: u16,
    rows: u16,
) -> Result<SshConnectParams, String> {
    let store_guard = state.store.lock().map_err(|e| e.to_string())?;
    let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
    let saved_rec = match input.saved_session_id {
        Some(ref sid) => store_guard.get_session(sid).map_err(|e| e.to_string())?,
        None => None,
    };

    let resolved_auth = if input.use_agent.unwrap_or(false) {
        SshAuth::Agent
    } else if let Some(ref key_path) = input.private_key_path {
        SshAuth::PrivateKeyFile {
            path: PathBuf::from(key_path),
            passphrase: input.private_key_passphrase.clone(),
        }
    } else if let Some(ref pw) = input.password {
        SshAuth::Password(pw.clone())
    } else if let Some(ref rec) = saved_rec {
        build_auth_from_record(&store_guard, dek_guard.as_ref(), rec)?
    } else {
        return Err("Provide password, private_key_path, use_agent, or saved_session_id".into());
    };

    let resolved_jumps = if let Some(ref rec) = saved_rec {
        resolve_jump_host_chain(
            &store_guard,
            dek_guard.as_ref(),
            rec.jump_host_id.as_deref(),
            cols,
            rows,
        )?
    } else {
        vec![]
    };

    let legacy = input
        .legacy_compat
        .or_else(|| saved_rec.as_ref().map(|r| r.legacy_compat))
        .unwrap_or(false);

    let strict_tofu = store_guard
        .get_setting("strict_tofu")
        .ok()
        .flatten()
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");

    Ok(SshConnectParams {
        host: input.host.clone(),
        port: input.port,
        username: input.username.clone(),
        auth: resolved_auth,
        cols,
        rows,
        keepalive_secs: 30,
        legacy_compat: legacy,
        strict_tofu,
        jump_hosts: resolved_jumps,
    })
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
        .clone()
        .unwrap_or_else(|| format!("ssh-{}", Uuid::new_v4()));
    let cols = input.cols.unwrap_or(100);
    let rows = input.rows.unwrap_or(30);
    let params = resolve_ssh_params(&state, &input, cols, rows)?;

    let (ch_tx, mut ch_rx) = mpsc::unbounded_channel::<HostKeyChallenge>();
    let pending_trust_bg = Arc::clone(&state.pending_trust);
    let app_trust = app.clone();
    let tid_trust = tid.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ch) = ch_rx.recv().await {
            let payload = HostKeyPromptPayload {
                challenge_id: ch.challenge_id.clone(),
                tab_id: tid_trust.clone(),
                jump_chain_hash: ch.jump_chain_hash,
                host_port: ch.host_port.clone(),
                key_type: ch.key_type,
                fingerprint: ch.fingerprint.clone(),
            };
            if let Ok(mut guard) = pending_trust_bg.lock() {
                guard.insert(
                    ch.challenge_id,
                    PendingHostKeyChallenge {
                        tab_id: tid_trust.clone(),
                        host_port: ch.host_port,
                        fingerprint: ch.fingerprint,
                        responder: ch.responder,
                    },
                );
            }
            let _ = app_trust.emit("ssh:host_key_prompt", payload);
        }
    });

    let output_tap = state.sessions.reserve_output_tap(tid.clone());
    let output_tap_bg = output_tap.clone();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let app_events = app.clone();
    let tab_events = tid.clone();
    let sessions_bg = Arc::clone(&state.sessions);
    let sftp_bg = Arc::clone(&state.sftp_clients);
    let tunnels_bg = Arc::clone(&state.running_tunnels);
    let highlight_on = input.syntax_highlight.unwrap_or(true);
    let mut logger = if input.logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &input.host).ok()
    } else {
        None
    };

    tauri::async_runtime::spawn(async move {
        let mut utf8 = Utf8StreamDecoder::default();
        let mut batch = Vec::<u8>::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(12));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let flush_batch = |batch: &mut Vec<u8>, utf8: &mut Utf8StreamDecoder, logger: &mut Option<SessionLogger>| {
            if batch.is_empty() {
                return;
            }
            if let Some(ref mut log) = logger {
                let _ = log.write_chunk(batch);
            }
            let cwd = parse_osc7_cwd(batch);
            let text = utf8.push(batch);
            batch.clear();
            if !text.is_empty() || cwd.is_some() {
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
        };

        loop {
            tokio::select! {
                maybe_ev = ev_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        flush_batch(&mut batch, &mut utf8, &mut logger);
                        break;
                    };
                    match ev {
                        SshEvent::Output(bytes) => {
                            if !bytes.is_empty() && output_tap_bg.receiver_count() > 0 {
                                let _ = output_tap_bg.send(bytes.clone());
                            }
                            batch.extend_from_slice(&bytes);
                        }
                        SshEvent::HostKeyPrompt { .. } => {
                            // Emitted by the challenge forwarder after registering `challenge_id` in `pending_trust`.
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
                            flush_batch(&mut batch, &mut utf8, &mut logger);
                            let _ = sessions_bg.close(&tab_events);
                            sftp_bg.lock().await.remove(&tab_events);
                            if let Ok(mut guard) = tunnels_bg.lock() {
                                guard.retain(|_, t| t.ssh_tab_id != tab_events);
                            }
                            let _ = app_events.emit(
                                "terminal:closed",
                                TerminalClosedPayload {
                                    tab_id: tab_events.clone(),
                                    reason,
                                },
                            );
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    flush_batch(&mut batch, &mut utf8, &mut logger);
                }
            }
        }
    });

    let res = connect_ssh(params, Arc::clone(&state.store), ch_tx, ev_tx).await;
    let _ = state
        .pending_trust
        .lock()
        .map(|mut m| m.retain(|_, ch| ch.tab_id != tid));

    let handle = match res {
        Ok(h) => h,
        Err(e) => {
            let _ = state.sessions.close(&tid);
            return Err(e.to_string());
        }
    };
    state
        .sessions
        .insert_with_tap(tid.clone(), ActiveSession::Ssh(handle), output_tap);
    Ok(tid)
}

#[tauri::command]
pub fn respond_host_key(
    state: State<'_, AppState>,
    challenge_id: String,
    tab_id: String,
    trust: bool,
) -> Result<bool, String> {
    let mut guard = state.pending_trust.lock().map_err(|e| e.to_string())?;
    if let Some(entry) = guard.remove(&challenge_id) {
        if entry.tab_id != tab_id {
            guard.insert(challenge_id, entry);
            return Err("Host key challenge does not match tab_id".into());
        }
        let _ = entry.responder.send(trust);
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
pub async fn open_serial_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: Option<String>,
    config: SerialConfig,
    syntax_highlight: Option<bool>,
) -> Result<String, String> {
    let tid = tab_id.unwrap_or_else(|| format!("serial-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = open_serial(config, tx).map_err(|e| e.to_string())?;
    let output_tap = state
        .sessions
        .insert(tid.clone(), ActiveSession::Serial(handle));
    spawn_output_pump(
        app,
        Arc::clone(&state.sessions),
        output_tap,
        tid.clone(),
        rx,
        syntax_highlight.unwrap_or(true),
        None,
    );
    Ok(tid)
}

#[tauri::command]
pub async fn open_sftp_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    input: OpenSshTabInput,
) -> Result<OpenFileTabResponse, String> {
    state.touch();
    let tid = input
        .tab_id
        .clone()
        .unwrap_or_else(|| format!("sftp-{}", Uuid::new_v4()));
    let params = resolve_ssh_params(&state, &input, 80, 24)?;

    let (ch_tx, mut ch_rx) = mpsc::unbounded_channel::<HostKeyChallenge>();
    let pending_trust_bg = Arc::clone(&state.pending_trust);
    let app_trust = app.clone();
    let tid_trust = tid.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ch) = ch_rx.recv().await {
            let payload = HostKeyPromptPayload {
                challenge_id: ch.challenge_id.clone(),
                tab_id: tid_trust.clone(),
                jump_chain_hash: ch.jump_chain_hash,
                host_port: ch.host_port.clone(),
                key_type: ch.key_type,
                fingerprint: ch.fingerprint.clone(),
            };
            if let Ok(mut guard) = pending_trust_bg.lock() {
                guard.insert(
                    ch.challenge_id,
                    PendingHostKeyChallenge {
                        tab_id: tid_trust.clone(),
                        host_port: ch.host_port,
                        fingerprint: ch.fingerprint,
                        responder: ch.responder,
                    },
                );
            }
            let _ = app_trust.emit("ssh:host_key_prompt", payload);
        }
    });

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let app_events = app.clone();
    let tab_events = tid.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            match ev {
                SshEvent::HostKeyPrompt { .. } => {}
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
                SshEvent::Disconnected { .. } => break,
                _ => {}
            }
        }
    });

    let res = connect_ssh_sftp_only(params, Arc::clone(&state.store), ch_tx, ev_tx).await;
    let _ = state
        .pending_trust
        .lock()
        .map(|mut m| m.retain(|_, ch| ch.tab_id != tid));
    let handle = res.map_err(|e| e.to_string())?;

    let client = Arc::new(
        SftpClient::open_from_raw(handle.raw_handle())
            .await
            .map_err(|e| e.to_string())?,
    );
    let initial_path = client
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| ".".into());

    state
        .sessions
        .insert(tid.clone(), ActiveSession::Ssh(handle));
    state
        .sftp_clients
        .lock()
        .await
        .insert(tid.clone(), client);

    Ok(OpenFileTabResponse {
        tab_id: tid,
        initial_path,
    })
}

#[derive(Clone, Deserialize)]
pub struct OpenFtpTabInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub saved_session_id: Option<String>,
}

impl std::fmt::Debug for OpenFtpTabInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenFtpTabInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[tauri::command]
pub async fn open_ftp_tab(
    state: State<'_, AppState>,
    mut input: OpenFtpTabInput,
) -> Result<OpenFileTabResponse, String> {
    state.touch();
    let tid = input
        .tab_id
        .clone()
        .unwrap_or_else(|| format!("ftp-{}", Uuid::new_v4()));

    let password = if let Some(ref mut pw) = input.password {
        let val = pw.clone();
        pw.zeroize();
        val
    } else if let Some(ref sid) = input.saved_session_id {
        let store_guard = state.store.lock().map_err(|e| e.to_string())?;
        let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
        if let Some(rec) = store_guard.get_session(sid).map_err(|e| e.to_string())? {
            if let Some(ref blob) = rec.encrypted_secret {
                let dek = dek_guard
                    .as_ref()
                    .ok_or_else(|| "Vault is locked; unlock to use saved FTP credentials".to_string())?;
                let plain = decrypt_secret(dek, blob).map_err(|e| e.to_string())?;
                String::from_utf8_lossy(&plain).into_owned()
            } else {
                String::new()
            }
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let client = FtpClient::connect(FtpConnectParams {
        host: input.host,
        port: input.port,
        username: input.username.unwrap_or_default(),
        password,
    })
    .await
    .map_err(|e| e.to_string())?;

    let initial_path = client.pwd().await.unwrap_or_else(|_| "/".into());
    state
        .ftp_clients
        .lock()
        .await
        .insert(tid.clone(), Arc::new(client));

    Ok(OpenFileTabResponse {
        tab_id: tid,
        initial_path,
    })
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenRshTabInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub local_user: Option<String>,
    pub remote_user: String,
    pub command: Option<String>,
    pub syntax_highlight: Option<bool>,
    pub logging_enabled: Option<bool>,
}

#[tauri::command]
pub async fn open_rsh_tab(
    app: AppHandle,
    state: State<'_, AppState>,
    input: OpenRshTabInput,
) -> Result<String, String> {
    state.touch();
    let tid = input
        .tab_id
        .unwrap_or_else(|| format!("rsh-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();
    let local_user = input
        .local_user
        .filter(|u| !u.trim().is_empty())
        .or_else(|| std::env::var("USER").ok())
        .or_else(|| std::env::var("USERNAME").ok())
        .unwrap_or_else(|| input.remote_user.clone());

    let handle = connect_rsh(
        RshConfig {
            host: input.host.clone(),
            port: input.port,
            local_user,
            remote_user: input.remote_user,
            command: input.command,
        },
        tx,
    )
    .await
    .map_err(|e| e.to_string())?;

    let logger = if input.logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &format!("rsh-{}", input.host)).ok()
    } else {
        None
    };

    let output_tap = state.sessions.insert(
        tid.clone(),
        ActiveSession::Channel {
            write_tx: handle.into_channel(),
            resize_tx: None,
        },
    );
    spawn_output_pump(
        app,
        Arc::clone(&state.sessions),
        output_tap,
        tid.clone(),
        rx,
        input.syntax_highlight.unwrap_or(true),
        logger,
    );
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
    logging_enabled: Option<bool>,
) -> Result<String, String> {
    state.touch();
    let tid = tab_id.unwrap_or_else(|| format!("telnet-{}", Uuid::new_v4()));
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = connect_telnet(&host, port, tx)
        .await
        .map_err(|e| e.to_string())?;
    let logger = if logging_enabled.unwrap_or(false) {
        SessionLogger::open(&state.logs_dir, &format!("telnet-{host}")).ok()
    } else {
        None
    };
    let output_tap = state.sessions.insert(
        tid.clone(),
        ActiveSession::Channel {
            write_tx: handle.into_channel(),
            resize_tx: None,
        },
    );
    spawn_output_pump(
        app,
        Arc::clone(&state.sessions),
        output_tap,
        tid.clone(),
        rx,
        syntax_highlight.unwrap_or(true),
        logger,
    );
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
pub async fn tab_close(state: State<'_, AppState>, tab_id: String) -> Result<(), String> {
    state.purge_pending_trust_for_tab(&tab_id);
    state.stop_tunnels_for_tab(&tab_id);
    state.unregister_viewer(&tab_id);
    state.sftp_clients.lock().await.remove(&tab_id);
    if let Some(ftp) = state.ftp_clients.lock().await.remove(&tab_id) {
        ftp.quit().await;
    }
    let _ = state.sessions.close(&tab_id);
    Ok(())
}

// =========================================================================
// 4. Cached Multiplexed SFTP Commands (FR-201..FR-205 — I3)
// =========================================================================

async fn get_or_open_sftp(state: &AppState, tab_id: &str) -> Result<Arc<SftpClient>, String> {
    {
        let cache = state.sftp_clients.lock().await;
        if let Some(client) = cache.get(tab_id) {
            return Ok(Arc::clone(client));
        }
    }
    let handle = state
        .sessions
        .get_ssh_raw_handle(tab_id)
        .ok_or_else(|| format!("Tab '{tab_id}' is not an active SSH session"))?;
    let client = Arc::new(
        SftpClient::open_from_raw(handle)
            .await
            .map_err(|e| e.to_string())?,
    );
    state
        .sftp_clients
        .lock()
        .await
        .insert(tab_id.to_string(), Arc::clone(&client));
    Ok(client)
}

#[tauri::command]
pub async fn sftp_list_dir(
    state: State<'_, AppState>,
    tab_id: String,
    path: String,
) -> Result<Vec<RemoteEntry>, String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client.list_dir(&path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_read_text(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<String, String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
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
    let client = get_or_open_sftp(&state, &tab_id).await?;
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
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client.mkdir(&remote_path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_rename(
    state: State<'_, AppState>,
    tab_id: String,
    old_path: String,
    new_path: String,
) -> Result<(), String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .rename(&old_path, &new_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_delete_file(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .delete_file(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_delete_dir(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .delete_dir(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_chmod(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    mode: u32,
) -> Result<(), String> {
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .chmod(&remote_path, mode)
        .await
        .map_err(|e| e.to_string())
}

// =========================================================================
// 4A. Local Filesystem & Streaming Transfer Helpers (SFTP + FTP)
// =========================================================================

const MAX_INLINE_UPLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_INLINE_UPLOAD_B64_LEN: usize = MAX_INLINE_UPLOAD_BYTES.div_ceil(3) * 4;
const TRANSFER_PROGRESS_INTERVAL: Duration = Duration::from_millis(60);

#[derive(Debug, Clone, Serialize)]
pub struct TransferResultDto {
    pub transfer_id: String,
    pub remote_path: String,
    pub local_path: Option<String>,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TransferProgressEvent {
    pub transfer_id: String,
    pub tab_id: String,
    pub protocol: String,
    pub direction: String,
    pub filename: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub done: bool,
    pub cancelled: bool,
    pub error: Option<String>,
}

fn remove_transfer_entry(registry: &TransferRegistry, transfer_id: &str) {
    if let Ok(mut guard) = registry.lock() {
        guard.remove(transfer_id);
    }
}

/// RAII drop guard ensuring `active_transfers` is always cleaned up on `Ok`, `Err`, or cancel.
struct TransferGuard {
    registry: TransferRegistry,
    transfer_id: String,
}

impl TransferGuard {
    fn new(registry: TransferRegistry, transfer_id: String) -> Self {
        Self {
            registry,
            transfer_id,
        }
    }
}

impl Drop for TransferGuard {
    fn drop(&mut self) {
        remove_transfer_entry(&self.registry, &self.transfer_id);
    }
}

/// Rate-limits intermediate `transfer:progress` events so LAN transfers do not flood WebView IPC.
struct ProgressThrottle {
    last_emit: Option<Instant>,
    interval: Duration,
}

impl ProgressThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            last_emit: None,
            interval,
        }
    }

    fn should_emit(&mut self, now: Instant) -> bool {
        let emit = self
            .last_emit
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.interval);
        if emit {
            self.last_emit = Some(now);
        }
        emit
    }
}

struct TransferSpec {
    tab_id: String,
    protocol: &'static str,
    direction: &'static str,
    fallback_filename: String,
}

struct TransferSession {
    app: AppHandle,
    transfer_id: String,
    tab_id: String,
    protocol: &'static str,
    direction: &'static str,
    fallback_filename: String,
    token: Arc<AtomicBool>,
    _guard: TransferGuard,
    throttle: ProgressThrottle,
    last_bytes: u64,
    last_total: u64,
    last_filename: Option<String>,
}

impl TransferSession {
    fn start(
        app: AppHandle,
        state: &AppState,
        spec: TransferSpec,
        transfer_id: Option<String>,
    ) -> Self {
        let tid = transfer_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("tx-{}", Uuid::new_v4()));
        let token = state.register_transfer(&tid);
        let guard = TransferGuard::new(Arc::clone(&state.active_transfers), tid.clone());
        Self {
            app,
            transfer_id: tid,
            tab_id: spec.tab_id,
            protocol: spec.protocol,
            direction: spec.direction,
            fallback_filename: spec.fallback_filename,
            token,
            _guard: guard,
            throttle: ProgressThrottle::new(TRANSFER_PROGRESS_INTERVAL),
            last_bytes: 0,
            last_total: 0,
            last_filename: None,
        }
    }

    fn transfer_id(&self) -> &str {
        &self.transfer_id
    }

    fn token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.token)
    }

    fn is_cancelled(&self) -> bool {
        self.token.load(Ordering::Relaxed)
    }

    fn emit_event(
        &self,
        bytes_transferred: u64,
        total_bytes: u64,
        done: bool,
        cancelled: bool,
        error: Option<String>,
    ) {
        let filename = self
            .last_filename
            .clone()
            .unwrap_or_else(|| self.fallback_filename.clone());
        let _ = self.app.emit(
            "transfer:progress",
            TransferProgressEvent {
                transfer_id: self.transfer_id.clone(),
                tab_id: self.tab_id.clone(),
                protocol: self.protocol.to_string(),
                direction: self.direction.to_string(),
                filename,
                bytes_transferred,
                total_bytes,
                done,
                cancelled,
                error,
            },
        );
    }

    fn on_progress(&mut self, p: TransferProgress) {
        self.last_bytes = p.bytes_transferred;
        self.last_total = p.total_bytes;
        self.last_filename = Some(p.filename);
        if p.done {
            return;
        }
        if self.throttle.should_emit(Instant::now()) {
            self.emit_event(self.last_bytes, self.last_total, false, false, None);
        }
    }

    fn finish_err(&self, cancelled: bool, error: String) -> String {
        self.emit_event(
            self.last_bytes,
            self.last_total,
            true,
            cancelled,
            Some(error.clone()),
        );
        error
    }

    fn finish_result<E: std::fmt::Display>(
        &self,
        res: Result<u64, E>,
        is_cancelled: fn(&E) -> bool,
        remote_path: String,
        local_path: Option<String>,
    ) -> Result<TransferResultDto, String> {
        match res {
            Ok(bytes) => {
                let total = self.last_total.max(bytes);
                self.emit_event(bytes, total, true, false, None);
                Ok(TransferResultDto {
                    transfer_id: self.transfer_id.clone(),
                    remote_path,
                    local_path,
                    bytes_transferred: bytes,
                })
            }
            Err(err) => Err(self.finish_err(is_cancelled(&err), err.to_string())),
        }
    }
}

fn filename_from_path(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .find(|s| !s.is_empty())
        .unwrap_or(path)
        .to_string()
}

fn resolve_download_target(local_dir: Option<String>, remote_path: &str) -> Result<PathBuf, String> {
    let target_dir = match local_dir {
        Some(dir) if !dir.trim().is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(default_local_dirs().downloads_dir),
    };
    safe_download_target(&target_dir, remote_path)
}

fn decode_upload_bytes_b64(data_b64: &str) -> Result<Vec<u8>, String> {
    if data_b64.len() > MAX_INLINE_UPLOAD_B64_LEN {
        return Err(
            "Inline upload exceeds the 32 MiB limit; use Dual-Pane streaming upload for larger files"
                .to_string(),
        );
    }
    let bytes = B64
        .decode(data_b64.as_bytes())
        .map_err(|e| format!("Invalid base64 upload payload: {e}"))?;
    if bytes.len() > MAX_INLINE_UPLOAD_BYTES {
        return Err(
            "Inline upload exceeds the 32 MiB limit; use Dual-Pane streaming upload for larger files"
                .to_string(),
        );
    }
    Ok(bytes)
}

#[tauri::command]
pub fn local_default_dirs() -> DefaultLocalDirs {
    default_local_dirs()
}

#[tauri::command]
pub async fn local_list_dir(path: String) -> Result<Vec<LocalEntry>, String> {
    tokio::task::spawn_blocking(move || list_local_dir(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[derive(Copy, Clone)]
enum TransferProtocol {
    Sftp,
    Ftp,
}

impl TransferProtocol {
    fn label(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Ftp => "ftp",
        }
    }

    fn cancelled_message(self) -> String {
        match self {
            Self::Sftp => SftpError::Cancelled.to_string(),
            Self::Ftp => FtpError::Cancelled.to_string(),
        }
    }
}

enum TransferClient {
    Sftp(Arc<SftpClient>),
    Ftp(Arc<FtpClient>),
}

async fn resolve_transfer_client(
    state: &AppState,
    protocol: TransferProtocol,
    tab_id: &str,
) -> Result<TransferClient, String> {
    match protocol {
        TransferProtocol::Sftp => get_or_open_sftp(state, tab_id)
            .await
            .map(TransferClient::Sftp),
        TransferProtocol::Ftp => get_ftp_client(state, tab_id)
            .await
            .map(TransferClient::Ftp),
    }
}

struct TransferTarget {
    protocol: TransferProtocol,
    tab_id: String,
}

async fn run_upload_transfer(
    app: AppHandle,
    state: &AppState,
    target: TransferTarget,
    local_path: String,
    remote_path: String,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    state.touch();
    let mut session = TransferSession::start(
        app,
        state,
        TransferSpec {
            tab_id: target.tab_id.clone(),
            protocol: target.protocol.label(),
            direction: "upload",
            fallback_filename: filename_from_path(&local_path),
        },
        transfer_id,
    );
    if session.is_cancelled() {
        return Err(session.finish_err(true, target.protocol.cancelled_message()));
    }
    let client = match resolve_transfer_client(state, target.protocol, &target.tab_id).await {
        Ok(c) => c,
        Err(e) => return Err(session.finish_err(session.is_cancelled(), e)),
    };
    let tid = session.transfer_id().to_string();
    let token = session.token();
    let local_ref = Path::new(&local_path);
    match client {
        TransferClient::Sftp(c) => {
            let res = c
                .upload_file(&tid, local_ref, &remote_path, token, |p| {
                    session.on_progress(p);
                })
                .await;
            session.finish_result(
                res,
                |e| matches!(e, SftpError::Cancelled),
                remote_path,
                Some(local_path),
            )
        }
        TransferClient::Ftp(c) => {
            let res = c
                .upload_file(&tid, local_ref, &remote_path, token, |p| {
                    session.on_progress(p);
                })
                .await;
            session.finish_result(
                res,
                |e| matches!(e, FtpError::Cancelled),
                remote_path,
                Some(local_path),
            )
        }
    }
}

async fn run_download_transfer(
    app: AppHandle,
    state: &AppState,
    target: TransferTarget,
    remote_path: String,
    local_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    state.touch();
    let mut session = TransferSession::start(
        app,
        state,
        TransferSpec {
            tab_id: target.tab_id.clone(),
            protocol: target.protocol.label(),
            direction: "download",
            fallback_filename: filename_from_path(&remote_path),
        },
        transfer_id,
    );
    if session.is_cancelled() {
        return Err(session.finish_err(true, target.protocol.cancelled_message()));
    }
    let target_path = match resolve_download_target(local_dir, &remote_path) {
        Ok(p) => p,
        Err(e) => return Err(session.finish_err(session.is_cancelled(), e)),
    };
    let client = match resolve_transfer_client(state, target.protocol, &target.tab_id).await {
        Ok(c) => c,
        Err(e) => return Err(session.finish_err(session.is_cancelled(), e)),
    };
    let tid = session.transfer_id().to_string();
    let token = session.token();
    let local_str = target_path.to_string_lossy().into_owned();
    match client {
        TransferClient::Sftp(c) => {
            let res = c
                .download_file(&tid, &remote_path, &target_path, token, |p| {
                    session.on_progress(p);
                })
                .await;
            session.finish_result(
                res,
                |e| matches!(e, SftpError::Cancelled),
                remote_path,
                Some(local_str),
            )
        }
        TransferClient::Ftp(c) => {
            let res = c
                .download_file(&tid, &remote_path, &target_path, token, |p| {
                    session.on_progress(p);
                })
                .await;
            session.finish_result(
                res,
                |e| matches!(e, FtpError::Cancelled),
                remote_path,
                Some(local_str),
            )
        }
    }
}

#[tauri::command]
pub async fn sftp_upload_file(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    local_path: String,
    remote_path: String,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    run_upload_transfer(
        app,
        &state,
        TransferTarget {
            protocol: TransferProtocol::Sftp,
            tab_id,
        },
        local_path,
        remote_path,
        transfer_id,
    )
    .await
}

#[tauri::command]
pub async fn sftp_download_file(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    local_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    run_download_transfer(
        app,
        &state,
        TransferTarget {
            protocol: TransferProtocol::Sftp,
            tab_id,
        },
        remote_path,
        local_dir,
        transfer_id,
    )
    .await
}

#[tauri::command]
pub async fn sftp_upload_bytes(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    data_b64: String,
) -> Result<u64, String> {
    state.touch();
    let bytes = decode_upload_bytes_b64(&data_b64)?;
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .upload_bytes(&remote_path, &bytes)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_delete_dir_recursive(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    state.touch();
    let client = get_or_open_sftp(&state, &tab_id).await?;
    client
        .delete_dir_recursive(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn cancel_file_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<bool, String> {
    Ok(state.cancel_transfer_inner(&transfer_id))
}

// =========================================================================
// 4B. FTP Client Commands (RFC 959 / RFC 2428)
// =========================================================================

async fn get_ftp_client(state: &AppState, tab_id: &str) -> Result<Arc<FtpClient>, String> {
    state
        .ftp_clients
        .lock()
        .await
        .get(tab_id)
        .cloned()
        .ok_or_else(|| format!("FTP tab '{tab_id}' is not connected"))
}

#[tauri::command]
pub async fn ftp_list_dir(
    state: State<'_, AppState>,
    tab_id: String,
    path: String,
) -> Result<Vec<RemoteEntry>, String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client.list_dir(&path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_read_text(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<String, String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .read_text(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_write_text(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    content: String,
) -> Result<(), String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .write_text(&remote_path, &content)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_mkdir(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client.mkdir(&remote_path).await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_rename(
    state: State<'_, AppState>,
    tab_id: String,
    old_path: String,
    new_path: String,
) -> Result<(), String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .rename(&old_path, &new_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_delete_file(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .delete_file(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_delete_dir(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .delete_dir(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

fn validate_ftp_raw_command(cmd: &str) -> Result<&str, String> {
    if cmd.contains('\r') || cmd.contains('\n') || cmd.contains('\0') {
        return Err("FTP command must not contain CR, LF, or NUL control characters".into());
    }
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return Err("FTP command cannot be empty".into());
    }
    Ok(trimmed)
}

#[tauri::command]
pub async fn ftp_raw_command(
    state: State<'_, AppState>,
    tab_id: String,
    command: String,
) -> Result<FtpRawReplyDto, String> {
    let clean_cmd = validate_ftp_raw_command(&command)?;
    let client = get_ftp_client(&state, &tab_id).await?;
    let (code, message) = client
        .raw_command(clean_cmd)
        .await
        .map_err(|e| e.to_string())?;
    Ok(FtpRawReplyDto { code, message })
}

#[tauri::command]
pub async fn ftp_upload_file(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    local_path: String,
    remote_path: String,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    run_upload_transfer(
        app,
        &state,
        TransferTarget {
            protocol: TransferProtocol::Ftp,
            tab_id,
        },
        local_path,
        remote_path,
        transfer_id,
    )
    .await
}

#[tauri::command]
pub async fn ftp_download_file(
    app: AppHandle,
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    local_dir: Option<String>,
    transfer_id: Option<String>,
) -> Result<TransferResultDto, String> {
    run_download_transfer(
        app,
        &state,
        TransferTarget {
            protocol: TransferProtocol::Ftp,
            tab_id,
        },
        remote_path,
        local_dir,
        transfer_id,
    )
    .await
}

#[tauri::command]
pub async fn ftp_upload_bytes(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    data_b64: String,
) -> Result<u64, String> {
    state.touch();
    let bytes = decode_upload_bytes_b64(&data_b64)?;
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .upload_bytes(&remote_path, &bytes)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_chmod(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
    mode: u32,
) -> Result<(), String> {
    state.touch();
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .chmod(&remote_path, mode)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ftp_delete_dir_recursive(
    state: State<'_, AppState>,
    tab_id: String,
    remote_path: String,
) -> Result<(), String> {
    state.touch();
    let client = get_ftp_client(&state, &tab_id).await?;
    client
        .delete_dir_recursive(&remote_path)
        .await
        .map_err(|e| e.to_string())
}

// =========================================================================
// 5. Tunnels (-L, -R, -D) & Snippets (FR-303, FR-305 — I2)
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

    // Drop any previous running instance of the same tunnel before rebinding
    state
        .running_tunnels
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&tunnel_id);

    let running = match mode.to_lowercase().as_str() {
        "local" | "l" => start_local_tunnel_raw(
            handle,
            &local_bind,
            remote_host.unwrap_or_else(|| "127.0.0.1".into()),
            remote_port.unwrap_or(80),
        )
        .await
        .map_err(|e| e.to_string())?,
        "remote" | "r" => {
            let forwards = state
                .sessions
                .get_ssh_remote_forwards(&ssh_tab_id)
                .ok_or_else(|| format!("SSH tab '{ssh_tab_id}' not active"))?;
            start_remote_tunnel_raw(
                handle,
                forwards,
                remote_host.as_deref().unwrap_or("127.0.0.1"),
                remote_port.unwrap_or(8080),
                local_bind.clone(),
            )
            .await
            .map_err(|e| e.to_string())?
        }
        "dynamic" | "d" => start_dynamic_socks5_raw(handle, &local_bind)
            .await
            .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported tunnel mode: {other}")),
    };

    let bound = running
        .local_addr
        .map(|a| a.to_string())
        .unwrap_or(local_bind);
    state.running_tunnels.lock().map_err(|e| e.to_string())?.insert(
        tunnel_id,
        TrackedTunnel {
            ssh_tab_id,
            _handle: running,
        },
    );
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
pub fn upsert_tunnel(state: State<'_, AppState>, tunnel: StoredTunnel) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .upsert_tunnel(&tunnel)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_tunnel(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let _ = state
        .running_tunnels
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&id);
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .delete_tunnel(&id)
        .map_err(|e| e.to_string())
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

#[tauri::command]
pub fn delete_snippet(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .delete_snippet(&id)
        .map_err(|e| e.to_string())
}

// --- Macros CRUD & Concurrent Multi-Tab Runner (FR-305) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroProgressEventPayload {
    pub run_id: String,
    pub macro_id: String,
    pub tab_id: String,
    pub step_index: usize,
    pub total_steps: usize,
    pub step_kind: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacroTabResultDto {
    pub tab_id: String,
    pub status: String,
    pub error: Option<String>,
    pub steps_completed: usize,
}

struct MacroRunGuard {
    registry: TransferRegistry,
    run_id: String,
    token: Arc<AtomicBool>,
}

impl MacroRunGuard {
    fn register(registry: &TransferRegistry, run_id: String) -> Result<(Self, Arc<AtomicBool>), String> {
        let token = Arc::new(AtomicBool::new(false));
        let mut map = registry.lock().map_err(|e| e.to_string())?;
        if let Some(prev) = map.insert(run_id.clone(), Arc::clone(&token)) {
            prev.store(true, Ordering::SeqCst);
        }
        Ok((
            Self {
                registry: Arc::clone(registry),
                run_id,
                token: Arc::clone(&token),
            },
            token,
        ))
    }
}

impl Drop for MacroRunGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.registry.lock() {
            if map
                .get(&self.run_id)
                .map(|existing| Arc::ptr_eq(existing, &self.token))
                .unwrap_or(false)
            {
                map.remove(&self.run_id);
            }
        }
    }
}

fn cancel_macro_run_registry(registry: &TransferRegistry, run_id: &str) -> Result<bool, String> {
    let map = registry.lock().map_err(|e| e.to_string())?;
    if let Some(token) = map.get(run_id) {
        token.store(true, Ordering::SeqCst);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub fn list_macros(state: State<'_, AppState>) -> Result<Vec<MacroDefinition>, String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .list_macros()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn upsert_macro(
    state: State<'_, AppState>,
    macro_def: MacroDefinition,
) -> Result<(), String> {
    if macro_def.name.trim().is_empty() {
        return Err("Macro name cannot be empty".into());
    }
    if macro_def.steps.is_empty() {
        return Err("Macro must contain at least one step".into());
    }
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .upsert_macro(&macro_def)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_macro(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .delete_macro(&id)
        .map_err(|e| e.to_string())
}

async fn run_macro_on_tabs_inner(
    state: &AppState,
    app: Option<AppHandle>,
    run_id: Option<String>,
    macro_id: String,
    tab_ids: Vec<String>,
    vars: HashMap<String, String>,
    per_tab_vars: Option<HashMap<String, HashMap<String, String>>>,
) -> Result<Vec<MacroTabResultDto>, String> {
    if tab_ids.is_empty() {
        return Err("Select at least one terminal tab to run this macro".into());
    }
    let def = state
        .store
        .lock()
        .map_err(|e| e.to_string())?
        .get_macro(&macro_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Macro '{macro_id}' not found"))?;
    if def.steps.is_empty() {
        return Err("Macro has no steps".into());
    }

    let rid = run_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("mrun-{}", Uuid::new_v4()));
    let (_guard, cancel_token) = MacroRunGuard::register(&state.active_macros, rid.clone())?;

    let mut handles: Vec<(String, Option<tokio::task::JoinHandle<MacroTabResultDto>>, Option<MacroTabResultDto>)> =
        Vec::with_capacity(tab_ids.len());

    for tid in tab_ids {
        // Subscribe BEFORE spawning so fast terminal responses are never missed
        match state.sessions.subscribe_output(&tid) {
            Err(e) => {
                let err_msg = e.to_string();
                if let Some(ref app_h) = app {
                    let _ = app_h.emit(
                        "macro:progress",
                        MacroProgressEventPayload {
                            run_id: rid.clone(),
                            macro_id: macro_id.clone(),
                            tab_id: tid.clone(),
                            step_index: 0,
                            total_steps: def.steps.len(),
                            step_kind: "error".into(),
                            status: "error".into(),
                            detail: err_msg.clone(),
                        },
                    );
                }
                handles.push((
                    tid.clone(),
                    None,
                    Some(MacroTabResultDto {
                        tab_id: tid,
                        status: "error".into(),
                        error: Some(err_msg),
                        steps_completed: 0,
                    }),
                ));
            }
            Ok(mut out_rx) => {
                let sessions = Arc::clone(&state.sessions);
                let def_clone = def.clone();
                let mut vars_clone = vars.clone();
                if let Some(tab_overrides) = per_tab_vars.as_ref().and_then(|m| m.get(&tid)) {
                    for (k, v) in tab_overrides {
                        if vars_clone.get(k).map(|s| s.is_empty()).unwrap_or(true) {
                            vars_clone.insert(k.clone(), v.clone());
                        }
                    }
                }
                let cancel_clone = Arc::clone(&cancel_token);
                let app_clone = app.clone();
                let rid_clone = rid.clone();
                let mid_clone = macro_id.clone();
                let tid_clone = tid.clone();

                let jh = tokio::spawn(async move {
                    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let sessions_writer = Arc::clone(&sessions);
                    let tid_writer = tid_clone.clone();
                    let writer_task = tokio::spawn(async move {
                        while let Some(bytes) = in_rx.recv().await {
                            if let Err(e) = sessions_writer.write(&tid_writer, &bytes) {
                                return Err(e.to_string());
                            }
                        }
                        Ok::<(), String>(())
                    });

                    let total_steps = def_clone.steps.len();
                    let mut last_done_steps = 0usize;
                    let run_res = run_macro_with_progress(
                        &def_clone,
                        &vars_clone,
                        &in_tx,
                        &mut out_rx,
                        cancel_clone,
                        |ev| {
                            if ev.status == "done" {
                                last_done_steps = ev.step_index + 1;
                            }
                            if let Some(ref app_h) = app_clone {
                                let _ = app_h.emit(
                                    "macro:progress",
                                    MacroProgressEventPayload {
                                        run_id: rid_clone.clone(),
                                        macro_id: mid_clone.clone(),
                                        tab_id: tid_clone.clone(),
                                        step_index: ev.step_index,
                                        total_steps: ev.total_steps,
                                        step_kind: ev.step_kind,
                                        status: ev.status,
                                        detail: ev.detail,
                                    },
                                );
                            }
                        },
                    )
                    .await;

                    drop(in_tx);
                    let write_res = match writer_task.await {
                        Ok(inner) => inner,
                        Err(e) => Err(format!("Macro writer task failed: {e}")),
                    };

                    let (status, error, steps_completed) = match (run_res, write_res) {
                        (Ok(n), Ok(())) => ("done".to_string(), None, n),
                        (Ok(_), Err(we)) => (
                            "error".to_string(),
                            Some(we),
                            last_done_steps.saturating_sub(1),
                        ),
                        (Err(MacroError::Cancelled), _) => (
                            "cancelled".to_string(),
                            Some("Cancelled by user".into()),
                            last_done_steps,
                        ),
                        (Err(e), _) => ("error".to_string(), Some(e.to_string()), last_done_steps),
                    };

                    if let Some(ref app_h) = app_clone {
                        let _ = app_h.emit(
                            "macro:progress",
                            MacroProgressEventPayload {
                                run_id: rid_clone,
                                macro_id: mid_clone,
                                tab_id: tid_clone.clone(),
                                step_index: steps_completed.saturating_sub(1),
                                total_steps,
                                step_kind: "complete".into(),
                                status: status.clone(),
                                detail: error.clone().unwrap_or_else(|| "Completed".into()),
                            },
                        );
                    }

                    MacroTabResultDto {
                        tab_id: tid_clone,
                        status,
                        error,
                        steps_completed,
                    }
                });
                handles.push((tid, Some(jh), None));
            }
        }
    }

    let mut out = Vec::with_capacity(handles.len());
    for (tid, jh_opt, immediate) in handles {
        if let Some(res) = immediate {
            out.push(res);
        } else if let Some(jh) = jh_opt {
            match jh.await {
                Ok(res) => out.push(res),
                Err(e) => out.push(MacroTabResultDto {
                    tab_id: tid,
                    status: "error".into(),
                    error: Some(format!("Macro task failed: {e}")),
                    steps_completed: 0,
                }),
            }
        }
    }
    Ok(out)
}

#[tauri::command]
pub async fn run_macro_on_tabs(
    app: AppHandle,
    state: State<'_, AppState>,
    run_id: Option<String>,
    macro_id: String,
    tab_ids: Vec<String>,
    vars: Option<HashMap<String, String>>,
    per_tab_vars: Option<HashMap<String, HashMap<String, String>>>,
) -> Result<Vec<MacroTabResultDto>, String> {
    state.touch();
    run_macro_on_tabs_inner(
        &state,
        Some(app),
        run_id,
        macro_id,
        tab_ids,
        vars.unwrap_or_default(),
        per_tab_vars,
    )
    .await
}

#[tauri::command]
pub fn cancel_macro_run(state: State<'_, AppState>, run_id: String) -> Result<bool, String> {
    cancel_macro_run_registry(&state.active_macros, &run_id)
}

// =========================================================================
// 6. Phase 4: Daemons, KeyGen, Subnet/Scanner, Diff, X11, Packages & Customizer
// =========================================================================

#[derive(Clone, Serialize)]
pub struct DaemonStartDto {
    pub bind_addr: String,
    pub username: Option<String>,
    pub one_time_password: Option<String>,
}

impl std::fmt::Debug for DaemonStartDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonStartDto")
            .field("bind_addr", &self.bind_addr)
            .field("username", &self.username)
            .field(
                "one_time_password",
                &self.one_time_password.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Drop for DaemonStartDto {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.one_time_password {
            pw.zeroize();
        }
    }
}

#[tauri::command]
pub async fn start_daemon(
    app: AppHandle,
    state: State<'_, AppState>,
    kind: String,
    bind: String,
    root_dir: Option<String>,
    username: Option<String>,
    password: Option<String>,
) -> Result<DaemonStartDto, String> {
    let mut password = password.map(Zeroizing::new);
    let key = kind.to_lowercase();
    // Stop any previous daemon of this kind before rebinding to prevent AddrInUse (I4)
    state
        .running_daemons
        .lock()
        .map_err(|e| e.to_string())?
        .remove(&key);

    let (log_tx, mut log_rx) = mpsc::channel::<DaemonLogEvent>(256);
    let app_logs = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(ev) = log_rx.recv().await {
            let _ = app_logs.emit("daemon:log", ev);
        }
    });

    let root = root_dir
        .map(|p| expand_tilde(&PathBuf::from(p)))
        .unwrap_or_else(|| state.data_dir.join("daemon-root"));
    let _ = std::fs::create_dir_all(&root);

    let mut ftp_user_out: Option<String> = None;
    let mut ftp_pass_out: Option<Zeroizing<String>> = None;

    let daemon = match key.as_str() {
        "tftp" => start_tftp_server(&bind, root, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        "http" => start_http_server(&bind, root, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        "syslog" => start_syslog_receiver(&bind, log_tx)
            .await
            .map_err(|e| e.to_string())?,
        "ftp" => {
            let ftp_user = username
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "rtermus".to_string());
            let ftp_pass = password
                .take()
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| Zeroizing::new(generate_ephemeral_ftp_password()));
            ftp_user_out = Some(ftp_user.clone());
            ftp_pass_out = Some(ftp_pass.clone());
            start_ftp_server_with_root(&bind, root, ftp_user, (*ftp_pass).clone(), log_tx)
                .await
                .map_err(|e| e.to_string())?
        }
        other => {
            return Err(format!("Unsupported daemon kind: {other}"));
        }
    };

    let bound = daemon.bind_addr.to_string();
    state
        .running_daemons
        .lock()
        .map_err(|e| e.to_string())?
        .insert(key, daemon);
    Ok(DaemonStartDto {
        bind_addr: bound,
        username: ftp_user_out,
        one_time_password: ftp_pass_out.map(|p| (*p).clone()),
    })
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
pub async fn generate_ssh_key(
    algorithm: KeyAlgorithm,
    comment: String,
    mut passphrase: Option<String>,
) -> Result<GeneratedKeyPair, String> {
    tokio::task::spawn_blocking(move || {
        let res = generate_ssh_keypair(algorithm, &comment, passphrase.as_deref())
            .map_err(|e| e.to_string());
        if let Some(ref mut pw) = passphrase {
            pw.zeroize();
        }
        res
    })
    .await
    .map_err(|e| e.to_string())?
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

#[tauri::command]
pub fn detect_remote_client_cmd(protocol: String) -> RemoteClientStatus {
    detect_remote_client(&protocol)
}

#[derive(Debug, Clone, Deserialize)]
pub struct LaunchRemoteDesktopInput {
    pub protocol: String,
    pub host: Option<String>,
    pub port: u16,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub resolution: Option<String>,
    pub fullscreen: Option<bool>,
    pub view_only: Option<bool>,
    pub xdmcp_mode: Option<String>,
    pub xdmcp_display: Option<String>,
    pub dry_run: Option<bool>,
}

fn parse_xdmcp_mode(mode: Option<&str>) -> XdmcpMode {
    match mode.unwrap_or("query").to_lowercase().as_str() {
        "indirect" => XdmcpMode::Indirect,
        "broadcast" => XdmcpMode::Broadcast,
        _ => XdmcpMode::Query,
    }
}

#[tauri::command]
pub async fn probe_remote_desktop(
    protocol: String,
    host: Option<String>,
    port: u16,
    xdmcp_mode: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<RemoteProbeResult, String> {
    let ms = timeout_ms.unwrap_or(3000);
    match protocol.to_lowercase().as_str() {
        "rdp" => {
            let h = host.ok_or_else(|| "RDP host is required".to_string())?;
            probe_rdp(&h, port, ms).await.map_err(|e| e.to_string())
        }
        "vnc" => {
            let h = host.ok_or_else(|| "VNC host is required".to_string())?;
            probe_vnc(&h, port, ms).await.map_err(|e| e.to_string())
        }
        "xdmcp" => {
            let mode = parse_xdmcp_mode(xdmcp_mode.as_deref());
            probe_xdmcp(host.as_deref(), port, mode, ms)
                .await
                .map_err(|e| e.to_string())
        }
        other => Err(format!("Unsupported remote desktop protocol: {other}")),
    }
}

#[tauri::command]
pub fn launch_remote_desktop(
    input: LaunchRemoteDesktopInput,
) -> Result<LaunchRemoteDesktopResult, String> {
    let proto_lower = input.protocol.to_lowercase();
    let dry_run = input.dry_run.unwrap_or(false);
    let mut rdp_opts_for_file: Option<RdpLaunchOptions> = None;

    let mut spec = match proto_lower.as_str() {
        "rdp" => {
            let h = input
                .host
                .ok_or_else(|| "RDP host is required".to_string())?;
            let opts = RdpLaunchOptions {
                host: h,
                port: input.port,
                username: input.username,
                domain: input.domain,
                resolution: input.resolution,
                fullscreen: input.fullscreen.unwrap_or(false),
            };
            let s = build_rdp_command_with_options(&opts).map_err(|e| e.to_string())?;
            rdp_opts_for_file = Some(opts);
            s
        }
        "vnc" => {
            let h = input
                .host
                .ok_or_else(|| "VNC host is required".to_string())?;
            build_vnc_command_with_options(&VncLaunchOptions {
                host: h,
                port: input.port,
                view_only: input.view_only.unwrap_or(false),
            })
            .map_err(|e| e.to_string())?
        }
        "xdmcp" => build_external_xdmcp_command(&XdmcpLaunchOptions {
            host: input.host,
            port: input.port,
            mode: parse_xdmcp_mode(input.xdmcp_mode.as_deref()),
            display: input.xdmcp_display,
            resolution: input.resolution,
        })
        .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported remote desktop protocol: {other}")),
    };

    let command_preview = spec.display_preview();
    if dry_run {
        return Ok(LaunchRemoteDesktopResult {
            command_preview,
            launched: false,
            message: "Command preview ready".into(),
        });
    }

    if proto_lower == "rdp" {
        let client_status = detect_remote_client("rdp");
        if !client_status.installed {
            return Err(format!(
                "No native RDP client installed on this OS. Run `{}` (or `brew install freerdp` on macOS) and try again.",
                client_status.install_hint
            ));
        }
        if let Some(ref opts) = rdp_opts_for_file {
            if let Some(arg) = spec.args.iter_mut().find(|a| a.ends_with(".rdp")) {
                let rdp_path = write_temp_rdp_file(opts).map_err(|e| e.to_string())?;
                *arg = rdp_path.to_string_lossy().into_owned();
            }
        }
    }

    let message = spawn_external_command(&spec).map_err(|e| e.to_string())?;
    Ok(LaunchRemoteDesktopResult {
        command_preview,
        launched: true,
        message,
    })
}

// =========================================================================
// 7. Embedded RDP & VNC Remote Viewer + Cross-Remote Clipboard Bridge
// =========================================================================

const RDP_TLS_KNOWN_HOSTS_SCOPE: &str = "rdp-tls";

#[derive(Clone, Serialize)]
pub struct RemoteStatusPayload {
    pub tab_id: String,
    pub message: String,
}

#[derive(Clone, Serialize)]
pub struct RemoteCertPromptPayload {
    pub tab_id: String,
    pub host_port: String,
    pub fingerprint: String,
    pub sha256_hex: String,
}

#[derive(Clone, Serialize)]
pub struct RemoteCertMismatchPayload {
    pub tab_id: String,
    pub host_port: String,
    pub expected: String,
    pub actual: String,
    pub actual_sha256_hex: String,
}

#[derive(Clone, Serialize)]
pub struct RemoteDimensionsPayload {
    pub tab_id: String,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Serialize)]
pub struct RemoteFramePayload {
    pub tab_id: String,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub rgba_b64: String,
}

#[derive(Clone, Serialize)]
pub struct RemoteFrameCopyPayload {
    pub tab_id: String,
    pub src_x: u32,
    pub src_y: u32,
    pub dst_x: u32,
    pub dst_y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Serialize)]
pub struct RemoteClipboardPayload {
    pub tab_id: String,
    pub source_label: String,
    pub text: String,
    pub forwarded_tabs: Vec<String>,
}

#[derive(Clone, Serialize)]
pub struct RemoteDisconnectedPayload {
    pub tab_id: String,
}

#[derive(Clone, Deserialize)]
pub struct OpenRdpViewerInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub domain: Option<String>,
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub saved_session_id: Option<String>,
    pub source_label: Option<String>,
    pub auto_sync_clipboard: Option<bool>,
    pub trust_cert_sha256: Option<String>,
}

impl Drop for OpenRdpViewerInput {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.password {
            pw.zeroize();
        }
    }
}

impl std::fmt::Debug for OpenRdpViewerInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenRdpViewerInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
pub struct OpenVncViewerInput {
    pub tab_id: Option<String>,
    pub host: String,
    pub port: u16,
    pub password: Option<String>,
    pub saved_session_id: Option<String>,
    pub source_label: Option<String>,
    pub auto_sync_clipboard: Option<bool>,
}

impl Drop for OpenVncViewerInput {
    fn drop(&mut self) {
        if let Some(ref mut pw) = self.password {
            pw.zeroize();
        }
    }
}

impl std::fmt::Debug for OpenVncViewerInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenVncViewerInput")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

fn resolve_saved_viewer_password(
    state: &AppState,
    explicit: &mut Option<String>,
    saved_session_id: Option<&str>,
    proto_label: &str,
) -> Result<String, String> {
    if let Some(ref mut pw) = explicit {
        if !pw.is_empty() {
            let val = pw.clone();
            pw.zeroize();
            return Ok(val);
        }
    }
    if let Some(sid) = saved_session_id {
        let store_guard = state.store.lock().map_err(|e| e.to_string())?;
        let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
        if let Some(rec) = store_guard.get_session(sid).map_err(|e| e.to_string())? {
            if let Some(ref blob) = rec.encrypted_secret {
                let dek = dek_guard.as_ref().ok_or_else(|| {
                    format!(
                        "Vault is locked; unlock Vault to use saved {proto_label} password or enter it inline"
                    )
                })?;
                let plain = decrypt_secret(dek, blob).map_err(|e| e.to_string())?;
                return Ok(String::from_utf8_lossy(&plain).into_owned());
            }
        }
    }
    Ok(String::new())
}

#[allow(clippy::too_many_arguments)]
fn spawn_viewer_event_pump(
    app: AppHandle,
    tab_id: String,
    source_label: String,
    own_tx: mpsc::Sender<ViewerInputEvent>,
    viewer_sessions: ViewerSessionMap,
    viewer_auto_sync: Arc<Mutex<HashMap<String, bool>>>,
    shared_clipboard: Arc<Mutex<String>>,
    mut event_rx: mpsc::Receiver<ViewerEvent>,
) {
    tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            match ev {
                ViewerEvent::Status(message) => {
                    let _ = app.emit(
                        "remote:status",
                        RemoteStatusPayload {
                            tab_id: tab_id.clone(),
                            message,
                        },
                    );
                }
                ViewerEvent::CertVerifyRequired {
                    host_port,
                    sha256_hex,
                } => {
                    let _ = app.emit(
                        "remote:cert_prompt",
                        RemoteCertPromptPayload {
                            tab_id: tab_id.clone(),
                            host_port,
                            fingerprint: format_colon_fingerprint(&sha256_hex),
                            sha256_hex,
                        },
                    );
                }
                ViewerEvent::CertMismatch {
                    host_port,
                    expected,
                    actual,
                } => {
                    let _ = app.emit(
                        "remote:cert_mismatch",
                        RemoteCertMismatchPayload {
                            tab_id: tab_id.clone(),
                            host_port,
                            expected: format_colon_fingerprint(&expected),
                            actual: format_colon_fingerprint(&actual),
                            actual_sha256_hex: actual,
                        },
                    );
                }
                ViewerEvent::Connected { width, height } => {
                    let _ = app.emit(
                        "remote:connected",
                        RemoteDimensionsPayload {
                            tab_id: tab_id.clone(),
                            width,
                            height,
                        },
                    );
                }
                ViewerEvent::Resized { width, height } => {
                    let _ = app.emit(
                        "remote:resized",
                        RemoteDimensionsPayload {
                            tab_id: tab_id.clone(),
                            width,
                            height,
                        },
                    );
                }
                ViewerEvent::FrameUpdate {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    let _ = app.emit(
                        "remote:frame",
                        RemoteFramePayload {
                            tab_id: tab_id.clone(),
                            x,
                            y,
                            width,
                            height,
                            rgba_b64: B64.encode(&rgba),
                        },
                    );
                }
                ViewerEvent::FrameCopy {
                    src_x,
                    src_y,
                    dst_x,
                    dst_y,
                    width,
                    height,
                } => {
                    let _ = app.emit(
                        "remote:frame_copy",
                        RemoteFrameCopyPayload {
                            tab_id: tab_id.clone(),
                            src_x,
                            src_y,
                            dst_x,
                            dst_y,
                            width,
                            height,
                        },
                    );
                }
                ViewerEvent::ClipboardText(text) => {
                    let source_sync_enabled = viewer_auto_sync
                        .lock()
                        .ok()
                        .and_then(|m| m.get(&tab_id).copied())
                        .unwrap_or(false);
                    if let Ok(mut clip) = shared_clipboard.lock() {
                        *clip = text.clone();
                    }
                    let mut forwarded_tabs = Vec::new();
                    if source_sync_enabled {
                        let targets: Vec<(String, mpsc::Sender<ViewerInputEvent>)> = {
                            if let Ok(sessions) = viewer_sessions.lock() {
                                let sync_map = viewer_auto_sync.lock().ok();
                                sessions
                                    .iter()
                                    .filter(|(tid, _)| tid.as_str() != tab_id.as_str())
                                    .filter(|(tid, _)| {
                                        sync_map
                                            .as_ref()
                                            .and_then(|m| m.get(tid.as_str()).copied())
                                            .unwrap_or(false)
                                    })
                                    .map(|(tid, tx)| (tid.clone(), tx.clone()))
                                    .collect()
                            } else {
                                Vec::new()
                            }
                        };
                        for (tid, tx) in targets {
                            if tx
                                .try_send(ViewerInputEvent::ClipboardText(text.clone()))
                                .is_ok()
                            {
                                forwarded_tabs.push(tid);
                            }
                        }
                    }
                    let _ = app.emit(
                        "remote:clipboard",
                        RemoteClipboardPayload {
                            tab_id: tab_id.clone(),
                            source_label: source_label.clone(),
                            text,
                            forwarded_tabs,
                        },
                    );
                }
                ViewerEvent::Error(message) => {
                    let _ = app.emit(
                        "remote:error",
                        RemoteStatusPayload {
                            tab_id: tab_id.clone(),
                            message,
                        },
                    );
                }
                ViewerEvent::Disconnected => {
                    if let Ok(mut guard) = viewer_sessions.lock() {
                        let should_remove = guard
                            .get(&tab_id)
                            .is_some_and(|cur| cur.same_channel(&own_tx));
                        if should_remove {
                            guard.remove(&tab_id);
                            if let Ok(mut sync_guard) = viewer_auto_sync.lock() {
                                sync_guard.remove(&tab_id);
                            }
                        }
                    }
                    let _ = app.emit(
                        "remote:disconnected",
                        RemoteDisconnectedPayload {
                            tab_id: tab_id.clone(),
                        },
                    );
                    break;
                }
            }
        }
    });
}

#[tauri::command]
pub async fn open_rdp_viewer(
    app: AppHandle,
    state: State<'_, AppState>,
    mut input: OpenRdpViewerInput,
) -> Result<String, String> {
    state.touch();
    let host = input.host.trim().to_string();
    if host.is_empty() {
        return Err("RDP host is required".to_string());
    }
    let username = input.username.trim().to_string();
    if username.is_empty() {
        return Err("RDP username is required".to_string());
    }

    let password = resolve_saved_viewer_password(
        &state,
        &mut input.password,
        input.saved_session_id.as_deref(),
        "RDP",
    )?;

    let tid = input
        .tab_id
        .clone()
        .unwrap_or_else(|| format!("rdp-{}", Uuid::new_v4()));
    let host_port = format!("{host}:{}", input.port);

    let trusted_cert_sha256 = {
        let store = state.store.lock().map_err(|e| e.to_string())?;
        let explicit_norm = input
            .trust_cert_sha256
            .as_deref()
            .map(|fp| fp.replace(':', "").to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(norm) = explicit_norm {
            store
                .save_known_host(RDP_TLS_KNOWN_HOSTS_SCOPE, &host_port, "rdp-tls", &norm)
                .map_err(|e| e.to_string())?;
            Some(norm)
        } else {
            store
                .get_known_host(RDP_TLS_KNOWN_HOSTS_SCOPE, &host_port)
                .map_err(|e| e.to_string())?
                .map(|r| r.fingerprint_sha256)
        }
    };

    let auto_sync = input.auto_sync_clipboard.unwrap_or(false);
    let source_label = input
        .source_label
        .take()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("RDP {host_port}"));

    let (input_tx, input_rx) = mpsc::channel::<ViewerInputEvent>(256);
    let (event_tx, event_rx) = mpsc::channel::<ViewerEvent>(64);
    state.register_viewer(tid.clone(), input_tx.clone(), auto_sync);

    let params = RdpViewerParams {
        host,
        port: input.port,
        username,
        password,
        domain: input.domain.take(),
        width: input.width.unwrap_or(1280),
        height: input.height.unwrap_or(800),
        trusted_cert_sha256,
    };

    tokio::spawn(async move {
        run_rdp_viewer(params, input_rx, event_tx).await;
    });

    spawn_viewer_event_pump(
        app,
        tid.clone(),
        source_label,
        input_tx,
        Arc::clone(&state.viewer_sessions),
        Arc::clone(&state.viewer_auto_sync),
        Arc::clone(&state.shared_clipboard),
        event_rx,
    );

    Ok(tid)
}

#[tauri::command]
pub async fn open_vnc_viewer(
    app: AppHandle,
    state: State<'_, AppState>,
    mut input: OpenVncViewerInput,
) -> Result<String, String> {
    state.touch();
    let host = input.host.trim().to_string();
    if host.is_empty() {
        return Err("VNC host is required".to_string());
    }

    let password = resolve_saved_viewer_password(
        &state,
        &mut input.password,
        input.saved_session_id.as_deref(),
        "VNC",
    )?;

    let tid = input
        .tab_id
        .clone()
        .unwrap_or_else(|| format!("vnc-{}", Uuid::new_v4()));
    let host_port = format!("{host}:{}", input.port);
    let auto_sync = input.auto_sync_clipboard.unwrap_or(false);
    let source_label = input
        .source_label
        .take()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VNC {host_port}"));

    let (input_tx, input_rx) = mpsc::channel::<ViewerInputEvent>(256);
    let (event_tx, event_rx) = mpsc::channel::<ViewerEvent>(64);
    state.register_viewer(tid.clone(), input_tx.clone(), auto_sync);

    let params = VncViewerParams {
        host,
        port: input.port,
        password,
    };

    tokio::spawn(async move {
        run_vnc_viewer(params, input_rx, event_tx).await;
    });

    spawn_viewer_event_pump(
        app,
        tid.clone(),
        source_label,
        input_tx,
        Arc::clone(&state.viewer_sessions),
        Arc::clone(&state.viewer_auto_sync),
        Arc::clone(&state.shared_clipboard),
        event_rx,
    );

    Ok(tid)
}

fn get_viewer_sender(
    state: &AppState,
    tab_id: &str,
) -> Result<mpsc::Sender<ViewerInputEvent>, String> {
    state
        .viewer_sessions
        .lock()
        .map_err(|e| e.to_string())?
        .get(tab_id)
        .cloned()
        .ok_or_else(|| format!("Remote viewer '{tab_id}' is not connected"))
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn remote_viewer_mouse(
    state: State<'_, AppState>,
    tab_id: String,
    kind: String,
    x: u16,
    y: u16,
    button: Option<ViewerMouseButton>,
    delta_x: Option<i16>,
    delta_y: Option<i16>,
) -> Result<(), String> {
    let tx = get_viewer_sender(&state, &tab_id)?;
    match kind.as_str() {
        "move" => {
            let _ = tx.try_send(ViewerInputEvent::PointerMove { x, y });
            Ok(())
        }
        "down" => {
            let btn = button.unwrap_or(ViewerMouseButton::Left);
            tx.send(ViewerInputEvent::PointerButton {
                x,
                y,
                button: btn,
                pressed: true,
            })
            .await
            .map_err(|_| "Remote viewer disconnected".to_string())
        }
        "up" => {
            let btn = button.unwrap_or(ViewerMouseButton::Left);
            tx.send(ViewerInputEvent::PointerButton {
                x,
                y,
                button: btn,
                pressed: false,
            })
            .await
            .map_err(|_| "Remote viewer disconnected".to_string())
        }
        "scroll" => tx
            .send(ViewerInputEvent::Scroll {
                x,
                y,
                delta_x: delta_x.unwrap_or(0),
                delta_y: delta_y.unwrap_or(0),
            })
            .await
            .map_err(|_| "Remote viewer disconnected".to_string()),
        other => Err(format!("Unsupported mouse event kind: {other}")),
    }
}

#[tauri::command]
pub async fn remote_viewer_key(
    state: State<'_, AppState>,
    tab_id: String,
    code: String,
    key: String,
    pressed: bool,
) -> Result<(), String> {
    let tx = get_viewer_sender(&state, &tab_id)?;
    if let Some(mapped) = parse_dom_key(&code, &key) {
        tx.send(ViewerInputEvent::Key {
            code: mapped,
            pressed,
        })
        .await
        .map_err(|_| "Remote viewer disconnected".to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn remote_viewer_special_key(
    state: State<'_, AppState>,
    tab_id: String,
    combo: String,
) -> Result<(), String> {
    let tx = get_viewer_sender(&state, &tab_id)?;
    let keys =
        parse_special_combo(&combo).ok_or_else(|| format!("Unknown special key combo: {combo}"))?;
    tx.send(ViewerInputEvent::KeyCombo(keys))
        .await
        .map_err(|_| "Remote viewer disconnected".to_string())
}

#[tauri::command]
pub async fn remote_viewer_type_text(
    state: State<'_, AppState>,
    tab_id: String,
    text: String,
) -> Result<(), String> {
    if text.chars().count() > 4096 {
        return Err("Type-text payload exceeds 4,096 characters; use Clipboard Sync instead".into());
    }
    let tx = get_viewer_sender(&state, &tab_id)?;
    tx.send(ViewerInputEvent::TypeText(text))
        .await
        .map_err(|_| "Remote viewer disconnected".to_string())
}

#[tauri::command]
pub async fn remote_viewer_release_modifiers(
    state: State<'_, AppState>,
    tab_id: String,
) -> Result<(), String> {
    let tx = get_viewer_sender(&state, &tab_id)?;
    tx.send(ViewerInputEvent::ReleaseAllModifiers)
        .await
        .map_err(|_| "Remote viewer disconnected".to_string())
}

#[tauri::command]
pub async fn remote_viewer_clipboard_push(
    state: State<'_, AppState>,
    tab_id: Option<String>,
    text: String,
    broadcast_all: bool,
) -> Result<Vec<String>, String> {
    state.touch();
    if broadcast_all {
        return Ok(state.broadcast_remote_clipboard(None, &text, true));
    }
    if let Ok(mut clip) = state.shared_clipboard.lock() {
        *clip = text.clone();
    }
    let tid = tab_id.ok_or_else(|| "Target tab_id is required when broadcast_all is false".to_string())?;
    let tx = get_viewer_sender(&state, &tid)?;
    tx.send(ViewerInputEvent::ClipboardText(text))
        .await
        .map_err(|_| "Remote viewer disconnected".to_string())?;
    Ok(vec![tid])
}

#[tauri::command]
pub fn remote_viewer_set_auto_sync(
    state: State<'_, AppState>,
    tab_id: String,
    enabled: bool,
) -> Result<bool, String> {
    state
        .viewer_auto_sync
        .lock()
        .map_err(|e| e.to_string())?
        .insert(tab_id, enabled);
    Ok(enabled)
}

#[tauri::command]
pub fn remote_viewer_disconnect(state: State<'_, AppState>, tab_id: String) -> Result<(), String> {
    state.unregister_viewer(&tab_id);
    Ok(())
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

const MAX_PROFILE_IMPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportFileResultDto {
    pub file_path: String,
    pub bytes_written: u64,
    pub format: String,
    pub folders_count: usize,
    pub sessions_count: usize,
    pub tunnels_count: usize,
    pub snippets_count: usize,
    pub macros_count: usize,
    pub included_secrets: bool,
}

async fn export_profile_to_file_inner(
    state: &AppState,
    profile_name: String,
    format: String,
    passphrase: Option<String>,
    strip_secrets: bool,
    destination_dir: Option<String>,
) -> Result<ExportFileResultDto, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    let fmt = format.trim().to_ascii_lowercase();
    if fmt != "enc" && fmt != "json" {
        return Err(format!("Unsupported export format '{format}'; expected 'enc' or 'json'"));
    }
    if fmt == "enc" && passphrase.as_deref().map(String::as_str).unwrap_or("").is_empty() {
        return Err("Encryption passphrase is required for .rustterm.enc export".into());
    }

    let dest_dir = match destination_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => {
            let p = PathBuf::from(custom);
            if !p.is_dir() {
                return Err(format!("Destination directory does not exist: {custom}"));
            }
            p
        }
        None => {
            let p = PathBuf::from(default_local_dirs().downloads_dir);
            std::fs::create_dir_all(&p).map_err(|e| format!("Failed to prepare Downloads folder: {e}"))?;
            p
        }
    };

    let clean_name = profile_name.trim();
    let effective_name = if clean_name.is_empty() {
        "RTermus Profile"
    } else {
        clean_name
    }
    .to_string();
    let slug = sanitize_log_filename(&effective_name);
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let ext = if fmt == "enc" { "rustterm.enc" } else { "rustterm.json" };
    let filename = format!("{slug}-{stamp}.{ext}");
    let target_path = safe_download_target(&dest_dir, &filename).map_err(|e| e.to_string())?;

    if fmt == "enc" {
        let pw_len = passphrase.as_deref().map(|p| p.chars().count()).unwrap_or(0);
        if pw_len < MIN_EXPORT_PASSPHRASE_LEN {
            return Err(format!(
                "Export passphrase must be at least {MIN_EXPORT_PASSPHRASE_LEN} characters"
            ));
        }
    }

    let _permit = if fmt == "enc" {
        Some(
            state
                .vault_kdf_sem
                .acquire()
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    // Build single snapshot while briefly holding Store + DEK locks, then drop locks BEFORE Argon2id
    let snapshot = {
        let store_guard = state.store.lock().map_err(|e| e.to_string())?;
        let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
        build_profile_bundle_snapshot(
            &store_guard,
            &effective_name,
            WorkspaceSettings::default(),
            vec![],
            fmt == "json" || strip_secrets,
            dek_guard.as_ref(),
        )
        .map_err(|e| e.to_string())?
    };

    tokio::task::spawn_blocking(move || {
        let folders_count = snapshot.folders.len();
        let sessions_count = snapshot.sessions.len();
        let tunnels_count = snapshot.tunnels.len();
        let snippets_count = snapshot.snippets.len();
        let macros_count = snapshot.macros.len();

        let (payload, included_secrets) = if fmt == "json" {
            let json = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
            (json.into_bytes(), false)
        } else {
            let pw = passphrase.as_deref().map(String::as_str).unwrap_or("");
            let bytes = seal_profile_bundle(&snapshot, pw).map_err(|e| e.to_string())?;
            (bytes, !strip_secrets)
        };

        std::fs::write(&target_path, &payload)
            .map_err(|e| format!("Failed to write export file: {e}"))?;
        let _ = set_private_file_perms(&target_path);

        Ok(ExportFileResultDto {
            file_path: target_path.to_string_lossy().into_owned(),
            bytes_written: payload.len() as u64,
            format: fmt,
            folders_count,
            sessions_count,
            tunnels_count,
            snippets_count,
            macros_count,
            included_secrets,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn import_profile_from_content_inner(
    state: &AppState,
    format: String,
    content: String,
    passphrase: Option<String>,
) -> Result<ImportSummary, String> {
    let passphrase = passphrase.map(Zeroizing::new);
    if content.len() > MAX_PROFILE_IMPORT_BYTES {
        return Err("Profile import content exceeds the 16 MiB safety limit".into());
    }

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("Import content is empty".into());
    }
    let fmt = format.trim().to_ascii_lowercase();
    let treat_as_json = match fmt.as_str() {
        "json" => true,
        "enc" => false,
        "auto" | "" => trimmed.starts_with('{'),
        other => {
            return Err(format!(
                "Unsupported import format '{other}'; expected 'auto', 'enc', or 'json'"
            ))
        }
    };

    if treat_as_json {
        let store = Arc::clone(&state.store);
        let owned_trimmed = trimmed.to_string();
        return tokio::task::spawn_blocking(move || {
            let store_guard = store.lock().map_err(|e| e.to_string())?;
            import_plain_json_profile(&store_guard, &owned_trimmed).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?;
    }

    let _permit = state
        .vault_kdf_sem
        .acquire()
        .await
        .map_err(|e| e.to_string())?;
    let owned_trimmed = trimmed.to_string();

    // Decode & decrypt OUTSIDE Mutex<Store> so Argon2id never blocks other UI commands
    let mut bundle = tokio::task::spawn_blocking(move || {
        let compact_b64: String = owned_trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = B64
            .decode(&compact_b64)
            .map_err(|_| "Invalid bundle format: expected .rustterm.enc (Base64) or .json".to_string())?;
        if bytes.len() < 4 || &bytes[..4] != b"RTB1" {
            return Err("Invalid bundle format: expected .rustterm.enc (RTB1 header) or .json".into());
        }
        let pw = passphrase
            .as_deref()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Decryption passphrase is required for .rustterm.enc bundles".to_string())?;
        unseal_profile_bundle(&bytes, pw).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    let store = Arc::clone(&state.store);
    let dek_arc = Arc::clone(&state.dek);
    tokio::task::spawn_blocking(move || {
        let store_guard = store.lock().map_err(|e| e.to_string())?;
        let dek_guard = dek_arc.lock().map_err(|e| e.to_string())?;
        apply_profile_bundle_import(&store_guard, &mut bundle, dek_guard.as_ref(), false)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn export_profile_bundle(
    state: State<'_, AppState>,
    profile_name: String,
    passphrase: String,
    strip_secrets: bool,
) -> Result<String, String> {
    let passphrase = Zeroizing::new(passphrase);
    if passphrase.chars().count() < MIN_EXPORT_PASSPHRASE_LEN {
        return Err(format!(
            "Export passphrase must be at least {MIN_EXPORT_PASSPHRASE_LEN} characters"
        ));
    }
    let _permit = state
        .vault_kdf_sem
        .acquire()
        .await
        .map_err(|e| e.to_string())?;
    let snapshot = {
        let store_guard = state.store.lock().map_err(|e| e.to_string())?;
        let dek_guard = state.dek.lock().map_err(|e| e.to_string())?;
        build_profile_bundle_snapshot(
            &store_guard,
            &profile_name,
            WorkspaceSettings::default(),
            vec![],
            strip_secrets,
            dek_guard.as_ref(),
        )
        .map_err(|e| e.to_string())?
    };
    tokio::task::spawn_blocking(move || {
        let bytes = seal_profile_bundle(&snapshot, &passphrase).map_err(|e| e.to_string())?;
        Ok(B64.encode(bytes))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn export_profile_to_file(
    state: State<'_, AppState>,
    profile_name: String,
    format: String,
    passphrase: Option<String>,
    strip_secrets: bool,
    destination_dir: Option<String>,
) -> Result<ExportFileResultDto, String> {
    state.touch();
    export_profile_to_file_inner(
        &state,
        profile_name,
        format,
        passphrase,
        strip_secrets,
        destination_dir,
    )
    .await
}

#[tauri::command]
pub async fn import_profile_from_content(
    state: State<'_, AppState>,
    format: String,
    content: String,
    passphrase: Option<String>,
) -> Result<ImportSummary, String> {
    state.touch();
    import_profile_from_content_inner(&state, format, content, passphrase).await
}

#[tauri::command]
pub async fn import_profile_bundle(
    state: State<'_, AppState>,
    bundle_b64: String,
    passphrase: String,
) -> Result<ImportSummary, String> {
    state.touch();
    import_profile_from_content_inner(&state, "enc".into(), bundle_b64, Some(passphrase)).await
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

        assert!(state.lock_vault_now());
        assert!(state.dek.lock().unwrap().is_none());
        state.sessions.write("tab-live", b"still running\n").unwrap();
        assert_eq!(rx.try_recv().unwrap(), b"still running\n");
    }

    #[test]
    fn idle_autolock_triggers_when_elapsed_exceeds_timeout() {
        let mut state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("MasterKey#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);
        *state.autolock_minutes.lock().unwrap() = 1;
        state.boot_instant = Instant::now() - Duration::from_secs(120);
        state.last_activity_secs.store(0, Ordering::Relaxed);

        assert!(state.check_idle_autolock());
        assert!(state.dek.lock().unwrap().is_none());
    }

    #[test]
    fn upsert_session_preserves_saved_secret_when_editing_metadata() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("VaultKey#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        let created = state
            .upsert_session_inner(UpsertSessionInput {
                id: Some("sess-1".into()),
                folder_id: None,
                name: "SW-Core-01".into(),
                protocol: Protocol::Ssh,
                host: Some("10.0.0.1".into()),
                port: Some(22),
                username: Some("netadmin".into()),
                jump_host_id: None,
                auth_type: AuthType::Password,
                ssh_key_id: None,
                plaintext_secret: Some("CiscoSecret!99".into()),
                clear_secret: None,
                legacy_compat: Some(true),
                options_json: None,
            })
            .unwrap();
        assert!(created.has_secret);

        // Edit session name without passing plaintext_secret -> secret MUST stay intact!
        let edited = state
            .upsert_session_inner(UpsertSessionInput {
                id: Some("sess-1".into()),
                folder_id: None,
                name: "SW-Core-01-Renamed".into(),
                protocol: Protocol::Ssh,
                host: Some("10.0.0.1".into()),
                port: Some(22),
                username: Some("netadmin".into()),
                jump_host_id: None,
                auth_type: AuthType::Password,
                ssh_key_id: None,
                plaintext_secret: None,
                clear_secret: None,
                legacy_compat: Some(true),
                options_json: None,
            })
            .unwrap();
        assert!(edited.has_secret);

        let stored = state.store.lock().unwrap().get_session("sess-1").unwrap().unwrap();
        let dek_guard = state.dek.lock().unwrap();
        let dec = decrypt_secret(dek_guard.as_ref().unwrap(), stored.encrypted_secret.as_ref().unwrap()).unwrap();
        assert_eq!(&*dec, b"CiscoSecret!99");
    }

    #[test]
    fn resolves_multihop_jump_host_chain_in_outer_to_inner_order() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("JumpVault#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        state
            .upsert_session_inner(UpsertSessionInput {
                id: Some("bastion-1".into()),
                folder_id: None,
                name: "Bastion-Outer".into(),
                protocol: Protocol::Ssh,
                host: Some("203.0.113.10".into()),
                port: Some(2222),
                username: Some("ops".into()),
                jump_host_id: None,
                auth_type: AuthType::Password,
                ssh_key_id: None,
                plaintext_secret: Some("pw1".into()),
                clear_secret: None,
                legacy_compat: None,
                options_json: None,
            })
            .unwrap();

        state
            .upsert_session_inner(UpsertSessionInput {
                id: Some("bastion-2".into()),
                folder_id: None,
                name: "Bastion-Inner".into(),
                protocol: Protocol::Ssh,
                host: Some("172.16.0.2".into()),
                port: Some(22),
                username: Some("ops".into()),
                jump_host_id: Some("bastion-1".into()),
                auth_type: AuthType::Password,
                ssh_key_id: None,
                plaintext_secret: Some("pw2".into()),
                clear_secret: None,
                legacy_compat: None,
                options_json: None,
            })
            .unwrap();

        let store_guard = state.store.lock().unwrap();
        let dek_guard = state.dek.lock().unwrap();
        let chain = resolve_jump_host_chain(&store_guard, dek_guard.as_ref(), Some("bastion-2"), 80, 24).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].host, "203.0.113.10");
        assert_eq!(chain[1].host, "172.16.0.2");
    }

    #[test]
    fn utf8_stream_decoder_preserves_split_multibyte_characters() {
        let mut dec = Utf8StreamDecoder::default();
        let full = "Halo 🚀 RustTerm ✓";
        let bytes = full.as_bytes();
        // Split right in the middle of the 4-byte rocket emoji!
        let split = 7;
        let p1 = dec.push(&bytes[..split]);
        let p2 = dec.push(&bytes[split..]);
        assert_eq!(format!("{p1}{p2}"), full);
    }

    #[test]
    fn clone_and_move_session_preserve_encrypted_secrets_and_group_delete_ungroups() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("GroupVault#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        let group = state
            .store
            .lock()
            .unwrap()
            .create_folder(None, "Switches", 0)
            .unwrap();

        let orig = state
            .upsert_session_inner(UpsertSessionInput {
                id: Some("host-a".into()),
                folder_id: None,
                name: "Core-01".into(),
                protocol: Protocol::Ssh,
                host: Some("192.0.2.1".into()),
                port: Some(22),
                username: Some("ops".into()),
                jump_host_id: None,
                auth_type: AuthType::Password,
                ssh_key_id: None,
                plaintext_secret: Some("TopSecret#1".into()),
                clear_secret: None,
                legacy_compat: Some(true),
                options_json: None,
            })
            .unwrap();
        assert_eq!(orig.folder_id, None);

        // Move host into group -> preserves encrypted secret
        let moved = state
            .move_session_to_folder_inner("host-a", Some(group.id.clone()))
            .unwrap();
        assert_eq!(moved.folder_id, Some(group.id.clone()));
        assert!(moved.has_secret);

        // Clone host -> copies folder_id AND encrypted secret cleanly
        let cloned = state.clone_session_inner("host-a", None).unwrap();
        assert_ne!(cloned.id, "host-a");
        assert_eq!(cloned.name, "Core-01 (Copy)");
        assert_eq!(cloned.folder_id, Some(group.id.clone()));
        assert!(cloned.has_secret);

        let cloned_rec = state
            .store
            .lock()
            .unwrap()
            .get_session(&cloned.id)
            .unwrap()
            .unwrap();
        let dek_guard = state.dek.lock().unwrap();
        let dec = decrypt_secret(
            dek_guard.as_ref().unwrap(),
            cloned_rec.encrypted_secret.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(&*dec, b"TopSecret#1");

        // Deleting group ungroups both hosts without deleting them
        state.store.lock().unwrap().delete_folder(&group.id).unwrap();
        let all = state.store.lock().unwrap().list_sessions().unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|s| s.folder_id.is_none()));
    }

    #[test]
    fn saves_and_clones_ftp_telnet_sftp_rsh_vnc_rdp_xdmcp_sessions() {
        let state = test_state();
        let dek = state
            .store
            .lock()
            .unwrap()
            .initialize_vault("ProtoVault#2026")
            .unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        let protos = [
            ("ftp-1", Protocol::Ftp, 21, true),
            ("tel-1", Protocol::Telnet, 23, false),
            ("sftp-1", Protocol::Sftp, 22, true),
            ("rsh-1", Protocol::Rsh, 514, false),
            ("vnc-1", Protocol::Vnc, 5900, false),
            ("rdp-1", Protocol::Rdp, 3389, true),
            ("xdmcp-1", Protocol::Xdmcp, 177, false),
        ];

        for (id, proto, port, with_secret) in protos {
            let saved = state
                .upsert_session_inner(UpsertSessionInput {
                    id: Some(id.into()),
                    folder_id: None,
                    name: format!("Host-{id}"),
                    protocol: proto,
                    host: Some("192.0.2.50".into()),
                    port: Some(port),
                    username: Some("ops".into()),
                    jump_host_id: None,
                    auth_type: if with_secret { AuthType::Password } else { AuthType::None },
                    ssh_key_id: None,
                    plaintext_secret: if with_secret { Some("Secret#77".into()) } else { None },
                    clear_secret: None,
                    legacy_compat: None,
                    options_json: Some("{\"xdmcpMode\":\"query\"}".into()),
                })
                .unwrap();
            assert_eq!(saved.protocol, proto);
            assert_eq!(saved.port, Some(port));
            assert_eq!(saved.has_secret, with_secret);
        }

        let listed = state.store.lock().unwrap().list_sessions().unwrap();
        assert_eq!(listed.len(), 7);

        let cloned_ftp = state.clone_session_inner("ftp-1", None).unwrap();
        assert_eq!(cloned_ftp.protocol, Protocol::Ftp);
        assert!(cloned_ftp.has_secret);
    }

    #[test]
    fn cross_remote_clipboard_bridge_forwards_only_to_auto_sync_siblings_or_all_on_force() {
        let state = test_state();
        let (tx_a, mut rx_a) = mpsc::channel(8);
        let (tx_b, mut rx_b) = mpsc::channel(8);
        let (tx_c, mut rx_c) = mpsc::channel(8);

        state.register_viewer("rdp-a".into(), tx_a, true);
        state.register_viewer("vnc-b".into(), tx_b, true);
        state.register_viewer("rdp-c".into(), tx_c, false);

        // Automatic bridge from rdp-a -> delivers to vnc-b (auto_sync=true), skips rdp-a and rdp-c
        let forwarded = state.broadcast_remote_clipboard(Some("rdp-a"), "copied-from-rdp-a", false);
        assert_eq!(forwarded, vec!["vnc-b".to_string()]);
        assert!(rx_a.try_recv().is_err());
        assert!(matches!(
            rx_b.try_recv().unwrap(),
            ViewerInputEvent::ClipboardText(ref s) if s == "copied-from-rdp-a"
        ));
        assert!(rx_c.try_recv().is_err());
        assert_eq!(*state.shared_clipboard.lock().unwrap(), "copied-from-rdp-a");

        // Explicit "Sync to All Remotes" (force_all=true) -> delivers to every open remote tab
        let mut all = state.broadcast_remote_clipboard(None, "sync-everywhere", true);
        all.sort();
        assert_eq!(all, vec!["rdp-a", "rdp-c", "vnc-b"]);
        for rx in [&mut rx_a, &mut rx_b, &mut rx_c] {
            assert!(matches!(
                rx.try_recv().unwrap(),
                ViewerInputEvent::ClipboardText(ref s) if s == "sync-everywhere"
            ));
        }

        // Unregister sends Disconnect cleanly
        state.unregister_viewer("vnc-b");
        assert!(matches!(
            rx_b.try_recv().unwrap(),
            ViewerInputEvent::Disconnect
        ));
    }

    #[test]
    fn transfer_registry_registers_cancels_and_cleans_up_tokens() {
        let state = test_state();
        let token = state.register_transfer("tx-1");
        assert!(!token.load(std::sync::atomic::Ordering::Relaxed));
        assert!(state.cancel_transfer_inner("tx-1"));
        assert!(token.load(std::sync::atomic::Ordering::Relaxed));
        assert!(!state.cancel_transfer_inner("tx-missing"));
        state.finish_transfer("tx-1");
        assert!(!state.cancel_transfer_inner("tx-1"));
    }

    #[test]
    fn transfer_guard_cleans_up_active_transfer_on_drop() {
        let state = test_state();
        let token = state.register_transfer("tx-guard");
        {
            let _guard = TransferGuard::new(Arc::clone(&state.active_transfers), "tx-guard".into());
            assert!(state.cancel_transfer_inner("tx-guard"));
            assert!(token.load(std::sync::atomic::Ordering::Relaxed));
        }
        assert!(!state.cancel_transfer_inner("tx-guard"));
    }

    #[tokio::test]
    async fn local_dir_commands_list_entries_and_return_default_dirs() {
        let defaults = local_default_dirs();
        assert!(!defaults.home_dir.is_empty());
        assert!(!defaults.downloads_dir.is_empty());

        let tmp_root = std::env::temp_dir().join(format!("rustterm-cmd-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(tmp_root.join("subdir")).unwrap();
        std::fs::write(tmp_root.join("sample.bin"), b"\x00\x01\x02\x03").unwrap();

        let entries = local_list_dir(tmp_root.to_string_lossy().into_owned())
            .await
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir);
        assert_eq!(entries[0].name, "subdir");
        assert!(!entries[1].is_dir);
        assert_eq!(entries[1].name, "sample.bin");
        assert_eq!(entries[1].size, 4);

        let missing = tmp_root.join("does-not-exist").to_string_lossy().into_owned();
        assert!(local_list_dir(missing).await.is_err());

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn upload_bytes_decoder_enforces_32_mib_cap_and_rejects_invalid_base64() {
        assert_eq!(decode_upload_bytes_b64("").unwrap(), Vec::<u8>::new());
        assert_eq!(decode_upload_bytes_b64("SGVsbG8=").unwrap(), b"Hello");

        let exact = B64.encode(vec![0x5Au8; MAX_INLINE_UPLOAD_BYTES]);
        assert_eq!(
            decode_upload_bytes_b64(&exact).unwrap().len(),
            MAX_INLINE_UPLOAD_BYTES
        );

        let over_one = B64.encode(vec![0x5Au8; MAX_INLINE_UPLOAD_BYTES + 1]);
        let err = decode_upload_bytes_b64(&over_one).unwrap_err();
        assert!(err.contains("32 MiB"));
        assert!(err.contains("Dual-Pane"));

        let oversized_raw = "A".repeat(MAX_INLINE_UPLOAD_B64_LEN + 4);
        let err_raw = decode_upload_bytes_b64(&oversized_raw).unwrap_err();
        assert!(err_raw.contains("32 MiB"));

        assert!(decode_upload_bytes_b64("not-valid-base64!!!").is_err());
    }

    #[test]
    fn download_target_resolver_blocks_traversal_and_falls_back_to_downloads_dir() {
        let defaults = local_default_dirs();
        let resolved = resolve_download_target(None, "/var/log/syslog.gz").unwrap();
        assert_eq!(
            resolved,
            PathBuf::from(&defaults.downloads_dir).join("syslog.gz")
        );

        let custom_dir = std::env::temp_dir().to_string_lossy().into_owned();
        let resolved_custom =
            resolve_download_target(Some(custom_dir.clone()), "/etc/hosts").unwrap();
        assert_eq!(resolved_custom, PathBuf::from(&custom_dir).join("hosts"));

        assert!(resolve_download_target(Some(custom_dir), "../evil.sh").is_err());
    }

    #[test]
    fn progress_throttle_emits_first_and_respects_interval() {
        let mut throttle = ProgressThrottle::new(Duration::from_millis(60));
        let t0 = Instant::now();
        assert!(throttle.should_emit(t0));
        assert!(!throttle.should_emit(t0 + Duration::from_millis(20)));
        assert!(!throttle.should_emit(t0 + Duration::from_millis(59)));
        assert!(throttle.should_emit(t0 + Duration::from_millis(60)));
        assert!(!throttle.should_emit(t0 + Duration::from_millis(80)));
    }

    #[tokio::test]
    async fn export_import_file_guards_and_auto_detect() {
        let state = test_state();
        {
            let store = state.store.lock().unwrap();
            let mut s = SessionRecord::new_local("Lab-Router", None);
            s.protocol = Protocol::Ssh;
            s.host = Some("198.51.100.10".into());
            store.upsert_session(&s).unwrap();
        }

        let tmp_root = std::env::temp_dir().join(format!("rustterm-export-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_root).unwrap();

        let exported = export_profile_to_file_inner(
            &state,
            "../../etc/evil".into(),
            "json".into(),
            None,
            true,
            Some(tmp_root.to_string_lossy().into_owned()),
        )
        .await
        .unwrap();
        assert!(exported.file_path.starts_with(tmp_root.to_string_lossy().as_ref()));
        assert!(exported.file_path.ends_with(".rustterm.json"));
        assert!(!exported.file_path.contains(".."));
        assert_eq!(exported.sessions_count, 1);
        assert!(!exported.included_secrets);

        let missing_dir = tmp_root.join("missing-subdir").to_string_lossy().into_owned();
        assert!(export_profile_to_file_inner(
            &state,
            "ok".into(),
            "json".into(),
            None,
            true,
            Some(missing_dir),
        )
        .await
        .is_err());

        // Auto-detect JSON
        let json_content = std::fs::read_to_string(&exported.file_path).unwrap();
        let dst_state = test_state();
        let summary_json =
            import_profile_from_content_inner(&dst_state, "auto".into(), json_content, None)
                .await
                .unwrap();
        assert_eq!(summary_json.sessions_imported, 1);

        // Auto-detect encrypted .rustterm.enc (base64)
        let enc_export = export_profile_to_file_inner(
            &state,
            "Encrypted-Lab".into(),
            "enc".into(),
            Some("EncPass!2026".into()),
            true,
            Some(tmp_root.to_string_lossy().into_owned()),
        )
        .await
        .unwrap();
        assert!(enc_export.file_path.ends_with(".rustterm.enc"));
        let enc_b64 = B64.encode(std::fs::read(&enc_export.file_path).unwrap());
        let summary_enc = import_profile_from_content_inner(
            &dst_state,
            "auto".into(),
            enc_b64,
            Some("EncPass!2026".into()),
        )
        .await
        .unwrap();
        assert_eq!(summary_enc.sessions_imported, 1);

        // Enforce 16 MiB cap & reject garbage Base64 / non-RTB1 data
        let oversized = "A".repeat(MAX_PROFILE_IMPORT_BYTES + 16);
        let err_big = import_profile_from_content_inner(&dst_state, "auto".into(), oversized, None)
            .await
            .unwrap_err();
        assert!(err_big.contains("16 MiB"));

        assert!(import_profile_from_content_inner(
            &dst_state,
            "auto".into(),
            "not-valid-base64!!!".into(),
            Some("pw".into()),
        )
        .await
        .is_err());

        assert!(import_profile_from_content_inner(
            &dst_state,
            "auto".into(),
            B64.encode(b"NOT_RTB1_HEADER"),
            Some("pw".into()),
        )
        .await
        .is_err());

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[tokio::test]
    async fn macro_runner_isolates_failing_tabs_and_cancels_cleanly() {
        use rustterm_core::macros::{MacroDefinition, MacroStep};

        let state = test_state();
        let mac_ok = MacroDefinition {
            id: "mac-ok".into(),
            name: "Check OK".into(),
            category: "Network".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![
                MacroStep::Send { payload: "ping<ENTER>".into() },
                MacroStep::WaitFor { pattern: "OK".into(), timeout_ms: 1500 },
            ],
        };
        let mac_wait = MacroDefinition {
            id: "mac-wait".into(),
            name: "Wait Forever".into(),
            category: "Network".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::WaitFor { pattern: "NEVER".into(), timeout_ms: 5000 }],
        };
        {
            let store = state.store.lock().unwrap();
            store.upsert_macro(&mac_ok).unwrap();
            store.upsert_macro(&mac_wait).unwrap();
        }

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        state.sessions.insert("tab-a".into(), ActiveSession::Channel { write_tx: tx_a, resize_tx: None });
        state.sessions.insert("tab-b".into(), ActiveSession::Channel { write_tx: tx_b, resize_tx: None });

        let sessions_a = Arc::clone(&state.sessions);
        let resp_a = tokio::spawn(async move {
            if let Some(cmd) = rx_a.recv().await {
                assert_eq!(cmd, b"ping\r");
                sessions_a.publish_output("tab-a", b"OK\n");
            }
        });
        let sessions_b = Arc::clone(&state.sessions);
        let resp_b = tokio::spawn(async move {
            if let Some(cmd) = rx_b.recv().await {
                assert_eq!(cmd, b"ping\r");
                sessions_b.publish_output("tab-b", b"OK\n");
            }
        });

        let results = run_macro_on_tabs_inner(
            &state,
            None,
            Some("run-1".into()),
            "mac-ok".into(),
            vec!["tab-a".into(), "tab-b".into(), "tab-missing".into()],
            HashMap::new(),
            None,
        )
        .await
        .unwrap();
        resp_a.await.unwrap();
        resp_b.await.unwrap();

        assert_eq!(results.len(), 3);
        assert_eq!(results[0].tab_id, "tab-a");
        assert_eq!(results[0].status, "done");
        assert_eq!(results[1].tab_id, "tab-b");
        assert_eq!(results[1].status, "done");
        assert_eq!(results[2].tab_id, "tab-missing");
        assert_eq!(results[2].status, "error");
        assert!(state.active_macros.lock().unwrap().is_empty());

        // Cancellation test
        let active_macros = Arc::clone(&state.active_macros);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = cancel_macro_run_registry(&active_macros, "run-cancel");
        });
        let cancel_res = run_macro_on_tabs_inner(
            &state,
            None,
            Some("run-cancel".into()),
            "mac-wait".into(),
            vec!["tab-a".into()],
            HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(cancel_res[0].status, "cancelled");
        assert!(state.active_macros.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn output_pump_cleanup_closes_session_and_unblocks_macro_subscribers() {
        let state = test_state();
        let (tx, _rx) = mpsc::unbounded_channel();
        state
            .sessions
            .insert("tab-exiting".into(), ActiveSession::Channel { write_tx: tx, resize_tx: None });
        let mut sub = state.sessions.subscribe_output("tab-exiting").unwrap();

        finalize_output_pump_session(&state.sessions, "tab-exiting");

        assert!(matches!(
            sub.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Closed)
        ));
        assert!(state.sessions.subscribe_output("tab-exiting").is_err());
    }

    #[tokio::test]
    async fn macro_runner_reports_error_when_send_only_write_fails() {
        use rustterm_core::macros::{MacroDefinition, MacroStep};

        let state = test_state();
        let mac_send = MacroDefinition {
            id: "mac-send-only".into(),
            name: "Send Only".into(),
            category: "General".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::Send { payload: "uptime<ENTER>".into() }],
        };
        state.store.lock().unwrap().upsert_macro(&mac_send).unwrap();

        let (tx_closed, rx_closed) = mpsc::unbounded_channel();
        drop(rx_closed); // Receiver dropped so SessionManager::write returns WriteFailed
        state.sessions.insert(
            "tab-closed-rx".into(),
            ActiveSession::Channel { write_tx: tx_closed, resize_tx: None },
        );

        let res = run_macro_on_tabs_inner(
            &state,
            None,
            Some("run-write-err".into()),
            "mac-send-only".into(),
            vec!["tab-closed-rx".into()],
            HashMap::new(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "error");
        assert!(res[0].error.as_deref().unwrap_or("").contains("channel closed"));
    }

    #[test]
    fn check_idle_autolock_handles_u64_max_without_overflow_and_zero_timeout() {
        let state = test_state();
        let dek = state.store.lock().unwrap().initialize_vault("MasterPass!1").unwrap();
        *state.dek.lock().unwrap() = Some(dek);

        *state.autolock_minutes.lock().unwrap() = u64::MAX;
        assert!(!state.check_idle_autolock());

        *state.autolock_minutes.lock().unwrap() = 0;
        assert!(!state.check_idle_autolock());
    }

    #[test]
    fn ftp_raw_command_rejects_crlf_injection() {
        assert!(validate_ftp_raw_command("PWD").is_ok());
        assert!(validate_ftp_raw_command("NOOP\r\nDELE /etc/hosts").is_err());
        assert!(validate_ftp_raw_command("STAT\nQUIT").is_err());
        assert!(validate_ftp_raw_command("   ").is_err());
    }

    #[test]
    fn app_settings_roundtrip_persists_strict_tofu() {
        let state = test_state();
        let defaults = state.get_app_settings_inner().unwrap();
        assert!(!defaults.strict_tofu);
        assert_eq!(defaults.vault_autolock_minutes, 15);

        let updated = AppSettingsDto {
            strict_tofu: true,
            vault_autolock_minutes: 30,
            font_size: 15,
            scrollback_lines: 25000,
            copy_on_select: false,
        };
        let saved = state.save_app_settings_inner(updated.clone()).unwrap();
        assert_eq!(saved, updated);
        assert_eq!(state.get_app_settings_inner().unwrap(), updated);
        assert_eq!(*state.autolock_minutes.lock().unwrap(), 30);
    }

    #[tokio::test]
    async fn run_macro_on_tabs_merges_per_tab_vars_under_single_run_id_without_self_cancelling() {
        use rustterm_core::macros::{MacroDefinition, MacroStep};

        let state = test_state();
        let mac = MacroDefinition {
            id: "mac-per-tab".into(),
            name: "Per-Tab Host".into(),
            category: "General".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![
                MacroStep::Send {
                    payload: "echo ${HOST} ${USER} ${ENV}<ENTER>".into(),
                },
                MacroStep::WaitFor {
                    pattern: "DONE".into(),
                    timeout_ms: 2000,
                },
            ],
        };
        state.store.lock().unwrap().upsert_macro(&mac).unwrap();

        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        state.sessions.insert(
            "tab-r1".into(),
            ActiveSession::Channel {
                write_tx: tx_a,
                resize_tx: None,
            },
        );
        state.sessions.insert(
            "tab-r2".into(),
            ActiveSession::Channel {
                write_tx: tx_b,
                resize_tx: None,
            },
        );

        let sessions_a = Arc::clone(&state.sessions);
        let resp_a = tokio::spawn(async move {
            let cmd = rx_a.recv().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&cmd), "echo 192.0.2.10 alice prod\r");
            sessions_a.publish_output("tab-r1", b"DONE\n");
        });
        let sessions_b = Arc::clone(&state.sessions);
        let resp_b = tokio::spawn(async move {
            let cmd = rx_b.recv().await.unwrap();
            assert_eq!(String::from_utf8_lossy(&cmd), "echo 192.0.2.20 bob prod\r");
            sessions_b.publish_output("tab-r2", b"DONE\n");
        });

        let mut shared_vars = HashMap::new();
        shared_vars.insert("ENV".into(), "prod".into());

        let mut per_tab_vars: HashMap<String, HashMap<String, String>> = HashMap::new();
        per_tab_vars.insert(
            "tab-r1".into(),
            HashMap::from([
                ("HOST".into(), "192.0.2.10".into()),
                ("USER".into(), "alice".into()),
            ]),
        );
        per_tab_vars.insert(
            "tab-r2".into(),
            HashMap::from([
                ("HOST".into(), "192.0.2.20".into()),
                ("USER".into(), "bob".into()),
            ]),
        );

        let results = run_macro_on_tabs_inner(
            &state,
            None,
            Some("run-single-guard".into()),
            "mac-per-tab".into(),
            vec!["tab-r1".into(), "tab-r2".into()],
            shared_vars,
            Some(per_tab_vars),
        )
        .await
        .unwrap();

        resp_a.await.unwrap();
        resp_b.await.unwrap();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].status, "done");
        assert_eq!(results[1].status, "done");
        assert!(state.active_macros.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn purge_pending_trust_for_tab_rejects_matching_and_preserves_other_tabs() {
        let state = test_state();
        let (tx_a, rx_a) = oneshot::channel::<bool>();
        let (tx_b, rx_b) = oneshot::channel::<bool>();
        {
            let mut guard = state.pending_trust.lock().unwrap();
            guard.insert(
                "ch-a".into(),
                PendingHostKeyChallenge {
                    tab_id: "tab-a".into(),
                    host_port: "192.0.2.10:22".into(),
                    fingerprint: "SHA256:aaa".into(),
                    responder: tx_a,
                },
            );
            guard.insert(
                "ch-b".into(),
                PendingHostKeyChallenge {
                    tab_id: "tab-b".into(),
                    host_port: "192.0.2.20:22".into(),
                    fingerprint: "SHA256:bbb".into(),
                    responder: tx_b,
                },
            );
        }

        state.purge_pending_trust_for_tab("tab-a");

        assert!(!rx_a.await.unwrap());
        {
            let remaining = state.pending_trust.lock().unwrap();
            assert!(!remaining.contains_key("ch-a"));
            assert!(remaining.contains_key("ch-b"));
        }

        // Other tab's challenge still resolves cleanly
        let ch_b = state.pending_trust.lock().unwrap().remove("ch-b").unwrap();
        let _ = ch_b.responder.send(true);
        assert!(rx_b.await.unwrap());
    }
}
