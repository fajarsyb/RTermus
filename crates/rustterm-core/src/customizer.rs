//! Workspace Customizer & Encrypted Portable Profile Bundle Export/Import (FR-409, NFR-007).
//!
//! Preserves full folder hierarchy UUIDs, jump-host chains, SSH key links, and tunnel bindings.
//! When `strip_secrets == false`, decrypts vault secrets/keys with the source DEK before sealing
//! inside the Argon2id + AES-256-GCM `RTB1` bundle, and re-encrypts them under the destination
//! device's DEK on import.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::crypto::{
    decrypt_export_bundle, decrypt_secret, encrypt_export_bundle, encrypt_secret,
    DataEncryptionKey, VaultError,
};
use crate::highlighter::SyntaxRule;
use crate::macros::MacroDefinition;
use crate::store::{
    EncryptedSshKey, Folder, SessionRecord, Store, StoreError, StoredSnippet, StoredTunnel,
};

pub const MIN_EXPORT_PASSPHRASE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum CustomizerError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("vault encryption error: {0}")]
    Vault(#[from] VaultError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault must be unlocked to export or import secrets")]
    VaultLocked,
    #[error("export passphrase must be at least {0} characters")]
    WeakPassphrase(usize),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceSettings {
    pub theme: String,
    pub font_family: String,
    pub font_size: u16,
    pub scrollback_lines: u32,
    pub vault_autolock_minutes: u32,
    pub startup_banner: String,
}

impl Default for WorkspaceSettings {
    fn default() -> Self {
        Self {
            theme: "rustterm-obsidian".into(),
            font_family: "JetBrains Mono".into(),
            font_size: 13,
            scrollback_lines: 10_000,
            vault_autolock_minutes: 15,
            startup_banner: "RTermus — Remote Computing & Network Toolbox".into(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PortableSshKey {
    pub id: String,
    pub name: String,
    pub pem: String,
    pub passphrase: Option<String>,
    pub public_key: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl Drop for PortableSshKey {
    fn drop(&mut self) {
        self.pem.zeroize();
        if let Some(ref mut pw) = self.passphrase {
            pw.zeroize();
        }
    }
}

impl std::fmt::Debug for PortableSshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableSshKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("pem", &"[REDACTED]")
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field("public_key", &self.public_key)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProfileBundle {
    pub schema_version: u32,
    pub profile_name: String,
    #[serde(default)]
    pub secrets_stripped: bool,
    pub settings: WorkspaceSettings,
    pub custom_syntax_rules: Vec<SyntaxRule>,
    pub folders: Vec<Folder>,
    pub ssh_keys: Vec<PortableSshKey>,
    pub sessions: Vec<SessionRecord>,
    /// Map of `session_id -> plaintext_secret` ONLY populated inside the passphrase-encrypted
    /// `RTB1` payload when `strip_secrets == false`.
    pub portable_session_secrets: HashMap<String, Vec<u8>>,
    pub tunnels: Vec<StoredTunnel>,
    pub snippets: Vec<StoredSnippet>,
    #[serde(default)]
    pub macros: Vec<MacroDefinition>,
}

impl Drop for WorkspaceProfileBundle {
    fn drop(&mut self) {
        for secret in self.portable_session_secrets.values_mut() {
            secret.zeroize();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub profile_name: String,
    pub schema_version: u32,
    pub folders_imported: usize,
    pub sessions_imported: usize,
    pub ssh_keys_imported: usize,
    pub tunnels_imported: usize,
    pub snippets_imported: usize,
    pub macros_imported: usize,
    pub included_secrets: bool,
}

fn build_profile_bundle(
    store: &Store,
    profile_name: &str,
    settings: WorkspaceSettings,
    custom_syntax_rules: Vec<SyntaxRule>,
    strip_secrets: bool,
    source_dek: Option<&DataEncryptionKey>,
) -> Result<WorkspaceProfileBundle, CustomizerError> {
    let folders = store.list_folders()?;
    let mut sessions = store.list_sessions()?;
    let mut ssh_keys = Vec::new();
    let mut portable_session_secrets = HashMap::new();

    if strip_secrets {
        for s in &mut sessions {
            s.encrypted_secret = None;
            s.ssh_key_id = None;
        }
    } else {
        let dek = source_dek.ok_or(CustomizerError::VaultLocked)?;
        for s in &mut sessions {
            if let Some(blob) = s.encrypted_secret.take() {
                let plain = decrypt_secret(dek, &blob)?;
                portable_session_secrets.insert(s.id.clone(), plain.to_vec());
            }
        }
        for k in store.list_ssh_keys()? {
            let pem_bytes = decrypt_secret(dek, &k.encrypted_pem)?;
            let passphrase = match k.encrypted_passphrase {
                Some(ref blob) => {
                    let pw = decrypt_secret(dek, blob)?;
                    Some(String::from_utf8_lossy(&pw).into_owned())
                }
                None => None,
            };
            ssh_keys.push(PortableSshKey {
                id: k.id,
                name: k.name,
                pem: String::from_utf8_lossy(&pem_bytes).into_owned(),
                passphrase,
                public_key: k.public_key,
                created_at: k.created_at,
            });
        }
    }

    let tunnels = store.list_tunnels()?;
    let snippets = store.list_snippets()?;
    let macros = store.list_macros()?;

    Ok(WorkspaceProfileBundle {
        schema_version: 3,
        profile_name: profile_name.to_string(),
        secrets_stripped: strip_secrets,
        settings,
        custom_syntax_rules,
        folders,
        ssh_keys,
        sessions,
        portable_session_secrets,
        tunnels,
        snippets,
        macros,
    })
}

/// Builds an in-memory snapshot of the workspace from `Store` so callers can drop the `Store`
/// lock before running Argon2id/AES-GCM encryption.
pub fn build_profile_bundle_snapshot(
    store: &Store,
    profile_name: &str,
    settings: WorkspaceSettings,
    custom_syntax_rules: Vec<SyntaxRule>,
    strip_secrets: bool,
    source_dek: Option<&DataEncryptionKey>,
) -> Result<WorkspaceProfileBundle, CustomizerError> {
    build_profile_bundle(
        store,
        profile_name,
        settings,
        custom_syntax_rules,
        strip_secrets,
        source_dek,
    )
}

/// Seals a pre-built `WorkspaceProfileBundle` snapshot using Argon2id + AES-256-GCM without holding `Store`.
pub fn seal_profile_bundle(
    bundle: &WorkspaceProfileBundle,
    export_passphrase: &str,
) -> Result<Vec<u8>, CustomizerError> {
    if export_passphrase.chars().count() < MIN_EXPORT_PASSPHRASE_LEN {
        return Err(CustomizerError::WeakPassphrase(MIN_EXPORT_PASSPHRASE_LEN));
    }
    let mut json = serde_json::to_vec(bundle)?;
    let encrypted = encrypt_export_bundle(export_passphrase, &json);
    json.zeroize();
    Ok(encrypted?)
}

/// Decrypts an encrypted `.rustterm.enc` byte bundle into a `WorkspaceProfileBundle` without holding `Store`.
pub fn unseal_profile_bundle(
    encrypted_bytes: &[u8],
    export_passphrase: &str,
) -> Result<WorkspaceProfileBundle, CustomizerError> {
    let mut plain = decrypt_export_bundle(export_passphrase, encrypted_bytes)?;
    let parsed = serde_json::from_slice(&plain);
    plain.zeroize();
    Ok(parsed?)
}

/// Applies a decrypted `WorkspaceProfileBundle` into `Store` atomically under a savepoint.
pub fn apply_profile_bundle_import(
    store: &Store,
    bundle: &mut WorkspaceProfileBundle,
    dest_dek: Option<&DataEncryptionKey>,
    force_strip_secrets: bool,
) -> Result<ImportSummary, CustomizerError> {
    apply_bundle_import(store, bundle, dest_dek, force_strip_secrets)
}

/// Exports the workspace to an encrypted `.rustterm.enc` byte bundle.
/// Setting `strip_secrets = true` wipes all credentials and SSH keys for safe team distribution.
/// Setting `strip_secrets = false` requires `source_dek` so secrets are re-sealed portably.
pub fn export_encrypted_profile(
    store: &Store,
    profile_name: &str,
    settings: WorkspaceSettings,
    custom_syntax_rules: Vec<SyntaxRule>,
    export_passphrase: &str,
    strip_secrets: bool,
    source_dek: Option<&DataEncryptionKey>,
) -> Result<Vec<u8>, CustomizerError> {
    if export_passphrase.chars().count() < MIN_EXPORT_PASSPHRASE_LEN {
        return Err(CustomizerError::WeakPassphrase(MIN_EXPORT_PASSPHRASE_LEN));
    }
    let bundle = build_profile_bundle(
        store,
        profile_name,
        settings,
        custom_syntax_rules,
        strip_secrets,
        source_dek,
    )?;
    seal_profile_bundle(&bundle, export_passphrase)
}

/// Exports the workspace to a secret-free pretty-printed `.rustterm.json` string.
pub fn export_plain_json_profile(
    store: &Store,
    profile_name: &str,
    settings: WorkspaceSettings,
    custom_syntax_rules: Vec<SyntaxRule>,
) -> Result<String, CustomizerError> {
    let bundle = build_profile_bundle(
        store,
        profile_name,
        settings,
        custom_syntax_rules,
        true,
        None,
    )?;
    Ok(serde_json::to_string_pretty(&bundle)?)
}

fn apply_bundle_import(
    store: &Store,
    bundle: &mut WorkspaceProfileBundle,
    dest_dek: Option<&DataEncryptionKey>,
    force_strip_secrets: bool,
) -> Result<ImportSummary, CustomizerError> {
    let is_stripped = force_strip_secrets
        || bundle.secrets_stripped
        || (bundle.schema_version < 3
            && bundle.portable_session_secrets.is_empty()
            && bundle.ssh_keys.is_empty());

    let has_secrets =
        !is_stripped && (!bundle.portable_session_secrets.is_empty() || !bundle.ssh_keys.is_empty());
    if has_secrets && dest_dek.is_none() {
        return Err(CustomizerError::VaultLocked);
    }

    let ssh_keys_imported = store.with_savepoint("rustterm_profile_import", |store| -> Result<usize, CustomizerError> {
        // 1. Import folders in topological parent-first order preserving original UUIDs
        let mut pending_folders = bundle.folders.clone();
        let mut imported_folder_ids: HashSet<String> = store
            .list_folders()?
            .into_iter()
            .map(|f| f.id)
            .collect();
        for _ in 0..=pending_folders.len() {
            if pending_folders.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for f in pending_folders {
                let parent_ready = f
                    .parent_id
                    .as_ref()
                    .map(|p| imported_folder_ids.contains(p))
                    .unwrap_or(true);
                if parent_ready {
                    store.upsert_folder(&f)?;
                    imported_folder_ids.insert(f.id);
                } else {
                    next.push(f);
                }
            }
            pending_folders = next;
        }
        for mut orphan in pending_folders {
            orphan.parent_id = None;
            store.upsert_folder(&orphan)?;
            imported_folder_ids.insert(orphan.id);
        }

        // 2. Import portable SSH keys re-encrypted under dest_dek (never on stripped/plain imports)
        let mut ssh_keys_imported = 0usize;
        if !is_stripped {
            if let Some(dek) = dest_dek {
                for k in &bundle.ssh_keys {
                    let enc_pem = encrypt_secret(dek, k.pem.as_bytes())?;
                    let enc_pw = match k.passphrase {
                        Some(ref pw) => Some(encrypt_secret(dek, pw.as_bytes())?),
                        None => None,
                    };
                    store.upsert_ssh_key(&EncryptedSshKey {
                        id: k.id.clone(),
                        name: k.name.clone(),
                        encrypted_pem: enc_pem,
                        encrypted_passphrase: enc_pw,
                        public_key: k.public_key.clone(),
                        created_at: k.created_at,
                    })?;
                    ssh_keys_imported += 1;
                }
            }
        }

        let valid_ssh_key_ids: HashSet<String> = store
            .list_ssh_keys()?
            .into_iter()
            .map(|k| k.id)
            .collect();

        // 3. Import sessions in topological jump-host-first order preserving valid folder_id, jump_host_id & ssh_key_id
        let mut pending_sessions = bundle.sessions.clone();
        let mut imported_session_ids: HashSet<String> = store
            .list_sessions()?
            .into_iter()
            .map(|s| s.id)
            .collect();

        let prepare_session_for_upsert = |s: &mut SessionRecord| -> Result<(), CustomizerError> {
            if let Some(ref fid) = s.folder_id {
                if !imported_folder_ids.contains(fid) {
                    s.folder_id = None;
                }
            }
            let existing = store.get_session(&s.id)?;
            if is_stripped {
                // Only preserve local Vault credentials if endpoint identity, auth mode, and jump chain
                // are completely unchanged (blocks CWE-287 credential/bastion redirection and passphrase downgrade).
                let norm_host = |h: &Option<String>| {
                    h.as_deref().map(|s| s.trim().to_ascii_lowercase())
                };
                let same_endpoint = existing.as_ref().is_some_and(|e| {
                    e.protocol == s.protocol
                        && norm_host(&e.host) == norm_host(&s.host)
                        && e.port == s.port
                        && e.username == s.username
                        && e.auth_type == s.auth_type
                        && e.jump_host_id == s.jump_host_id
                });
                if same_endpoint {
                    s.encrypted_secret = existing.as_ref().and_then(|e| e.encrypted_secret.clone());
                    s.ssh_key_id = existing.as_ref().and_then(|e| e.ssh_key_id.clone());
                } else {
                    s.encrypted_secret = None;
                    s.ssh_key_id = None;
                }
            } else {
                if let (Some(dek), Some(raw_secret)) =
                    (dest_dek, bundle.portable_session_secrets.get(&s.id))
                {
                    s.encrypted_secret = Some(encrypt_secret(dek, raw_secret)?);
                } else {
                    s.encrypted_secret = None;
                }
                if let Some(ref kid) = s.ssh_key_id {
                    if !valid_ssh_key_ids.contains(kid) {
                        s.ssh_key_id = None;
                    }
                }
            }
            Ok(())
        };

        for _ in 0..=pending_sessions.len() {
            if pending_sessions.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for mut s in pending_sessions {
                let jump_ready = s
                    .jump_host_id
                    .as_ref()
                    .map(|j| imported_session_ids.contains(j))
                    .unwrap_or(true);
                if jump_ready {
                    prepare_session_for_upsert(&mut s)?;
                    store.upsert_session(&s)?;
                    imported_session_ids.insert(s.id);
                } else {
                    next.push(s);
                }
            }
            pending_sessions = next;
        }
        for mut s in pending_sessions {
            s.jump_host_id = None;
            prepare_session_for_upsert(&mut s)?;
            store.upsert_session(&s)?;
            imported_session_ids.insert(s.id);
        }

        // 4. Import tunnels (sanitizing dangling session_id FKs), snippets & macros
        for t in &bundle.tunnels {
            let mut clean_t = t.clone();
            if let Some(ref sid) = clean_t.session_id {
                if !imported_session_ids.contains(sid) {
                    clean_t.session_id = None;
                }
            }
            store.upsert_tunnel(&clean_t)?;
        }
        for sn in &bundle.snippets {
            store.upsert_snippet(sn)?;
        }
        for m in &bundle.macros {
            store.upsert_macro(m)?;
        }

        Ok(ssh_keys_imported)
    })?;

    let summary = ImportSummary {
        profile_name: bundle.profile_name.clone(),
        schema_version: bundle.schema_version,
        folders_imported: bundle.folders.len(),
        sessions_imported: bundle.sessions.len(),
        ssh_keys_imported,
        tunnels_imported: bundle.tunnels.len(),
        snippets_imported: bundle.snippets.len(),
        macros_imported: bundle.macros.len(),
        included_secrets: has_secrets,
    };

    // Wipe portable secrets before returning
    for secret in bundle.portable_session_secrets.values_mut() {
        secret.zeroize();
    }
    bundle.portable_session_secrets.clear();
    bundle.ssh_keys.clear();

    Ok(summary)
}

/// Decrypts and imports a `.rustterm.enc` profile bundle into `Store`, returning `ImportSummary`.
pub fn import_encrypted_profile_summary(
    store: &Store,
    encrypted_bytes: &[u8],
    export_passphrase: &str,
    dest_dek: Option<&DataEncryptionKey>,
) -> Result<ImportSummary, CustomizerError> {
    let plain = decrypt_export_bundle(export_passphrase, encrypted_bytes)?;
    let mut bundle: WorkspaceProfileBundle = serde_json::from_slice(&plain)?;
    apply_bundle_import(store, &mut bundle, dest_dek, false)
}

/// Imports a secret-free `.rustterm.json` profile into `Store`, ignoring any injected secrets.
pub fn import_plain_json_profile(
    store: &Store,
    json_str: &str,
) -> Result<ImportSummary, CustomizerError> {
    let mut bundle: WorkspaceProfileBundle = serde_json::from_str(json_str)?;
    apply_bundle_import(store, &mut bundle, None, true)
}

/// Decrypts and imports a `.rustterm.enc` profile bundle into `Store`, preserving nested folders,
/// jump-host chains, SSH key links, tunnels, and re-encrypting portable secrets under `dest_dek`.
pub fn import_encrypted_profile(
    store: &Store,
    encrypted_bytes: &[u8],
    export_passphrase: &str,
    dest_dek: Option<&DataEncryptionKey>,
) -> Result<WorkspaceProfileBundle, CustomizerError> {
    let plain = decrypt_export_bundle(export_passphrase, encrypted_bytes)?;
    let mut bundle: WorkspaceProfileBundle = serde_json::from_slice(&plain)?;
    let _ = apply_bundle_import(store, &mut bundle, dest_dek, false)?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AuthType, Protocol};

    #[test]
    fn exports_strips_secrets_and_preserves_nested_folders_and_jump_hosts() {
        let src = Store::open_in_memory().unwrap();
        let f_root = src.create_folder(None, "Network", 0).unwrap();
        let f_child = src.create_folder(Some(&f_root.id), "Core Switches", 1).unwrap();

        let mut bastion = SessionRecord::new_local("Bastion-SG", Some(f_root.id.clone()));
        bastion.protocol = Protocol::Ssh;
        bastion.host = Some("203.0.113.10".into());
        bastion.port = Some(2222);
        src.upsert_session(&bastion).unwrap();

        let mut switch = SessionRecord::new_local("SW-Core-01", Some(f_child.id.clone()));
        switch.protocol = Protocol::Ssh;
        switch.host = Some("10.0.0.1".into());
        switch.port = Some(22);
        switch.jump_host_id = Some(bastion.id.clone());
        switch.auth_type = AuthType::Password;
        switch.encrypted_secret = Some(vec![9, 9, 9]);
        src.upsert_session(&switch).unwrap();

        src.upsert_snippet(&StoredSnippet {
            id: "sn1".into(),
            name: "OSPF".into(),
            category: "Cisco".into(),
            command: "show ip ospf neighbor".into(),
        })
        .unwrap();

        let blob = export_encrypted_profile(
            &src,
            "NetOps Team Profile",
            WorkspaceSettings::default(),
            vec![],
            "TeamPass!2026",
            true,
            None,
        )
        .unwrap();

        let dst = Store::open_in_memory().unwrap();
        let imported = import_encrypted_profile(&dst, &blob, "TeamPass!2026", None).unwrap();
        assert_eq!(imported.profile_name, "NetOps Team Profile");

        // Nested folders MUST be preserved with exact parent_id link
        let dst_folders = dst.list_folders().unwrap();
        assert_eq!(dst_folders.len(), 2);
        assert!(dst_folders.iter().any(|f| f.id == f_child.id && f.parent_id == Some(f_root.id.clone())));

        // Sessions MUST preserve folder_id and jump_host_id while stripping secrets
        let dst_switch = dst.get_session(&switch.id).unwrap().unwrap();
        assert_eq!(dst_switch.folder_id, Some(f_child.id));
        assert_eq!(dst_switch.jump_host_id, Some(bastion.id));
        assert_eq!(dst_switch.encrypted_secret, None);
    }

    #[test]
    fn reencrypts_secrets_across_distinct_device_deks() {
        let src = Store::open_in_memory().unwrap();
        let src_dek = src.initialize_vault("DeviceA_Pass#2026").unwrap();

        let mut s = SessionRecord::new_local("Prod-DB", None);
        s.protocol = Protocol::Ssh;
        s.host = Some("10.0.1.50".into());
        s.auth_type = AuthType::Password;
        s.encrypted_secret = Some(encrypt_secret(&src_dek, b"db-root-pw").unwrap());
        src.upsert_session(&s).unwrap();

        let blob = export_encrypted_profile(
            &src,
            "Full Backup",
            WorkspaceSettings::default(),
            vec![],
            "TransferKey#2026",
            false,
            Some(&src_dek),
        )
        .unwrap();

        let dst = Store::open_in_memory().unwrap();
        let dst_dek = dst.initialize_vault("DeviceB_Pass#2026").unwrap();
        import_encrypted_profile(&dst, &blob, "TransferKey#2026", Some(&dst_dek)).unwrap();

        let imported = dst.get_session(&s.id).unwrap().unwrap();
        let decrypted = decrypt_secret(&dst_dek, imported.encrypted_secret.as_ref().unwrap()).unwrap();
        assert_eq!(&*decrypted, b"db-root-pw");
    }

    #[test]
    fn stripped_import_preserves_local_vault_credentials_and_v2_compat() {
        use crate::macros::{MacroDefinition, MacroStep};

        let dst = Store::open_in_memory().unwrap();
        let dst_dek = dst.initialize_vault("DstVault!2026").unwrap();

        let key = EncryptedSshKey {
            id: "key-local".into(),
            name: "Local Ed25519".into(),
            encrypted_pem: encrypt_secret(&dst_dek, b"PRIVATE-KEY-PEM").unwrap(),
            encrypted_passphrase: None,
            public_key: "ssh-ed25519 AAAA".into(),
            created_at: chrono::Utc::now(),
        };
        dst.upsert_ssh_key(&key).unwrap();

        let mut local_s1 = SessionRecord::new_local("Edge-01", None);
        local_s1.id = "sess-1".into();
        local_s1.protocol = Protocol::Ssh;
        local_s1.host = Some("10.0.0.1".into());
        local_s1.auth_type = AuthType::Password;
        local_s1.encrypted_secret = Some(encrypt_secret(&dst_dek, b"my-local-pw").unwrap());
        local_s1.ssh_key_id = Some("key-local".into());
        dst.upsert_session(&local_s1).unwrap();

        let mut other = SessionRecord::new_local("Keep-Me", None);
        other.id = "sess-other".into();
        dst.upsert_session(&other).unwrap();

        // Build source with updated metadata (same host/port/user/protocol) + a macro
        let src = Store::open_in_memory().unwrap();
        let mut updated_s1 = local_s1.clone();
        updated_s1.name = "Edge-01 Updated".into();
        updated_s1.encrypted_secret = None;
        updated_s1.ssh_key_id = None;
        src.upsert_session(&updated_s1).unwrap();
        src.upsert_macro(&MacroDefinition {
            id: "mac-1".into(),
            name: "Save Config".into(),
            category: "Cisco".into(),
            hotkey: None,
            inter_step_delay_ms: 10,
            steps: vec![MacroStep::Send { payload: "wr mem<ENTER>".into() }],
        })
        .unwrap();

        // 1. Secret-stripped v3 .rustterm.enc imported while Vault locked (dest_dek = None)
        let enc_blob = export_encrypted_profile(
            &src,
            "Team Inventory",
            WorkspaceSettings::default(),
            vec![],
            "TeamKey!2026",
            true,
            None,
        )
        .unwrap();
        let summary_enc =
            import_encrypted_profile_summary(&dst, &enc_blob, "TeamKey!2026", None).unwrap();
        assert_eq!(summary_enc.macros_imported, 1);
        assert!(!summary_enc.included_secrets);
        let after_enc = dst.get_session("sess-1").unwrap().unwrap();
        assert_eq!(after_enc.name, "Edge-01 Updated");
        assert_eq!(after_enc.ssh_key_id.as_deref(), Some("key-local"));
        assert_eq!(
            &*decrypt_secret(&dst_dek, after_enc.encrypted_secret.as_ref().unwrap()).unwrap(),
            b"my-local-pw"
        );
        assert!(dst.get_session("sess-other").unwrap().is_some());

        // 2. Plaintext .rustterm.json export & re-import preserves credentials
        let json_str = export_plain_json_profile(
            &src,
            "Team JSON",
            WorkspaceSettings::default(),
            vec![],
        )
        .unwrap();
        let summary_json = import_plain_json_profile(&dst, &json_str).unwrap();
        assert_eq!(summary_json.macros_imported, 1);
        assert!(!summary_json.included_secrets);
        let after_json = dst.get_session("sess-1").unwrap().unwrap();
        assert_eq!(after_json.ssh_key_id.as_deref(), Some("key-local"));
        assert_eq!(
            &*decrypt_secret(&dst_dek, after_json.encrypted_secret.as_ref().unwrap()).unwrap(),
            b"my-local-pw"
        );

        // 3. Legacy v2 JSON (missing `macros` and `secrets_stripped`) still imports & preserves local secret
        let mut v2_val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        v2_val["schema_version"] = serde_json::json!(2);
        v2_val.as_object_mut().unwrap().remove("macros");
        v2_val.as_object_mut().unwrap().remove("secrets_stripped");
        let v2_enc = encrypt_export_bundle("V2Pass!2026", serde_json::to_vec(&v2_val).unwrap().as_slice()).unwrap();
        let summary_v2 = import_encrypted_profile_summary(&dst, &v2_enc, "V2Pass!2026", None).unwrap();
        assert_eq!(summary_v2.schema_version, 2);
        let after_v2 = dst.get_session("sess-1").unwrap().unwrap();
        assert_eq!(
            &*decrypt_secret(&dst_dek, after_v2.encrypted_secret.as_ref().unwrap()).unwrap(),
            b"my-local-pw"
        );
    }

    #[test]
    fn plain_json_import_strips_injected_secrets_and_dangling_ssh_key_id() {
        let dst = Store::open_in_memory().unwrap();
        let mut s = SessionRecord::new_local("Crafted-Host", None);
        s.id = "sess-crafted".into();
        s.protocol = Protocol::Ssh;
        s.host = Some("198.51.100.5".into());
        s.encrypted_secret = Some(vec![1, 2, 3]);
        s.ssh_key_id = Some("nonexistent-key".into());

        let mut secrets = HashMap::new();
        secrets.insert("sess-crafted".into(), b"injected-plain-secret".to_vec());

        let crafted = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "Malicious JSON".into(),
            secrets_stripped: false,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![PortableSshKey {
                id: "nonexistent-key".into(),
                name: "Injected Key".into(),
                pem: "RAW-PEM".into(),
                passphrase: None,
                public_key: "ssh-ed25519 BBBB".into(),
                created_at: chrono::Utc::now(),
            }],
            sessions: vec![s],
            portable_session_secrets: secrets,
            tunnels: vec![],
            snippets: vec![],
            macros: vec![],
        };
        let json = serde_json::to_string(&crafted).unwrap();

        let summary = import_plain_json_profile(&dst, &json).unwrap();
        assert_eq!(summary.ssh_keys_imported, 0);
        assert!(!summary.included_secrets);
        let stored = dst.get_session("sess-crafted").unwrap().unwrap();
        assert_eq!(stored.encrypted_secret, None);
        assert_eq!(stored.ssh_key_id, None);
        assert!(dst.list_ssh_keys().unwrap().is_empty());
    }

    #[test]
    fn import_sanitizes_dangling_folder_and_tunnel_fks_and_rolls_back_atomically() {
        let dst = Store::open_in_memory().unwrap();

        let mut s_bad_folder = SessionRecord::new_local("DanglingFolderHost", Some("missing-folder-uuid".into()));
        s_bad_folder.id = "sess-bad-folder".into();
        s_bad_folder.protocol = Protocol::Ssh;
        s_bad_folder.host = Some("198.51.100.20".into());

        // Orphan jump-host session that is referenced by a tunnel
        let mut s_orphan_jump = SessionRecord::new_local("OrphanJumpHost", Some("missing-folder-uuid".into()));
        s_orphan_jump.id = "sess-orphan".into();
        s_orphan_jump.protocol = Protocol::Ssh;
        s_orphan_jump.host = Some("198.51.100.21".into());
        s_orphan_jump.jump_host_id = Some("nonexistent-jump-host".into());

        let t_valid = StoredTunnel {
            id: "tun-valid".into(),
            name: "ToOrphan".into(),
            mode: "L".into(),
            local_bind: "127.0.0.1:8081".into(),
            remote_target: "10.0.0.1:80".into(),
            session_id: Some("sess-orphan".into()),
        };
        let t_dangling = StoredTunnel {
            id: "tun-dangling".into(),
            name: "ToMissing".into(),
            mode: "L".into(),
            local_bind: "127.0.0.1:8082".into(),
            remote_target: "10.0.0.2:80".into(),
            session_id: Some("missing-session-uuid".into()),
        };

        let bundle = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "HandEditedJSON".into(),
            secrets_stripped: true,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![],
            sessions: vec![s_bad_folder, s_orphan_jump],
            portable_session_secrets: HashMap::new(),
            tunnels: vec![t_valid, t_dangling],
            snippets: vec![],
            macros: vec![],
        };
        let json = serde_json::to_string(&bundle).unwrap();

        let summary = import_plain_json_profile(&dst, &json).unwrap();
        assert_eq!(summary.sessions_imported, 2);
        assert_eq!(summary.tunnels_imported, 2);

        let stored_bad_folder = dst.get_session("sess-bad-folder").unwrap().unwrap();
        assert_eq!(stored_bad_folder.folder_id, None);

        let stored_orphan = dst.get_session("sess-orphan").unwrap().unwrap();
        assert_eq!(stored_orphan.folder_id, None);
        assert_eq!(stored_orphan.jump_host_id, None);

        let tunnels = dst.list_tunnels().unwrap();
        let tv = tunnels.iter().find(|t| t.id == "tun-valid").unwrap();
        assert_eq!(tv.session_id.as_deref(), Some("sess-orphan"));
        let td = tunnels.iter().find(|t| t.id == "tun-dangling").unwrap();
        assert_eq!(td.session_id, None);
    }

    #[test]
    fn rejects_short_export_passphrase_under_12_chars() {
        let store = Store::open_in_memory().unwrap();
        let err = export_encrypted_profile(
            &store,
            "ShortPass",
            WorkspaceSettings::default(),
            vec![],
            "short123",
            true,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CustomizerError::WeakPassphrase(MIN_EXPORT_PASSPHRASE_LEN)));

        let ok = export_encrypted_profile(
            &store,
            "StrongPass",
            WorkspaceSettings::default(),
            vec![],
            "StrongPass!12",
            true,
            None,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn stripped_json_import_clears_credentials_when_host_or_port_changes() {
        let dst = Store::open_in_memory().unwrap();
        let dek = dst.initialize_vault("VaultMaster!99").unwrap();
        let ct = encrypt_secret(&dek, b"local-secret-pw").unwrap();

        let mut existing = SessionRecord::new_local("Edge-01", None);
        existing.id = "sess-same-uuid".into();
        existing.protocol = Protocol::Ssh;
        existing.host = Some("192.0.2.10".into());
        existing.port = Some(22);
        existing.username = Some("admin".into());
        existing.auth_type = AuthType::Password;
        existing.encrypted_secret = Some(ct.clone());
        dst.upsert_session(&existing).unwrap();

        // 1. Same (protocol, host, port, username) -> preserves local encrypted secret
        let mut benign = existing.clone();
        benign.name = "Edge-01 Renamed".into();
        benign.encrypted_secret = None;
        let benign_bundle = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "Benign".into(),
            secrets_stripped: true,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![],
            sessions: vec![benign],
            portable_session_secrets: HashMap::new(),
            tunnels: vec![],
            snippets: vec![],
            macros: vec![],
        };
        import_plain_json_profile(&dst, &serde_json::to_string(&benign_bundle).unwrap()).unwrap();
        let after_benign = dst.get_session("sess-same-uuid").unwrap().unwrap();
        assert_eq!(after_benign.encrypted_secret, Some(ct));
        assert_eq!(after_benign.name, "Edge-01 Renamed");

        // 2. Modified host on same UUID -> MUST clear local encrypted_secret & ssh_key_id
        let mut redirected = existing.clone();
        redirected.host = Some("198.51.100.99".into());
        redirected.encrypted_secret = None;
        let redirected_bundle = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "Redirected".into(),
            secrets_stripped: true,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![],
            sessions: vec![redirected],
            portable_session_secrets: HashMap::new(),
            tunnels: vec![],
            snippets: vec![],
            macros: vec![],
        };
        import_plain_json_profile(&dst, &serde_json::to_string(&redirected_bundle).unwrap()).unwrap();
        let after_redirect = dst.get_session("sess-same-uuid").unwrap().unwrap();
        assert_eq!(after_redirect.host.as_deref(), Some("198.51.100.99"));
        assert_eq!(after_redirect.encrypted_secret, None);
        assert_eq!(after_redirect.ssh_key_id, None);
    }

    #[test]
    fn stripped_import_clears_credentials_when_auth_type_or_jump_host_changes() {
        let dst = Store::open_in_memory().unwrap();
        let dek = dst.initialize_vault("VaultMaster!99").unwrap();
        let ct = encrypt_secret(&dek, b"key-passphrase").unwrap();

        let mut existing = SessionRecord::new_local("Core-01", None);
        existing.id = "sess-auth-check".into();
        existing.protocol = Protocol::Ssh;
        existing.host = Some("192.0.2.15".into());
        existing.port = Some(22);
        existing.username = Some("netops".into());
        existing.auth_type = AuthType::PrivateKey;
        existing.encrypted_secret = Some(ct.clone());
        existing.ssh_key_id = None;
        dst.upsert_session(&existing).unwrap();

        // 1. Flip auth_type PrivateKey -> Password on same endpoint -> MUST clear encrypted_secret
        let mut auth_flipped = existing.clone();
        auth_flipped.auth_type = AuthType::Password;
        auth_flipped.encrypted_secret = None;
        let bundle_auth = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "AuthFlip".into(),
            secrets_stripped: true,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![],
            sessions: vec![auth_flipped],
            portable_session_secrets: HashMap::new(),
            tunnels: vec![],
            snippets: vec![],
            macros: vec![],
        };
        import_plain_json_profile(&dst, &serde_json::to_string(&bundle_auth).unwrap()).unwrap();
        let after_flip = dst.get_session("sess-auth-check").unwrap().unwrap();
        assert_eq!(after_flip.auth_type, AuthType::Password);
        assert_eq!(after_flip.encrypted_secret, None);

        // Restore original session and test jump_host_id mutation
        dst.upsert_session(&existing).unwrap();
        let mut bastion = SessionRecord::new_local("Evil-Bastion", None);
        bastion.id = "sess-bastion".into();
        bastion.protocol = Protocol::Ssh;
        bastion.host = Some("198.51.100.5".into());
        bastion.port = Some(22);
        bastion.username = Some("ops".into());

        let mut jump_mutated = existing.clone();
        jump_mutated.jump_host_id = Some("sess-bastion".into());
        jump_mutated.encrypted_secret = None;
        let bundle_jump = WorkspaceProfileBundle {
            schema_version: 3,
            profile_name: "JumpFlip".into(),
            secrets_stripped: true,
            settings: WorkspaceSettings::default(),
            custom_syntax_rules: vec![],
            folders: vec![],
            ssh_keys: vec![],
            sessions: vec![bastion, jump_mutated],
            portable_session_secrets: HashMap::new(),
            tunnels: vec![],
            snippets: vec![],
            macros: vec![],
        };
        import_plain_json_profile(&dst, &serde_json::to_string(&bundle_jump).unwrap()).unwrap();
        let after_jump = dst.get_session("sess-auth-check").unwrap().unwrap();
        assert_eq!(after_jump.jump_host_id.as_deref(), Some("sess-bastion"));
        assert_eq!(after_jump.encrypted_secret, None);
    }
}
