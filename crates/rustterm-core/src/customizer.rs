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
use crate::store::{
    EncryptedSshKey, Folder, SessionRecord, Store, StoreError, StoredSnippet, StoredTunnel,
};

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
            startup_banner: "RustTerm — Remote Computing & Network Toolbox".into(),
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

    let mut bundle = WorkspaceProfileBundle {
        schema_version: 2,
        profile_name: profile_name.to_string(),
        settings,
        custom_syntax_rules,
        folders,
        ssh_keys,
        sessions,
        portable_session_secrets,
        tunnels,
        snippets,
    };

    let mut json = serde_json::to_vec(&bundle)?;
    for secret in bundle.portable_session_secrets.values_mut() {
        secret.zeroize();
    }
    let encrypted = encrypt_export_bundle(export_passphrase, &json)?;
    json.zeroize();
    Ok(encrypted)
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

    let has_secrets = !bundle.portable_session_secrets.is_empty() || !bundle.ssh_keys.is_empty();
    if has_secrets && dest_dek.is_none() {
        return Err(CustomizerError::VaultLocked);
    }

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

    // 2. Import portable SSH keys re-encrypted under dest_dek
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
        }
    }

    // 3. Import sessions in topological jump-host-first order preserving folder_id, jump_host_id & ssh_key_id
    let mut pending_sessions = bundle.sessions.clone();
    let mut imported_session_ids: HashSet<String> = store
        .list_sessions()?
        .into_iter()
        .map(|s| s.id)
        .collect();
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
                if let (Some(dek), Some(raw_secret)) =
                    (dest_dek, bundle.portable_session_secrets.get(&s.id))
                {
                    s.encrypted_secret = Some(encrypt_secret(dek, raw_secret)?);
                } else {
                    s.encrypted_secret = None;
                }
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
        s.encrypted_secret = None;
        store.upsert_session(&s)?;
    }

    // 4. Import tunnels & snippets preserving session_id links
    for t in &bundle.tunnels {
        store.upsert_tunnel(t)?;
    }
    for sn in &bundle.snippets {
        store.upsert_snippet(sn)?;
    }

    // Wipe portable secrets before returning summary DTO to caller
    for secret in bundle.portable_session_secrets.values_mut() {
        secret.zeroize();
    }
    bundle.portable_session_secrets.clear();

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
}
