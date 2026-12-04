//! Workspace Customizer & Encrypted Portable Profile Bundle Export/Import (FR-409, NFR-007).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{decrypt_export_bundle, encrypt_export_bundle, VaultError};
use crate::highlighter::SyntaxRule;
use crate::store::{Folder, SessionRecord, Store, StoreError, StoredSnippet, StoredTunnel};

#[derive(Debug, Error)]
pub enum CustomizerError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("vault encryption error: {0}")]
    Vault(#[from] VaultError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceProfileBundle {
    pub schema_version: u32,
    pub profile_name: String,
    pub settings: WorkspaceSettings,
    pub custom_syntax_rules: Vec<SyntaxRule>,
    pub folders: Vec<Folder>,
    pub sessions: Vec<SessionRecord>,
    pub tunnels: Vec<StoredTunnel>,
    pub snippets: Vec<StoredSnippet>,
}

/// Exports the workspace to an encrypted `.rustterm.enc` byte bundle.
/// Setting `strip_secrets = true` wipes `encrypted_secret` and `ssh_key_id` for safe team distribution.
pub fn export_encrypted_profile(
    store: &Store,
    profile_name: &str,
    settings: WorkspaceSettings,
    custom_syntax_rules: Vec<SyntaxRule>,
    export_passphrase: &str,
    strip_secrets: bool,
) -> Result<Vec<u8>, CustomizerError> {
    let folders = store.list_folders()?;
    let mut sessions = store.list_sessions()?;
    if strip_secrets {
        for s in &mut sessions {
            s.encrypted_secret = None;
            s.ssh_key_id = None;
        }
    }
    let tunnels = store.list_tunnels()?;
    let snippets = store.list_snippets()?;

    let bundle = WorkspaceProfileBundle {
        schema_version: 1,
        profile_name: profile_name.to_string(),
        settings,
        custom_syntax_rules,
        folders,
        sessions,
        tunnels,
        snippets,
    };

    let json = serde_json::to_vec(&bundle)?;
    Ok(encrypt_export_bundle(export_passphrase, &json)?)
}

/// Decrypts and imports a `.rustterm.enc` profile bundle into `Store`.
pub fn import_encrypted_profile(
    store: &Store,
    encrypted_bytes: &[u8],
    export_passphrase: &str,
) -> Result<WorkspaceProfileBundle, CustomizerError> {
    let plain = decrypt_export_bundle(export_passphrase, encrypted_bytes)?;
    let bundle: WorkspaceProfileBundle = serde_json::from_slice(&plain)?;

    // Import root folders first, then child folders (handles foreign keys cleanly)
    let mut pending = bundle.folders.clone();
    let mut imported_ids = std::collections::HashSet::new();
    for _ in 0..=pending.len() {
        if pending.is_empty() {
            break;
        }
        let mut next_pending = Vec::new();
        for f in pending {
            let parent_ready = f
                .parent_id
                .as_ref()
                .map(|p| imported_ids.contains(p))
                .unwrap_or(true);
            if parent_ready {
                let _ = store.create_folder(f.parent_id.as_deref(), &f.name, f.sort_order);
                imported_ids.insert(f.id);
            } else {
                next_pending.push(f);
            }
        }
        pending = next_pending;
    }

    for mut s in bundle.sessions.clone() {
        // Detach folder_id if original UUID doesn't match newly generated folder IDs
        s.folder_id = None;
        s.jump_host_id = None;
        s.ssh_key_id = None;
        store.upsert_session(&s)?;
    }
    for mut t in bundle.tunnels.clone() {
        t.session_id = None;
        store.upsert_tunnel(&t)?;
    }
    for sn in &bundle.snippets {
        store.upsert_snippet(sn)?;
    }

    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{AuthType, Protocol};

    #[test]
    fn exports_strips_secrets_for_team_and_reimports_cleanly() {
        let src = Store::open_in_memory().unwrap();
        let f = src.create_folder(None, "Network", 0).unwrap();
        let mut sess = SessionRecord::new_local("SW-Core-01", Some(f.id));
        sess.protocol = Protocol::Ssh;
        sess.host = Some("10.0.0.1".into());
        sess.port = Some(22);
        sess.auth_type = AuthType::Password;
        sess.encrypted_secret = Some(vec![9, 9, 9]);
        src.upsert_session(&sess).unwrap();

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
        )
        .unwrap();

        let dst = Store::open_in_memory().unwrap();
        let imported = import_encrypted_profile(&dst, &blob, "TeamPass!2026").unwrap();
        assert_eq!(imported.profile_name, "NetOps Team Profile");
        let dst_sessions = dst.list_sessions().unwrap();
        assert_eq!(dst_sessions.len(), 1);
        assert_eq!(dst_sessions[0].encrypted_secret, None); // secret stripped!
        assert_eq!(dst.list_snippets().unwrap().len(), 1);
    }
}
