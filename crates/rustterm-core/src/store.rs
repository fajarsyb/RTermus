//! SQLite persistent store for Vault metadata, Encrypted SSH Keys, Folders,
//! Sessions, Jump-Host-scoped KnownHosts, Tunnels, and Snippets (FR-103, FR-104, FR-106).

use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::crypto::{
    derive_master_key, encrypt_secret, generate_dek, generate_salt, unwrap_dek, wrap_dek,
    DataEncryptionKey, VaultError,
};
use crate::macros::{MacroDefinition, MacroStep};
use crate::platform::{set_private_dir_perms, set_private_file_perms};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("vault is not initialized")]
    VaultUninitialized,
    #[error("vault already initialized")]
    VaultAlreadyInitialized,
    #[error("invalid folder hierarchy: {0}")]
    InvalidFolderHierarchy(String),
    #[error("invalid protocol or enum value: {0}")]
    InvalidEnum(String),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    LocalShell,
    Ssh,
    Serial,
    Telnet,
    Rlogin,
    Rsh,
    Mosh,
    Ftp,
    Sftp,
    Rdp,
    Vnc,
    Xdmcp,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::LocalShell => "local_shell",
            Protocol::Ssh => "ssh",
            Protocol::Serial => "serial",
            Protocol::Telnet => "telnet",
            Protocol::Rlogin => "rlogin",
            Protocol::Rsh => "rsh",
            Protocol::Mosh => "mosh",
            Protocol::Ftp => "ftp",
            Protocol::Sftp => "sftp",
            Protocol::Rdp => "rdp",
            Protocol::Vnc => "vnc",
            Protocol::Xdmcp => "xdmcp",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, StoreError> {
        match s {
            "local_shell" => Ok(Protocol::LocalShell),
            "ssh" => Ok(Protocol::Ssh),
            "serial" => Ok(Protocol::Serial),
            "telnet" => Ok(Protocol::Telnet),
            "rlogin" => Ok(Protocol::Rlogin),
            "rsh" => Ok(Protocol::Rsh),
            "mosh" => Ok(Protocol::Mosh),
            "ftp" => Ok(Protocol::Ftp),
            "sftp" => Ok(Protocol::Sftp),
            "rdp" => Ok(Protocol::Rdp),
            "vnc" => Ok(Protocol::Vnc),
            "xdmcp" => Ok(Protocol::Xdmcp),
            other => Err(StoreError::InvalidEnum(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    None,
    Password,
    PrivateKey,
    ImportedKey,
    Agent,
    KeyboardInteractive,
}

impl AuthType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthType::None => "none",
            AuthType::Password => "password",
            AuthType::PrivateKey => "private_key",
            AuthType::ImportedKey => "imported_key",
            AuthType::Agent => "agent",
            AuthType::KeyboardInteractive => "keyboard_interactive",
        }
    }

    pub fn from_db(s: &str) -> Result<Self, StoreError> {
        match s {
            "none" => Ok(AuthType::None),
            "password" => Ok(AuthType::Password),
            "private_key" => Ok(AuthType::PrivateKey),
            "imported_key" => Ok(AuthType::ImportedKey),
            "agent" => Ok(AuthType::Agent),
            "keyboard_interactive" => Ok(AuthType::KeyboardInteractive),
            other => Err(StoreError::InvalidEnum(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub sort_order: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSshKey {
    pub id: String,
    pub name: String,
    pub encrypted_pem: Vec<u8>,
    pub encrypted_passphrase: Option<Vec<u8>>,
    pub public_key: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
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
    pub encrypted_secret: Option<Vec<u8>>,
    pub legacy_compat: bool,
    pub options_json: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SessionRecord {
    pub fn new_local(name: impl Into<String>, folder_id: Option<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4().to_string(),
            folder_id,
            name: name.into(),
            protocol: Protocol::LocalShell,
            host: None,
            port: None,
            username: None,
            jump_host_id: None,
            auth_type: AuthType::None,
            ssh_key_id: None,
            encrypted_secret: None,
            legacy_compat: false,
            options_json: "{}".to_string(),
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHostRecord {
    pub jump_chain_hash: String,
    pub host_port: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub trusted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTunnel {
    pub id: String,
    pub name: String,
    pub mode: String, // "L" | "R" | "D"
    pub local_bind: String,
    pub remote_target: String,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSnippet {
    pub id: String,
    pub name: String,
    pub category: String,
    pub command: String,
}

#[derive(Debug, Clone)]
pub struct VaultMetaRecord {
    pub salt: [u8; 16],
    pub wrapped_dek: Vec<u8>,
    pub verifier: Vec<u8>,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                StoreError::InvalidFolderHierarchy(format!("failed creating db dir: {e}"))
            })?;
            let _ = set_private_dir_perms(parent);
        }
        let conn = Connection::open(path)?;
        let _ = set_private_file_perms(path);
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Executes `f` inside a SQLite SAVEPOINT, rolling back automatically on error.
    pub fn with_savepoint<T, E, F>(&self, name: &str, f: F) -> Result<T, E>
    where
        E: From<StoreError>,
        F: FnOnce(&Store) -> Result<T, E>,
    {
        self.conn
            .execute_batch(&format!("SAVEPOINT {name};"))
            .map_err(StoreError::from)?;
        match f(self) {
            Ok(val) => {
                self.conn
                    .execute_batch(&format!("RELEASE SAVEPOINT {name};"))
                    .map_err(StoreError::from)?;
                Ok(val)
            }
            Err(err) => {
                let _ = self.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name};"
                ));
                Err(err)
            }
        }
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            PRAGMA secure_delete = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vault_meta (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                salt BLOB NOT NULL,
                wrapped_dek BLOB NOT NULL,
                verifier BLOB NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ssh_keys (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                encrypted_pem BLOB NOT NULL,
                encrypted_passphrase BLOB,
                public_key TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS folders (
                id TEXT PRIMARY KEY,
                parent_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                folder_id TEXT REFERENCES folders(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                host TEXT,
                port INTEGER,
                username TEXT,
                jump_host_id TEXT REFERENCES sessions(id) ON DELETE SET NULL,
                auth_type TEXT NOT NULL,
                ssh_key_id TEXT REFERENCES ssh_keys(id) ON DELETE SET NULL,
                encrypted_secret BLOB,
                legacy_compat INTEGER NOT NULL DEFAULT 0,
                options_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS known_hosts (
                jump_chain_hash TEXT NOT NULL,
                host_port TEXT NOT NULL,
                key_type TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                trusted_at TEXT NOT NULL,
                PRIMARY KEY (jump_chain_hash, host_port)
            );

            CREATE TABLE IF NOT EXISTS tunnels (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                mode TEXT NOT NULL,
                local_bind TEXT NOT NULL,
                remote_target TEXT NOT NULL,
                session_id TEXT REFERENCES sessions(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS snippets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                command TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS macros (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'General',
                hotkey TEXT,
                inter_step_delay_ms INTEGER NOT NULL DEFAULT 100,
                steps_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_folder_id ON sessions(folder_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_jump_host_id ON sessions(jump_host_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_ssh_key_id ON sessions(ssh_key_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_name ON sessions(name);
            CREATE INDEX IF NOT EXISTS idx_folders_parent_id ON folders(parent_id);
            CREATE INDEX IF NOT EXISTS idx_tunnels_session_id ON tunnels(session_id);
            CREATE INDEX IF NOT EXISTS idx_macros_category_name ON macros(category, name);
            ",
        )?;
        Ok(())
    }

    // --- Persistent App Settings ---

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM app_settings WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn list_settings(&self) -> Result<HashMap<String, String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM app_settings")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for row in rows {
            let (k, v) = row?;
            map.insert(k, v);
        }
        Ok(map)
    }

    // --- Vault Lifecycle (KEK + DEK) ---

    pub fn is_vault_initialized(&self) -> Result<bool, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM vault_meta WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        Ok(count > 0)
    }

    pub fn read_vault_meta(&self) -> Result<Option<VaultMetaRecord>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT salt, wrapped_dek, verifier FROM vault_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((salt_vec, wrapped_dek, verifier)) = row else {
            return Ok(None);
        };
        if salt_vec.len() != 16 {
            return Err(StoreError::Vault(VaultError::InvalidMasterPassword));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        Ok(Some(VaultMetaRecord {
            salt,
            wrapped_dek,
            verifier,
        }))
    }

    pub fn write_vault_meta_init(
        &self,
        salt: &[u8; 16],
        wrapped_dek: &[u8],
        verifier: &[u8],
    ) -> Result<(), StoreError> {
        if self.is_vault_initialized()? {
            return Err(StoreError::VaultAlreadyInitialized);
        }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO vault_meta (id, salt, wrapped_dek, verifier, updated_at) VALUES (1, ?1, ?2, ?3, ?4)",
            params![salt.as_slice(), wrapped_dek, verifier, now],
        )?;
        Ok(())
    }

    pub fn write_vault_meta_rotated(
        &self,
        salt: &[u8; 16],
        wrapped_dek: &[u8],
    ) -> Result<(), StoreError> {
        if !self.is_vault_initialized()? {
            return Err(StoreError::VaultUninitialized);
        }
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE vault_meta SET salt = ?1, wrapped_dek = ?2, updated_at = ?3 WHERE id = 1",
            params![salt.as_slice(), wrapped_dek, now],
        )?;
        Ok(())
    }

    pub fn initialize_vault(&self, master_password: &str) -> Result<DataEncryptionKey, StoreError> {
        if self.is_vault_initialized()? {
            return Err(StoreError::VaultAlreadyInitialized);
        }
        let salt = generate_salt();
        let kek = derive_master_key(master_password, &salt)?;
        let dek = generate_dek();
        let wrapped_dek = wrap_dek(&kek, &dek)?;
        let verifier = encrypt_secret(&dek, b"RUSTTERM_VAULT_V1")?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO vault_meta (id, salt, wrapped_dek, verifier, updated_at) VALUES (1, ?1, ?2, ?3, ?4)",
            params![salt.as_slice(), wrapped_dek, verifier, now],
        )?;
        Ok(dek)
    }

    pub fn unlock_vault(&self, master_password: &str) -> Result<DataEncryptionKey, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT salt, wrapped_dek, verifier FROM vault_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((salt_vec, wrapped_dek, verifier)) = row else {
            return Err(StoreError::VaultUninitialized);
        };
        if salt_vec.len() != 16 {
            return Err(StoreError::Vault(VaultError::InvalidMasterPassword));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        let kek = derive_master_key(master_password, &salt)?;
        let dek = unwrap_dek(&kek, &wrapped_dek)?;
        let check = crate::crypto::decrypt_secret(&dek, &verifier)?;
        if &*check != b"RUSTTERM_VAULT_V1" {
            return Err(StoreError::Vault(VaultError::InvalidMasterPassword));
        }
        Ok(dek)
    }

    pub fn rotate_master_password(
        &self,
        current_dek: &DataEncryptionKey,
        new_password: &str,
    ) -> Result<(), StoreError> {
        if !self.is_vault_initialized()? {
            return Err(StoreError::VaultUninitialized);
        }
        let new_salt = generate_salt();
        let new_kek = derive_master_key(new_password, &new_salt)?;
        let new_wrapped = wrap_dek(&new_kek, current_dek)?;
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "UPDATE vault_meta SET salt = ?1, wrapped_dek = ?2, updated_at = ?3 WHERE id = 1",
            params![new_salt.as_slice(), new_wrapped, now],
        )?;
        Ok(())
    }

    // --- Encrypted SSH Keys (FR-104) ---

    pub fn upsert_ssh_key(&self, key: &EncryptedSshKey) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO ssh_keys (id, name, encrypted_pem, encrypted_passphrase, public_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               encrypted_pem = excluded.encrypted_pem,
               encrypted_passphrase = excluded.encrypted_passphrase,
               public_key = excluded.public_key",
            params![
                key.id,
                key.name,
                key.encrypted_pem,
                key.encrypted_passphrase,
                key.public_key,
                key.created_at.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn get_ssh_key(&self, id: &str) -> Result<Option<EncryptedSshKey>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, name, encrypted_pem, encrypted_passphrase, public_key, created_at FROM ssh_keys WHERE id = ?1",
                params![id],
                |r| {
                    let ts: String = r.get(5)?;
                    let created_at = DateTime::parse_from_rfc3339(&ts)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now());
                    Ok(EncryptedSshKey {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        encrypted_pem: r.get(2)?,
                        encrypted_passphrase: r.get(3)?,
                        public_key: r.get(4)?,
                        created_at,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_ssh_keys(&self) -> Result<Vec<EncryptedSshKey>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, encrypted_pem, encrypted_passphrase, public_key, created_at FROM ssh_keys ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let ts: String = r.get(5)?;
            let created_at = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(EncryptedSshKey {
                id: r.get(0)?,
                name: r.get(1)?,
                encrypted_pem: r.get(2)?,
                encrypted_passphrase: r.get(3)?,
                public_key: r.get(4)?,
                created_at,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    // --- Folders CRUD (FR-103) ---

    pub fn create_folder(
        &self,
        parent_id: Option<&str>,
        name: &str,
        sort_order: i32,
    ) -> Result<Folder, StoreError> {
        let folder = Folder {
            id: Uuid::new_v4().to_string(),
            parent_id: parent_id.map(str::to_string),
            name: name.to_string(),
            sort_order,
        };
        self.upsert_folder(&folder)?;
        Ok(folder)
    }

    pub fn upsert_folder(&self, folder: &Folder) -> Result<(), StoreError> {
        if let Some(ref pid) = folder.parent_id {
            if pid == &folder.id {
                return Err(StoreError::InvalidFolderHierarchy(
                    "folder cannot be its own parent".into(),
                ));
            }
        }
        self.conn.execute(
            "INSERT INTO folders (id, parent_id, name, sort_order) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                parent_id = excluded.parent_id,
                name = excluded.name,
                sort_order = excluded.sort_order",
            params![folder.id, folder.parent_id, folder.name, folder.sort_order],
        )?;
        Ok(())
    }

    pub fn list_folders(&self) -> Result<Vec<Folder>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, parent_id, name, sort_order FROM folders ORDER BY sort_order ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Folder {
                id: r.get(0)?,
                parent_id: r.get(1)?,
                name: r.get(2)?,
                sort_order: r.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    pub fn move_folder(&self, id: &str, new_parent_id: Option<&str>) -> Result<(), StoreError> {
        if let Some(target_parent) = new_parent_id {
            if target_parent == id {
                return Err(StoreError::InvalidFolderHierarchy(
                    "folder cannot be its own parent".into(),
                ));
            }
            // Walk up ancestors of target_parent to prevent multi-hop cycles
            let mut cur = Some(target_parent.to_string());
            while let Some(cid) = cur {
                if cid == id {
                    return Err(StoreError::InvalidFolderHierarchy(
                        "circular folder hierarchy detected".into(),
                    ));
                }
                cur = self
                    .conn
                    .query_row(
                        "SELECT parent_id FROM folders WHERE id = ?1",
                        params![cid],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten();
            }
        }
        self.conn.execute(
            "UPDATE folders SET parent_id = ?1 WHERE id = ?2",
            params![new_parent_id, id],
        )?;
        Ok(())
    }

    pub fn delete_folder(&self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM folders WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Sessions CRUD & Search (FR-103, FR-109) ---

    pub fn upsert_session(&self, s: &SessionRecord) -> Result<(), StoreError> {
        if let Some(ref jid) = s.jump_host_id {
            if jid == &s.id {
                return Err(StoreError::InvalidFolderHierarchy(
                    "session cannot use itself as jump host".into(),
                ));
            }
            // Walk jump-host ancestors to prevent multi-hop cycles (A -> B -> A)
            let mut cur = Some(jid.clone());
            let mut hops = 0usize;
            while let Some(cid) = cur {
                if cid == s.id || hops > 32 {
                    return Err(StoreError::InvalidFolderHierarchy(
                        "circular jump-host chain detected".into(),
                    ));
                }
                hops += 1;
                cur = self
                    .conn
                    .query_row(
                        "SELECT jump_host_id FROM sessions WHERE id = ?1",
                        params![cid],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .flatten();
            }
        }
        self.conn.execute(
            "INSERT INTO sessions (
                id, folder_id, name, protocol, host, port, username, jump_host_id,
                auth_type, ssh_key_id, encrypted_secret, legacy_compat, options_json,
                created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
             ON CONFLICT(id) DO UPDATE SET
                folder_id = excluded.folder_id,
                name = excluded.name,
                protocol = excluded.protocol,
                host = excluded.host,
                port = excluded.port,
                username = excluded.username,
                jump_host_id = excluded.jump_host_id,
                auth_type = excluded.auth_type,
                ssh_key_id = excluded.ssh_key_id,
                encrypted_secret = excluded.encrypted_secret,
                legacy_compat = excluded.legacy_compat,
                options_json = excluded.options_json,
                updated_at = excluded.updated_at",
            params![
                s.id,
                s.folder_id,
                s.name,
                s.protocol.as_str(),
                s.host,
                s.port.map(i64::from),
                s.username,
                s.jump_host_id,
                s.auth_type.as_str(),
                s.ssh_key_id,
                s.encrypted_secret,
                i32::from(s.legacy_compat),
                s.options_json,
                s.created_at.to_rfc3339(),
                s.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    fn map_session_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
        let proto_s: String = r.get(3)?;
        let auth_s: String = r.get(8)?;
        let port_i: Option<i64> = r.get(5)?;
        let legacy_i: i32 = r.get(11)?;
        let created_s: String = r.get(13)?;
        let updated_s: String = r.get(14)?;
        Ok(SessionRecord {
            id: r.get(0)?,
            folder_id: r.get(1)?,
            name: r.get(2)?,
            protocol: Protocol::from_db(&proto_s).unwrap_or(Protocol::Ssh),
            host: r.get(4)?,
            port: port_i.and_then(|p| u16::try_from(p).ok()),
            username: r.get(6)?,
            jump_host_id: r.get(7)?,
            auth_type: AuthType::from_db(&auth_s).unwrap_or(AuthType::None),
            ssh_key_id: r.get(9)?,
            encrypted_secret: r.get(10)?,
            legacy_compat: legacy_i != 0,
            options_json: r.get(12)?,
            created_at: DateTime::parse_from_rfc3339(&created_s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
            updated_at: DateTime::parse_from_rfc3339(&updated_s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
        })
    }

    pub fn get_session(&self, id: &str) -> Result<Option<SessionRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, folder_id, name, protocol, host, port, username, jump_host_id,
                        auth_type, ssh_key_id, encrypted_secret, legacy_compat, options_json,
                        created_at, updated_at
                 FROM sessions WHERE id = ?1",
                params![id],
                Self::map_session_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, folder_id, name, protocol, host, port, username, jump_host_id,
                    auth_type, ssh_key_id, encrypted_secret, legacy_compat, options_json,
                    created_at, updated_at
             FROM sessions ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], Self::map_session_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    pub fn search_sessions(&self, query: &str) -> Result<Vec<SessionRecord>, StoreError> {
        let pattern = format!("%{}%", query.trim());
        let mut stmt = self.conn.prepare(
            "SELECT id, folder_id, name, protocol, host, port, username, jump_host_id,
                    auth_type, ssh_key_id, encrypted_secret, legacy_compat, options_json,
                    created_at, updated_at
             FROM sessions
             WHERE name LIKE ?1 OR COALESCE(host, '') LIKE ?1 OR protocol LIKE ?1 OR COALESCE(username, '') LIKE ?1
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map(params![pattern], Self::map_session_row)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    pub fn delete_session(&self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        Ok(())
    }

    // --- Known Hosts (FR-106 + FR-109 jump-chain scoped) ---

    pub fn get_known_host(
        &self,
        jump_chain_hash: &str,
        host_port: &str,
    ) -> Result<Option<KnownHostRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT jump_chain_hash, host_port, key_type, fingerprint_sha256, trusted_at
                 FROM known_hosts WHERE jump_chain_hash = ?1 AND host_port = ?2",
                params![jump_chain_hash, host_port],
                |r| {
                    let ts: String = r.get(4)?;
                    let trusted_at = DateTime::parse_from_rfc3339(&ts)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now());
                    Ok(KnownHostRecord {
                        jump_chain_hash: r.get(0)?,
                        host_port: r.get(1)?,
                        key_type: r.get(2)?,
                        fingerprint_sha256: r.get(3)?,
                        trusted_at,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn save_known_host(
        &self,
        jump_chain_hash: &str,
        host_port: &str,
        key_type: &str,
        fingerprint_sha256: &str,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO known_hosts (jump_chain_hash, host_port, key_type, fingerprint_sha256, trusted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(jump_chain_hash, host_port) DO UPDATE SET
                key_type = excluded.key_type,
                fingerprint_sha256 = excluded.fingerprint_sha256,
                trusted_at = excluded.trusted_at",
            params![
                jump_chain_hash,
                host_port,
                key_type,
                fingerprint_sha256,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn remove_known_host(
        &self,
        jump_chain_hash: &str,
        host_port: &str,
    ) -> Result<bool, StoreError> {
        let rows = self.conn.execute(
            "DELETE FROM known_hosts WHERE jump_chain_hash = ?1 AND host_port = ?2",
            params![jump_chain_hash, host_port],
        )?;
        Ok(rows > 0)
    }

    pub fn list_known_hosts(&self) -> Result<Vec<KnownHostRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT jump_chain_hash, host_port, key_type, fingerprint_sha256, trusted_at
             FROM known_hosts ORDER BY host_port ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let ts: String = r.get(4)?;
            let trusted_at = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(KnownHostRecord {
                jump_chain_hash: r.get(0)?,
                host_port: r.get(1)?,
                key_type: r.get(2)?,
                fingerprint_sha256: r.get(3)?,
                trusted_at,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    // --- Tunnels & Snippets Persistence (FR-303, FR-305) ---

    pub fn upsert_tunnel(&self, t: &StoredTunnel) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO tunnels (id, name, mode, local_bind, remote_target, session_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name, mode = excluded.mode, local_bind = excluded.local_bind,
               remote_target = excluded.remote_target, session_id = excluded.session_id",
            params![t.id, t.name, t.mode, t.local_bind, t.remote_target, t.session_id],
        )?;
        Ok(())
    }

    pub fn list_tunnels(&self) -> Result<Vec<StoredTunnel>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, mode, local_bind, remote_target, session_id FROM tunnels ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredTunnel {
                id: r.get(0)?,
                name: r.get(1)?,
                mode: r.get(2)?,
                local_bind: r.get(3)?,
                remote_target: r.get(4)?,
                session_id: r.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    pub fn delete_tunnel(&self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM tunnels WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn upsert_snippet(&self, sn: &StoredSnippet) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO snippets (id, name, category, command)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name, category = excluded.category, command = excluded.command",
            params![sn.id, sn.name, sn.category, sn.command],
        )?;
        Ok(())
    }

    pub fn delete_snippet(&self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM snippets WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_snippets(&self) -> Result<Vec<StoredSnippet>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, category, command FROM snippets ORDER BY category ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredSnippet {
                id: r.get(0)?,
                name: r.get(1)?,
                category: r.get(2)?,
                command: r.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(StoreError::from)
    }

    // --- Macros Persistence (FR-305) ---

    pub fn upsert_macro(&self, def: &MacroDefinition) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        let category = if def.category.trim().is_empty() {
            "General"
        } else {
            def.category.trim()
        };
        let steps_json = serde_json::to_string(&def.steps)?;
        self.conn.execute(
            "INSERT INTO macros (id, name, category, hotkey, inter_step_delay_ms, steps_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET
               name = excluded.name,
               category = excluded.category,
               hotkey = excluded.hotkey,
               inter_step_delay_ms = excluded.inter_step_delay_ms,
               steps_json = excluded.steps_json,
               updated_at = excluded.updated_at",
            params![
                def.id,
                def.name,
                category,
                def.hotkey,
                i64::try_from(def.inter_step_delay_ms).unwrap_or(i64::MAX),
                steps_json,
                now,
                now,
            ],
        )?;
        Ok(())
    }

    pub fn delete_macro(&self, id: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM macros WHERE id = ?1", params![id])?;
        Ok(())
    }

    fn map_macro_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, String, String, Option<String>, i64, String)> {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
        ))
    }

    pub fn get_macro(&self, id: &str) -> Result<Option<MacroDefinition>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, category, hotkey, inter_step_delay_ms, steps_json FROM macros WHERE id = ?1",
                params![id],
                Self::map_macro_row,
            )
            .optional()?;
        match row {
            Some((id, name, category, hotkey, delay, steps_json)) => {
                let steps: Vec<MacroStep> = serde_json::from_str(&steps_json)?;
                Ok(Some(MacroDefinition {
                    id,
                    name,
                    category,
                    hotkey,
                    inter_step_delay_ms: u64::try_from(delay.max(0)).unwrap_or(0),
                    steps,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn list_macros(&self) -> Result<Vec<MacroDefinition>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, category, hotkey, inter_step_delay_ms, steps_json
             FROM macros ORDER BY category ASC, name ASC",
        )?;
        let rows = stmt
            .query_map([], Self::map_macro_row)?
            .collect::<Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, name, category, hotkey, delay, steps_json) in rows {
            let steps: Vec<MacroStep> = serde_json::from_str(&steps_json)?;
            out.push(MacroDefinition {
                id,
                name,
                category,
                hotkey,
                inter_step_delay_ms: u64::try_from(delay.max(0)).unwrap_or(0),
                steps,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_init_unlock_and_rotate_password() {
        let store = Store::open_in_memory().unwrap();
        assert!(!store.is_vault_initialized().unwrap());
        let dek = store.initialize_vault("MasterPass!1").unwrap();
        assert!(store.is_vault_initialized().unwrap());
        assert!(matches!(
            store.unlock_vault("wrong-pass"),
            Err(StoreError::Vault(VaultError::InvalidMasterPassword))
        ));
        let unlocked = store.unlock_vault("MasterPass!1").unwrap();
        let secret = encrypt_secret(&unlocked, b"router-pw").unwrap();

        store.rotate_master_password(&dek, "RotatedPass!2").unwrap();
        assert!(store.unlock_vault("MasterPass!1").is_err());
        let dek2 = store.unlock_vault("RotatedPass!2").unwrap();
        assert_eq!(&*crate::crypto::decrypt_secret(&dek2, &secret).unwrap(), b"router-pw");
    }

    #[test]
    fn folder_and_session_crud_search_and_cascade_set_null() {
        let store = Store::open_in_memory().unwrap();
        let net = store.create_folder(None, "Network", 0).unwrap();
        let core = store.create_folder(Some(&net.id), "Core", 0).unwrap();

        let mut rec = SessionRecord::new_local("SW-Core-01", Some(core.id.clone()));
        rec.protocol = Protocol::Ssh;
        rec.host = Some("10.0.0.1".into());
        rec.port = Some(22);
        rec.username = Some("netadmin".into());
        rec.auth_type = AuthType::Password;
        rec.legacy_compat = true;
        store.upsert_session(&rec).unwrap();

        let found = store.search_sessions("10.0.0.1").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "SW-Core-01");
        assert!(found[0].legacy_compat);

        store.delete_folder(&core.id).unwrap();
        let sessions = store.list_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].folder_id, None);
    }

    #[test]
    fn rejects_self_parent_and_circular_folder_moves() {
        let store = Store::open_in_memory().unwrap();
        let a = store.create_folder(None, "A", 0).unwrap();
        let b = store.create_folder(Some(&a.id), "B", 0).unwrap();
        assert!(store.move_folder(&a.id, Some(&a.id)).is_err());
        assert!(store.move_folder(&a.id, Some(&b.id)).is_err());
    }

    #[test]
    fn macro_crud_persists_steps_and_orders_by_category_and_name() {
        use crate::macros::{MacroDefinition, MacroStep};

        let store = Store::open_in_memory().unwrap();
        let m1 = MacroDefinition {
            id: "m-2".into(),
            name: "Show BGP".into(),
            category: "Network".into(),
            hotkey: Some("Cmd+Shift+2".into()),
            inter_step_delay_ms: 50,
            steps: vec![
                MacroStep::Send { payload: "show ip bgp sum<ENTER>".into() },
                MacroStep::Delay { ms: 100 },
            ],
        };
        let m2 = MacroDefinition {
            id: "m-1".into(),
            name: "Check Disk".into(),
            category: "Linux".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::Send { payload: "df -h<ENTER>".into() }],
        };
        store.upsert_macro(&m1).unwrap();
        store.upsert_macro(&m2).unwrap();

        let fetched = store.get_macro("m-2").unwrap().unwrap();
        assert_eq!(fetched, m1);

        let all = store.list_macros().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, "m-1"); // Linux before Network
        assert_eq!(all[1].id, "m-2");

        let mut updated = m1.clone();
        updated.name = "Show BGP Summary".into();
        store.upsert_macro(&updated).unwrap();
        assert_eq!(store.get_macro("m-2").unwrap().unwrap().name, "Show BGP Summary");

        store.delete_macro("m-1").unwrap();
        assert_eq!(store.list_macros().unwrap().len(), 1);
    }

    #[test]
    fn store_enables_secure_delete_wal_indexes_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let db_dir = dir.path().join("vault-data");
        let db_path = db_dir.join("rustterm.db");
        let store = Store::open(&db_path).unwrap();

        let secure_delete: i64 = store
            .conn
            .query_row("PRAGMA secure_delete", [], |r| r.get(0))
            .unwrap();
        assert_eq!(secure_delete, 1);

        let journal_mode: String = store
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_lowercase(), "wal");

        let busy_timeout: i64 = store
            .conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000);

        let expected_indexes = [
            "idx_sessions_folder_id",
            "idx_sessions_jump_host_id",
            "idx_sessions_ssh_key_id",
            "idx_sessions_name",
            "idx_folders_parent_id",
            "idx_tunnels_session_id",
            "idx_macros_category_name",
        ];
        for idx in expected_indexes {
            let count: i64 = store
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    [idx],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "missing index {idx}");
        }

        assert_eq!(store.get_setting("strict_tofu").unwrap(), None);
        store.set_setting("strict_tofu", "true").unwrap();
        assert_eq!(
            store.get_setting("strict_tofu").unwrap().as_deref(),
            Some("true")
        );
        store.set_setting("strict_tofu", "false").unwrap();
        let all = store.list_settings().unwrap();
        assert_eq!(all.get("strict_tofu").map(String::as_str), Some("false"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
    }
}
