# RustTerm Phase 1 (MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Phase 1 MVP of **RustTerm** — a cross-platform Rust + Tauri v2 desktop terminal featuring Local PTY shell, encrypted SQLite Session Manager (Master Password vault), pure-Rust async SSHv2 client with TOFU host-key verification, optional syntax highlighting, and session logging.

**Architecture:** Split into a pure-Rust headless core crate (`crates/rustterm-core`) containing all business logic (crypto vault, SQLite store, host-key verifier, PTY/SSH session engines, highlighter, logger) and a thin Tauri v2 desktop shell (`src-tauri` + React/TypeScript/`xterm.js` frontend). Isolating `rustterm-core` allows full TDD via `cargo test` without launching a GUI, while Tauri IPC bridges frontend tabs to isolated `tokio` session tasks.

**Tech Stack:** Rust 1.80+, Cargo workspace, `tokio`, `russh`, `portable-pty`, `rusqlite` (bundled), `argon2`, `aes-gcm`, `zeroize`, `regex`, Tauri v2, React 18, TypeScript, Vite, `@xterm/xterm` (`@xterm/addon-fit`, `@xterm/addon-web-links`, `@xterm/addon-search`).

**Spec:** `docs/PRD.md` (Scope: Phase 1 — `FR-101` through `FR-108`, `NFR-001` through `NFR-006`). Phases 2–4 will each have their own dedicated implementation plan.

## Global Constraints

- **PRD Traceability:** Every task maps to specific `FR-xxx` / `NFR-xxx` IDs from `docs/PRD.md`.
- **Zero Plaintext Secrets (`NFR-002`):** Passwords, SSH private key passphrases, and derived master keys must never be persisted in plaintext or logged; derived key buffers must implement `ZeroizeOnDrop`.
- **Vault Auto-Lock (`NFR-003`):** Derived master key lives only in memory while unlocked and is dropped/zeroized on lock or app exit.
- **Session Isolation (`NFR-005`):** Each active PTY/SSH tab runs in its own `tokio::spawn` task; a disconnect or error in one tab must emit an error event and clean up resources without panicking or affecting other tabs.
- **Cross-Platform Core (`NFR-004`):** `rustterm-core` must compile cleanly on macOS (primary), Linux, and Windows; OS-specific shell defaults (`$SHELL` vs `cmd.exe`) are isolated inside the PTY module.
- **Testability (`NFR-006`):** Every `rustterm-core` module must be verified via `cargo test` before moving to the next task.

## Review Focus

1. **Corrupted or tampered vault ciphertext / wrong master password:** Unlocking with an incorrect password or modified SQLite blob must return `VaultError::InvalidMasterPassword` (never panic or silently return empty secrets) — tested in Task 2.
2. **MITM Host Key Mismatch (`FR-106`):** Connecting to a known `host:port` whose SHA-256 fingerprint changed must return `HostKeyDecision::Mismatch { expected, actual }` and abort the handshake — tested in Task 4.
3. **Rapid terminal resize & multi-byte UTF-8 chunks (`FR-101`/`FR-102`):** Splitting a multi-byte UTF-8 character across PTY/SSH read buffers or resizing rapidly must not corrupt output or panic on slice boundaries — tested in Task 5 & Task 6.
4. **Deleting a non-empty folder or circular folder parent (`FR-103`):** Setting a folder's `parent_id` to itself or deleting a folder with child sessions must follow deterministic SQLite foreign-key/validation rules without orphaned rows — tested in Task 3.
5. **Unwritable log directory or special characters in session name (`FR-108`):** Session names like `Core/SW-01:mgmt` must be sanitized for filenames and log I/O failures must surface a structured error without killing the active terminal session — tested in Task 7.

---

## File Structure Overview

```text
rustterm/
├── Cargo.toml                                  # Workspace root
├── docs/
│   ├── PRD.md                                  # Single Source of Truth
│   └── superpowers/plans/2026-12-04-rustterm-phase1-mvp.md
├── crates/rustterm-core/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                              # Public crate exports
│       ├── crypto.rs                           # Argon2id + AES-256-GCM + Zeroize (FR-104, NFR-002)
│       ├── store.rs                            # SQLite Folders, Sessions, KnownHosts (FR-103, FR-106)
│       ├── known_hosts.rs                      # TOFU verifier & MITM detection (FR-106)
│       ├── pty.rs                              # Local shell PTY engine (FR-102)
│       ├── ssh.rs                              # Async russh SSHv2 client (FR-105, FR-106)
│       ├── highlighter.rs                      # ANSI syntax highlighter (FR-107)
│       ├── logger.rs                           # Sanitized session file logger (FR-108)
│       └── manager.rs                          # Isolated session registry & lifecycle (FR-101, NFR-005)
├── src-tauri/                                  # Thin Tauri v2 IPC shell
│   ├── Cargo.toml
│   ├── tauri.conf.json
│   └── src/
│       ├── main.rs
│       └── commands.rs                         # Tauri commands & event emitter
└── src/                                        # React + TS + xterm.js UI
    ├── main.tsx
    ├── App.tsx
    ├── components/
    │   ├── SessionSidebar.tsx                  # Folder tree + quick search (FR-103)
    │   ├── TerminalTabs.tsx                    # Tab bar + status badges (FR-101)
    │   ├── TerminalView.tsx                    # xterm.js instance + fit/search (FR-102, FR-107)
    │   ├── VaultUnlockModal.tsx                # Master password unlock (FR-104)
    │   └── HostKeyModal.tsx                    # TOFU fingerprint approval / MITM block (FR-106)
    └── lib/ipc.ts                              # Typed Tauri invoke/listen wrappers
```

---

### Task 1: Workspace & Core Crate Scaffolding

**PRD Mapping:** Foundation for `NFR-004`, `NFR-006`.

**Files:**
- Create: `Cargo.toml`
- Create: `crates/rustterm-core/Cargo.toml`
- Create: `crates/rustterm-core/src/lib.rs`
- Create: `.gitignore`

**Interfaces:**
- Produces: Workspace member `rustterm-core` compiling cleanly with `cargo test`.

- [ ] **Step 1: Create workspace `Cargo.toml`, `crates/rustterm-core/Cargo.toml`, and `.gitignore`**

Include dependencies in `crates/rustterm-core/Cargo.toml`: `tokio` (full), `russh`, `russh-keys`, `portable-pty`, `rusqlite` (features = `["bundled"]`), `argon2`, `aes-gcm`, `rand`, `zeroize` (features = `["derive"]`), `serde` (features = `["derive"]`), `serde_json`, `uuid` (features = `["v4", "serde"]`), `chrono` (features = `["serde"]`), `thiserror`, `regex`, `sha2`, `base64`.

- [ ] **Step 2: Create minimal `crates/rustterm-core/src/lib.rs` with smoke test**

```rust
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_crate_version() {
        assert!(!crate_version().is_empty());
    }
}
```

- [ ] **Step 3: Run `cargo test -p rustterm-core`**

Run: `cargo test -p rustterm-core`
Expected: PASS (1 passed).

- [ ] **Step 4: Commit**

```bash
git init
git add Cargo.toml crates/rustterm-core/Cargo.toml crates/rustterm-core/src/lib.rs .gitignore docs/
git commit -m "chore: scaffold rustterm workspace and PRD"
```

---

### Task 2: Encrypted Credential Vault (`crypto.rs`)

**PRD Mapping:** `FR-104`, `NFR-002`, `NFR-003`.

**Files:**
- Create: `crates/rustterm-core/src/crypto.rs`
- Modify: `crates/rustterm-core/src/lib.rs` (export `pub mod crypto;`)

**Interfaces:**
- Produces:
  - `pub struct MasterKey([u8; 32])` (derives `Zeroize`, `ZeroizeOnDrop`)
  - `pub enum VaultError { InvalidMasterPassword, CryptoFailure(String) }`
  - `pub fn generate_salt() -> [u8; 16]`
  - `pub fn derive_master_key(password: &str, salt: &[u8; 16]) -> Result<MasterKey, VaultError>`
  - `pub fn encrypt_secret(key: &MasterKey, plaintext: &[u8]) -> Result<Vec<u8>, VaultError>` (returns `12-byte nonce || ciphertext`)
  - `pub fn decrypt_secret(key: &MasterKey, blob: &[u8]) -> Result<Vec<u8>, VaultError>`

- [ ] **Step 1: Write failing unit tests in `crates/rustterm-core/src/crypto.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encrypt_decrypt_succeeds() {
        let salt = generate_salt();
        let key = derive_master_key("SuperSecretMaster!2026", &salt).unwrap();
        let blob = encrypt_secret(&key, b"ssh-password-123").unwrap();
        assert_ne!(&blob, b"ssh-password-123");
        let plain = decrypt_secret(&key, &blob).unwrap();
        assert_eq!(plain, b"ssh-password-123");
    }

    #[test]
    fn wrong_password_returns_invalid_master_password() {
        let salt = generate_salt();
        let key1 = derive_master_key("correct-pass", &salt).unwrap();
        let key2 = derive_master_key("wrong-pass", &salt).unwrap();
        let blob = encrypt_secret(&key1, b"secret").unwrap();
        assert!(matches!(decrypt_secret(&key2, &blob), Err(VaultError::InvalidMasterPassword)));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let salt = generate_salt();
        let key = derive_master_key("pass", &salt).unwrap();
        let mut blob = encrypt_secret(&key, b"secret").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert!(matches!(decrypt_secret(&key, &blob), Err(VaultError::InvalidMasterPassword)));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustterm-core crypto`
Expected: FAIL (unresolved functions/types).

- [ ] **Step 3: Implement Argon2id + AES-256-GCM in `crates/rustterm-core/src/crypto.rs`**

Use `argon2::Argon2::default()` to derive a 32-byte key into `MasterKey([u8; 32])` with `#[derive(Zeroize, ZeroizeOnDrop)]`. Use `aes_gcm::Aes256Gcm` with a fresh 12-byte random nonce prepended to the ciphertext; map decryption authentication failure or truncated `< 12` byte blob to `VaultError::InvalidMasterPassword`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustterm-core crypto`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/crypto.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add Argon2id + AES-256-GCM credential vault (FR-104)"
```

---

### Task 3: SQLite Session & Folder Store (`store.rs`)

**PRD Mapping:** `FR-103`, `FR-104`, `FR-106`, `NFR-006`.

**Files:**
- Create: `crates/rustterm-core/src/store.rs`
- Modify: `crates/rustterm-core/src/lib.rs` (export `pub mod store;`)

**Interfaces:**
- Produces:
  - `pub enum Protocol { LocalShell, Ssh, Serial, Telnet, Rdp, Vnc }`
  - `pub enum AuthType { None, Password, PrivateKey, Agent }`
  - `pub struct Folder { pub id: String, pub parent_id: Option<String>, pub name: String, pub sort_order: i32 }`
  - `pub struct SessionRecord { pub id: String, pub folder_id: Option<String>, pub name: String, pub protocol: Protocol, pub host: Option<String>, pub port: Option<u16>, pub username: Option<String>, pub auth_type: AuthType, pub encrypted_secret: Option<Vec<u8>>, pub options_json: String }`
  - `pub struct Store` with `open_in_memory()`, `open(path: &Path)`, `create_folder(...)`, `list_folders()`, `delete_folder(id)`, `upsert_session(&SessionRecord)`, `list_sessions()`, `search_sessions(query: &str)`, `delete_session(id)`.

- [ ] **Step 1: Write failing tests in `crates/rustterm-core/src/store.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_and_session_crud_and_search() {
        let store = Store::open_in_memory().unwrap();
        let net = store.create_folder(None, "Network", 0).unwrap();
        let core = store.create_folder(Some(&net.id), "Core", 0).unwrap();

        let rec = SessionRecord {
            id: uuid::Uuid::new_v4().to_string(),
            folder_id: Some(core.id.clone()),
            name: "SW-Core-01".into(),
            protocol: Protocol::Ssh,
            host: Some("10.0.0.1".into()),
            port: Some(22),
            username: Some("admin".into()),
            auth_type: AuthType::Password,
            encrypted_secret: Some(vec![1, 2, 3]),
            options_json: "{}".into(),
        };
        store.upsert_session(&rec).unwrap();

        let found = store.search_sessions("10.0.0.1").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "SW-Core-01");
    }

    #[test]
    fn deleting_folder_sets_child_sessions_folder_id_to_null() {
        let store = Store::open_in_memory().unwrap();
        let f = store.create_folder(None, "Temp", 0).unwrap();
        let rec = SessionRecord::new_local("Local", Some(f.id.clone()));
        store.upsert_session(&rec).unwrap();

        store.delete_folder(&f.id).unwrap();
        let sessions = store.list_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].folder_id, None);
    }

    #[test]
    fn rejecting_self_parent_folder() {
        let store = Store::open_in_memory().unwrap();
        let f = store.create_folder(None, "Loop", 0).unwrap();
        assert!(store.move_folder(&f.id, Some(&f.id)).is_err());
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustterm-core store`
Expected: FAIL.

- [ ] **Step 3: Implement `Store` in `crates/rustterm-core/src/store.rs`**

Enable `PRAGMA foreign_keys = ON;`. Create tables `vault_meta (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB, verifier BLOB)`, `folders` (`ON DELETE SET NULL`), `sessions` (`folder_id REFERENCES folders(id) ON DELETE SET NULL`), and `known_hosts (host_port TEXT PRIMARY KEY, key_type TEXT, fingerprint_sha256 TEXT, trusted_at TEXT)`. Guard against self-parenting in `move_folder`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustterm-core store`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/store.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add SQLite session and folder store (FR-103)"
```

---

### Task 4: TOFU Host Key Verification (`known_hosts.rs`)

**PRD Mapping:** `FR-106`, `NFR-006`.

**Files:**
- Create: `crates/rustterm-core/src/known_hosts.rs`
- Modify: `crates/rustterm-core/src/store.rs` (add `get_known_host` & `save_known_host`)
- Modify: `crates/rustterm-core/src/lib.rs` (export `pub mod known_hosts;`)

**Interfaces:**
- Consumes: `Store::get_known_host(&self, host_port: &str)`, `Store::save_known_host(...)`
- Produces:
  - `pub enum HostKeyDecision { Trusted, Unknown { host_port: String, key_type: String, fingerprint_sha256: String }, Mismatch { host_port: String, expected: String, actual: String } }`
  - `pub fn format_sha256_fingerprint(raw_key_bytes: &[u8]) -> String` (returns `SHA256:<base64-no-pad>`)
  - `pub fn verify_host_key(store: &Store, host_port: &str, key_type: &str, raw_key_bytes: &[u8]) -> Result<HostKeyDecision, StoreError>`

- [ ] **Step 1: Write failing tests in `crates/rustterm-core/src/known_hosts.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_unknown_then_trusted_then_mismatch_blocks() {
        let store = Store::open_in_memory().unwrap();
        let key_a = b"host-key-bytes-v1";
        let key_b = b"host-key-bytes-mitm";

        assert!(matches!(
            verify_host_key(&store, "10.0.0.1:22", "ssh-ed25519", key_a).unwrap(),
            HostKeyDecision::Unknown { .. }
        ));

        let fp_a = format_sha256_fingerprint(key_a);
        store.save_known_host("10.0.0.1:22", "ssh-ed25519", &fp_a).unwrap();

        assert!(matches!(
            verify_host_key(&store, "10.0.0.1:22", "ssh-ed25519", key_a).unwrap(),
            HostKeyDecision::Trusted
        ));

        assert!(matches!(
            verify_host_key(&store, "10.0.0.1:22", "ssh-ed25519", key_b).unwrap(),
            HostKeyDecision::Mismatch { .. }
        ));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustterm-core known_hosts`
Expected: FAIL.

- [ ] **Step 3: Implement `known_hosts.rs` and Store methods**

Compute `SHA256:` prefix + unpadded standard Base64 of `Sha256::digest(raw_key_bytes)`. Compare against `store.get_known_host(host_port)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustterm-core known_hosts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/known_hosts.rs crates/rustterm-core/src/store.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add TOFU host key verifier with MITM detection (FR-106)"
```

---

### Task 5: Local Shell PTY Engine (`pty.rs`)

**PRD Mapping:** `FR-102`, `NFR-004`, `NFR-005`.

**Files:**
- Create: `crates/rustterm-core/src/pty.rs`
- Modify: `crates/rustterm-core/src/lib.rs` (export `pub mod pty;`)

**Interfaces:**
- Produces:
  - `pub struct PtyConfig { pub shell: Option<String>, pub cols: u16, pub rows: u16, pub cwd: Option<PathBuf> }`
  - `pub struct PtyHandle` with `write_input(&self, data: &[u8]) -> Result<(), PtyError>`, `resize(&self, cols: u16, rows: u16) -> Result<(), PtyError>`, `close(self)`
  - `pub fn spawn_local_pty(cfg: PtyConfig, on_output: mpsc::UnboundedSender<Vec<u8>>) -> Result<PtyHandle, PtyError>`

- [ ] **Step 1: Write failing integration test in `crates/rustterm-core/src/pty.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn local_pty_echoes_command_and_resizes() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let handle = spawn_local_pty(
            PtyConfig { shell: None, cols: 80, rows: 24, cwd: None },
            tx,
        ).unwrap();

        handle.resize(120, 40).unwrap();
        handle.write_input(b"echo RUSTTERM_OK\nexit\n").unwrap();

        let mut collected = Vec::new();
        let _ = timeout(Duration::from_secs(3), async {
            while let Some(chunk) = rx.recv().await {
                collected.extend_from_slice(&chunk);
                if String::from_utf8_lossy(&collected).contains("RUSTTERM_OK") {
                    break;
                }
            }
        }).await;

        assert!(String::from_utf8_lossy(&collected).contains("RUSTTERM_OK"));
    }
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustterm-core pty`
Expected: FAIL.

- [ ] **Step 3: Implement `pty.rs` using `portable-pty`**

Default shell to `std::env::var("SHELL")` on Unix (fallback `/bin/sh`) and `powershell.exe` on Windows. Read PTY stdout on a dedicated blocking thread forwarding raw byte chunks to `on_output` (so multi-byte UTF-8 is decoded cleanly by `xterm.js` without slicing errors).

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p rustterm-core pty`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/pty.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add cross-platform local PTY engine (FR-102)"
```

---

### Task 6: Async SSHv2 Client Engine (`ssh.rs`)

**PRD Mapping:** `FR-105`, `FR-106`, `NFR-005`.

**Files:**
- Create: `crates/rustterm-core/src/ssh.rs`
- Modify: `crates/rustterm-core/src/lib.rs` (export `pub mod ssh;`)

**Interfaces:**
- Consumes: `known_hosts::verify_host_key`
- Produces:
  - `pub enum SshAuth { Password(String), PrivateKey { path: PathBuf, passphrase: Option<String> }, Agent }`
  - `pub struct SshConnectParams { pub host: String, pub port: u16, pub username: String, pub auth: SshAuth, pub cols: u16, pub rows: u16, pub keepalive_secs: u64 }`
  - `pub enum SshEvent { Output(Vec<u8>), HostKeyPrompt { host_port: String, key_type: String, fingerprint: String }, HostKeyMismatch { host_port: String, expected: String, actual: String }, Connected, Disconnected(String) }`
  - `pub struct SshHandle` with `write_input(&self, data: Vec<u8>)`, `resize(&self, cols: u16, rows: u16)`, `disconnect(&self)`
  - `pub async fn connect_ssh(params: SshConnectParams, store: Arc<Mutex<Store>>, trust_rx: oneshot::Receiver<bool>, events: mpsc::UnboundedSender<SshEvent>) -> Result<SshHandle, SshError>`

- [ ] **Step 1: Write failing tests in `crates/rustterm-core/src/ssh.rs`**

Test `SshConnectParams` validation (empty host/username rejected before network dial) and unreachable port returns `SshError::ConnectFailed` cleanly without panicking.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p rustterm-core ssh`
Expected: FAIL.

- [ ] **Step 3: Implement `russh::client::Handler` and `connect_ssh` in `crates/rustterm-core/src/ssh.rs`**

Inside `check_server_key`, call `known_hosts::verify_host_key`:
- `Trusted` → `Ok(true)`
- `Unknown` → emit `SshEvent::HostKeyPrompt`, await `trust_rx`; if `true`, call `store.save_known_host(...)` and return `Ok(true)`, else `Ok(false)`.
- `Mismatch` → emit `SshEvent::HostKeyMismatch` and immediately return `Ok(false)`.
After authentication, open a session channel, call `request_pty("xterm-256color", cols, rows)`, `request_shell(true)`, and spawn the I/O loop forwarding `ChannelMsg::Data` to `SshEvent::Output` and handling `write_input` / `window_change` commands.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustterm-core ssh`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/ssh.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add async russh SSHv2 client with TOFU host key check (FR-105, FR-106)"
```

---

### Task 7: Terminal Syntax Highlighter & Session Logger (`highlighter.rs`, `logger.rs`)

**PRD Mapping:** `FR-107`, `FR-108`.

**Files:**
- Create: `crates/rustterm-core/src/highlighter.rs`
- Create: `crates/rustterm-core/src/logger.rs`
- Modify: `crates/rustterm-core/src/lib.rs`

**Interfaces:**
- Produces:
  - `pub fn highlight_line(input: &str, enabled: bool) -> String` (wraps IPv4 addresses in cyan, `ERROR`/`FAIL`/`DOWN` in red, `WARN` in yellow, `UP`/`OK`/`ESTABLISHED` in green, skipping strings that already contain ANSI escapes inside matched tokens)
  - `pub fn sanitize_log_filename(session_name: &str) -> String` (replaces `/`, `\`, `:`, spaces with `_`)
  - `pub struct SessionLogger` with `open(dir: &Path, session_name: &str) -> io::Result<Self>` and `write_chunk(&mut self, bytes: &[u8]) -> io::Result<()>`

- [ ] **Step 1: Write failing tests for highlighter and logger**

Verify IPv4/keyword coloring when enabled, passthrough when disabled, filename sanitization for `Core/SW-01:mgmt`, and file creation/writing in a temp dir.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p rustterm-core highlighter && cargo test -p rustterm-core logger`
Expected: FAIL.

- [ ] **Step 3: Implement `highlighter.rs` and `logger.rs`**

Use `std::sync::OnceLock<Regex>` for compiled regex patterns in `highlighter.rs`. In `logger.rs`, strip ANSI escape sequences before writing plain readable text to `<dir>/<sanitized>_<YYYYMMDD_HHMMSS>.log`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p rustterm-core`
Expected: All core tests PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/highlighter.rs crates/rustterm-core/src/logger.rs crates/rustterm-core/src/lib.rs
git commit -m "feat(core): add ANSI syntax highlighter and session file logger (FR-107, FR-108)"
```

---

### Task 8: Session Registry & Tauri v2 Desktop Shell (`manager.rs`, `src-tauri`, `src/`)

**PRD Mapping:** `FR-101` through `FR-108`, `NFR-001`, `NFR-005`.

**Files:**
- Create: `crates/rustterm-core/src/manager.rs`
- Create: `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json`, `src-tauri/src/main.rs`, `src-tauri/src/commands.rs`
- Create: `package.json`, `src/App.tsx`, `src/lib/ipc.ts`, `src/components/SessionSidebar.tsx`, `src/components/TerminalTabs.tsx`, `src/components/TerminalView.tsx`, `src/components/VaultUnlockModal.tsx`, `src/components/HostKeyModal.tsx`

**Interfaces:**
- Tauri Commands (`src-tauri/src/commands.rs`):
  - `vault_unlock(password: String) -> Result<(), String>`
  - `vault_lock() -> Result<(), String>`
  - `list_folders()`, `create_folder(...)`, `list_sessions()`, `upsert_session(...)`, `delete_session(id)`
  - `open_local_tab(cols, rows) -> Result<String, String>` (returns `tab_id`)
  - `open_ssh_tab(session_id, cols, rows) -> Result<String, String>`
  - `tab_write(tab_id, data: String)`, `tab_resize(tab_id, cols, rows)`, `tab_close(tab_id)`
  - `respond_host_key(tab_id, trust: bool)`
- Tauri Events emitted to frontend:
  - `terminal:output` (`{ tab_id, data }`)
  - `terminal:status` (`{ tab_id, status }`)
  - `ssh:host_key_prompt` (`{ tab_id, host_port, key_type, fingerprint }`)
  - `ssh:host_key_mismatch` (`{ tab_id, host_port, expected, actual }`)

- [ ] **Step 1: Write unit test for `SessionManager` isolation in `crates/rustterm-core/src/manager.rs`**

Verify inserting, writing, and removing one `tab_id` leaves sibling tabs unaffected and returns `ManagerError::TabNotFound` for closed IDs.

- [ ] **Step 2: Run `cargo test -p rustterm-core manager`**

Expected: FAIL, then implement `manager.rs`, then PASS.

- [ ] **Step 3: Scaffold Tauri v2 shell (`src-tauri`) and React + `xterm.js` frontend (`src/`)**

Wire `commands.rs` to `rustterm-core` (`AppState` holding `Arc<Mutex<Store>>`, `Arc<Mutex<Option<MasterKey>>>`, and `Arc<SessionManager>`). Build the 2-pane UI: left `SessionSidebar` (folder tree + search + New Session button) and right `TerminalTabs` + `TerminalView` (`@xterm/xterm` + `FitAddon` + `SearchAddon` + `WebLinksAddon`), plus `VaultUnlockModal` and `HostKeyModal`.

- [ ] **Step 4: Verify full Rust & Frontend build**

Run: `cargo test --workspace && npm run build`
Expected: Zero errors, all tests pass, frontend bundle builds cleanly.

- [ ] **Step 5: Commit**

```bash
git add crates/rustterm-core/src/manager.rs src-tauri/ src/ package.json
git commit -m "feat(ui): wire Tauri v2 shell and xterm.js workspace for Phase 1 MVP"
```

---

## Next Planned Phases (Separate Plans After Phase 1 Verification)

- **Plan 2 (`Phase 2`):** Integrated SFTP Sidepane (`russh-sftp`), Follow Terminal Folder, Drag-and-Drop Transfer, Remote Text Editor (`FR-201`–`FR-205`).
- **Plan 3 (`Phase 3`):** Serial Console (`tokio-serial`), Telnet, SSH Tunnel Manager (`-L/-R/-D`), Multi-Execution Mode, Macros/Snippets, Split Panes (`FR-301`–`FR-306`).
- **Plan 4 (`Phase 4`):** Built-in TFTP/HTTP Server, SSH KeyGen, Network/Port Scanner, X11 Bridge, RDP/VNC (`FR-401`–`FR-405`).
