# RustTerm — Cross-Platform Remote Computing & Network Toolbox

**RustTerm** is a native cross-platform (**macOS, Windows, Linux**) terminal workspace and network engineering toolbox inspired by MobaXterm, built on **Tauri v2**, a pure-Rust headless engine (`crates/rustterm-core`), and a **React + TypeScript + xterm.js** desktop UI.

## Architecture

- **`crates/rustterm-core/`** — Headless cross-platform engine covering all 4 PRD phases:
  - **Phase 1 (MVP):** Argon2id + AES-256-GCM DEK Vault (`crypto.rs`), SQLite session/folder/key/known-host persistence (`store.rs`, `known_hosts.rs`), Cross-platform OS paths (`platform.rs`), Native PTY / ConPTY (`pty.rs`), Async SSHv2 + Multi-hop Jump Host chaining (`ssh.rs`), ANSI Syntax Highlighter (`highlighter.rs`), Session File Logger (`logger.rs`), Isolated Per-Tab Registry & MultiExec (`manager.rs`).
  - **Phase 2 (SFTP & Monitoring):** Multiplexed SFTP client, OSC 7 passive CWD tracking, cancellable chunked file transfers, quick remote editor (`sftp.rs`), Linux `/proc` telemetry parsers (`monitor.rs`).
  - **Phase 3 (Network Pro):** Serial RS232 (`serial.rs`), Async Telnet RFC 854 (`telnet.rs`), SSH Port Forwarding `-L`/`-R`/`-D` SOCKS5 (`tunnels.rs`), `SEND`/`WAIT`/`DELAY` Macros (`macros.rs`).
  - **Phase 4 (Full Toolbox):** Built-in TFTP/HTTP/Syslog Daemons (`daemons.rs`), SSH KeyGen Ed25519/RSA, CIDR Subnet Calc, Bounded TCP Scanner, Text & Folder Diff (`tools.rs`), X11/RDP/VNC/Mosh Adapters (`remote_desktop.rs`), OS Package Manager & JSON Extension Packs (`packages.rs`), Encrypted `.rustterm.enc` Workspace Customizer (`customizer.rs`).
- **`src-tauri/`** — Tauri v2 desktop application shell exposing typed IPC commands, background Vault Auto-Lock watchdog, and real-time event streams (`terminal:output`, `vault:locked`, `ssh:host_key_prompt`, `ssh:host_key_mismatch`, `daemon:log`).
- **`src/`** — React + TypeScript + `@xterm/xterm` UI matching all 12 Figma screens (`HAWj6UZK7VYx9LrBx7yNDP`). Automatically binds to Tauri v2 IPC when running natively and falls back to an interactive browser preview simulator under `npm run dev`.

## Quick Start

```bash
# 1. Install frontend dependencies & build web assets
npm install
npm run build

# 2. Run all Rust tests across rustterm-core + src-tauri
cargo test --workspace

# 3. Preview UI in browser
npm run dev

# 4. Run full native desktop app (requires Tauri CLI: cargo install tauri-cli)
cargo tauri dev
```

## Documentation

- Product Requirements Document: [docs/PRD.md](docs/PRD.md)
- Cross-Platform Design Spec: [docs/superpowers/specs/2026-12-04-rustterm-cross-platform-design.md](docs/superpowers/specs/2026-12-04-rustterm-cross-platform-design.md)
- Phase 1 Implementation Plan: [docs/superpowers/plans/2026-12-04-rustterm-phase1-mvp.md](docs/superpowers/plans/2026-12-04-rustterm-phase1-mvp.md)
