# RustTerm — Cross-Platform Architecture & Design Specification

> **Status:** Ready for Final Approval (v1.1 — Post Builder-Check)
> **Date:** 2026-12-04
> **Parent PRD:** `docs/PRD.md` (v1.2 — 18/18 MobaXterm Parity)
> **Figma UI Reference:** `https://www.figma.com/design/HAWj6UZK7VYx9LrBx7yNDP` (12 Screens)

---

## 1. Intent & Why

Build **RustTerm**, a fast, memory-safe, cross-platform (**macOS, Windows, and Linux**) all-in-one remote computing and network engineering toolbox modeled on MobaXterm's 18 core capabilities. Existing options either lock users to Windows (MobaXterm) or split workflows across disconnected apps. RustTerm unifies them into one tabbed/split desktop application backed by a pure-Rust async engine.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **True Cross-Platform Parity:** Single Rust + Tauri v2 codebase producing native installers for **macOS (`.dmg`, Apple Silicon & Intel)**, **Windows (`.msi`/`.exe`, x64/ARM64)**, and **Linux (`.AppImage`/`.deb`, x64/ARM64)**.
- **Zero-C-Dependency Core (`rustterm-core`):** Pure-Rust cryptography, SSH/SFTP, PTY, Serial, Telnet, Tunnels, Macros, TFTP/HTTP/Syslog/FTP daemons, KeyGen, Scanner, Subnet Calc, and Diff so cross-OS builds never break on OpenSSL/libssh2 headers.
- **Full PRD Traceability:** Covers all 4 release phases (`FR-101`–`FR-409`, `NFR-001`–`NFR-007`) incrementally, with each phase shipping runnable, testable software.
- **MobaXterm Ergonomics:** Top Action Ribbon, Left Activity Rail, Auto-SFTP sidepane with *Follow terminal folder*, Split Panes (`1 / 2V / 2H / 2×2`), Multi-Execution broadcast, and Remote Monitoring Bar (`FR-206`).

### Non-Goals
- Rebuilding a Cygwin userland or bundling an X.org binary server from scratch.
- Rewriting Mosh, raw packet capture (`tcpdump`/Npcap), `iperf3`, or OS `traceroute` from scratch in Rust — these wrap system CLI binaries installable via `FR-408`.
- Building a sandboxed WASM/JS third-party plugin runtime (`FR-408` covers OS CLI tools + declarative JSON/YAML syntax, theme, and snippet packs).
- Writing mutable vault/log files inside a signed macOS `.app` bundle (which breaks Gatekeeper); portable distribution uses encrypted export/import bundles (`FR-409`).

### Anti-Goals (Failure Conditions Even If Code Compiles)
- **Plaintext Credential Leakage:** Storing any password, imported private key, passphrase, or master key unencrypted on disk or printing secrets in logs/panics.
- **Silent MITM Acceptance:** Auto-trusting changed SSH host keys without blocking and alerting the user.
- **Cross-Tab Crash Cascade:** One dropped SSH/Serial connection freezing or crashing sibling terminal tabs.
- **Unsolicited Remote Execution:** Silently running background commands on Cisco routers, bastions, or restricted shells (both Remote Monitoring telemetry and Linux prompt-hook injection are strictly opt-in).

---

## 3. Approaches Considered & Decision

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :---: |
| **Approach A (Selected)** | **Tauri v2 + Pure-Rust `rustterm-core` + In-Tab Protocol Rendering** (React/`xterm.js` UI, `russh`/`portable-pty`/`tokio-serial`, Phase 4 `ironrdp`/`vnc-rs` to `<canvas>` + optional external client fallback) | (+) Uniform tabbed UX across macOS/Windows/Linux; ~15–25 MB binary; reuses verified React frontend & 12 Figma screens; clean CI matrix. (-) WebKitGTK on Linux needs verification pass. | **Selected by User** |
| **Approach B** | Tauri v2 + Pure-Rust Core (Phases 1–3) + External Native Wrappers (`FreeRDP`/`TigerVNC`) for Phase 4 | (+) Faster Phase 4 RDP/VNC. (-) Breaks unified in-tab UX. | Rejected (kept only as fallback button) |
| **Approach C** | 100% Native Rust GPU UI (`egui`/`GPUI` + `alacritty_terminal`) | (+) Lowest RAM. (-) Discards React frontend; 3–4× UI build effort. | Rejected |

---

## 4. Resolved Architecture Decisions

### User-Confirmed Decisions
1. **SSH Private Key Storage & Vault Auto-Lock (`FR-104`, `NFR-002`, `NFR-003`):**
   - Support **both** filesystem key path references (`~/.ssh/id_ed25519` with encrypted passphrase) **and** importing raw private key material encrypted inside SQLite (`ssh_keys` table) for cross-OS portability.
   - **Auto-Lock Behavior (default 15m idle, reset by any UI/terminal input):** Drop & zeroize the in-memory `MasterKey`/`DEK`, block any new secret decryptions, and display a full-window **Vault Lock Overlay** while **keeping active SSH/SFTP/tunnel sessions alive in the background** so ongoing work is never dropped.
   - **Key Hierarchy:** Derive a `MasterKey` (KEK) via `Argon2id` to wrap a random 32-byte `DataEncryptionKey` (DEK) stored in `vault_meta`. This enables O(1) Master Password rotation without re-encrypting every row. Exported `.rustterm.enc` bundles (`NFR-007`/`FR-409`) use a user-chosen export passphrase and allow stripping personal secrets for team sharing.
2. **Pure-Rust vs. External CLI Boundary (`FR-405`, `FR-407`):**
   - **100% Pure Rust (`rustterm-core`):** Local PTY, SSHv2 + Jump Host, SFTP, Serial RS232, Telnet, Tunnels (`-L/-R/-D`), Macros, TFTP/HTTP/Syslog/FTP daemons, SSH KeyGen, TCP Port Scanner, CIDR Calculator, Text/Folder Diff.
   - **Wrapped OS CLI Binaries (installable via `FR-408`):** `mosh-client`, `tcpdump` / packet capture, `iperf3`, `ping`/`traceroute`, and optional legacy `rlogin`. (Note: UDP-based Mosh bypasses SSH `direct-tcpip` Jump Hosts by design.)
3. **In-Tab RDP & VNC Acceptance Bar (`FR-405`):**
   - In-tab `<canvas>` (`ironrdp` / `vnc-rs`) targets **display framebuffer + keyboard/mouse + NLA/CredSSP (RDP) / password+TLS (VNC) + text clipboard**.
   - Audio redirection, dual-monitor spanning, and drive redirection are delegated to the built-in **"Open in External Client"** fallback (`mstsc` / `xfreerdp` / macOS Screen Sharing) tunneled via RustTerm's SSH Gateway.

### Architect Calls (Flagged for User Review)
- **SSH Interactive Auth & Legacy Cisco Compatibility (`FR-105`, `FR-109`):** Phase 1 implements stateful bidirectional auth (`password`, `private_key`, `agent`, and **`keyboard-interactive`** for PAM/MFA/TACACS+/RADIUS) plus on-demand password prompts for Local-Only Mode and multi-hop Jump Hosts. Sessions include an opt-in **"Legacy Network Device"** toggle enabling older Cisco IOS KEX/ciphers (`diffie-hellman-group14-sha1`, `ssh-rsa`) where supported by `russh`. Windows Agent targets Windows OpenSSH Named Pipe (`\\.\pipe\openssh-ssh-agent`).
- **Jump-Host-Scoped `known_hosts` (`FR-106`, `FR-109`):** Primary key is `(jump_chain_hash, host_port)` so overlapping RFC1918 subnets (`10.0.0.1:22` behind different bastions) never trigger false MITM blocks. Legitimate host key rotation is resolved via **Settings → SSH & Host Keys → Remove Known Host** (never via an unsafe override button on the MITM block modal).
- **`NFR-001` Memory Gate Measurement:** Idle RAM `< 120 MB` applies to the **Rust backend core (`rustterm-core` + main process RSS)**, excluding OS-managed WebView2/WebKitGTK subprocess memory.
- **Privileged Daemon Ports (`< 1024`, `FR-401`):** Daemons default to unprivileged ports (`1069` TFTP, `1514` Syslog, `8080` HTTP, `2121` FTP) requiring zero root elevation. When UDP `69` or `514` is explicitly requested on macOS/Linux, RustTerm surfaces an OS-specific privilege/port-forward helper prompt (no bundled LaunchDaemon required in Phase 1–3).
- **Remote Monitoring Bar (`FR-206`, Phase 2):** Passive RTT latency is always shown; background CPU/RAM/Net telemetry (via multiplexed SSH `exec` reading `/proc`) is **strictly opt-in per Linux session** and disabled by default on Cisco/network devices.
- **Follow Terminal Folder (`FR-202`, Phase 2):** Defaults to **passive OSC 7 VT parsing** (zero side effects); an opt-in *"Inject Linux Shell Hook"* toggle is available for stock Ubuntu/Debian hosts.
- **Log & App Data Paths (`FR-108`):** Vault, SQLite DB, and logs default to OS-standard app-data directories (`directories` crate), with user-configurable log directory in Settings.
- **X11 / XDMCP (`FR-404`, Phase 4):** `russh` X11 channel forwarding bridges to user's local X server (XQuartz on macOS, X.org/XWayland on Linux, VcXsrv or WSL relay on Windows); XDMCP launches the configured local X server with `-query`.

---

## 5. Cross-Platform OS Abstraction Matrix

| Subsystem | macOS | Windows | Linux | Crate / Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| **Desktop WebView** | WKWebView | WebView2 | WebKitGTK | Tauri v2 |
| **Local Shell / PTY** | POSIX PTY (`$SHELL` / `/bin/zsh`) | ConPTY (`pwsh.exe` / `powershell.exe` + WSL detection) | POSIX PTY (`$SHELL` / `/bin/bash`) | `portable-pty` |
| **SSH / Jump Host / SFTP / Tunnels** | Pure Rust async | Pure Rust async | Pure Rust async | `russh` + `russh-sftp` |
| **Serial Console (`FR-301`)** | `/dev/cu.*` / `/dev/tty.*` | `COM1`..`COMn` | `/dev/ttyUSB*` / `/dev/ttyACM*` | `serialport` + `tokio-serial` |
| **Config, Vault & Logs** | `~/Library/Application Support/RustTerm/` | `%APPDATA%\RustTerm\` | `~/.config/rustterm/` | `directories` crate |
| **Package Manager (`FR-408`)** | Homebrew (`brew`) | `winget` / `scoop` | `apt` / `dnf` / `pacman` | OS adapter + declarative packs |

---

## 6. System Architecture & Subsystem Boundaries

```text
rustterm/
├── Cargo.toml                         # Cargo workspace (core + tauri shell)
├── src/                               # React 18 + TS + Vite + xterm.js (verified)
├── src-tauri/                         # Thin Tauri v2 IPC & native menu/window shell
│   └── src/
│       ├── main.rs                    # App bootstrap, idle vault timer & AppState
│       ├── commands.rs                # Typed IPC commands delegating to rustterm-core
│       └── events.rs                  # Batched streaming events (terminal:output, vault:locked, sftp:progress)
└── crates/rustterm-core/              # 100% headless, cargo-testable business logic
    └── src/
        ├── crypto.rs                  # Argon2id KEK + wrapped AES-256-GCM DEK + ZeroizeOnDrop (FR-104)
        ├── store.rs                   # SQLite: vault_meta, ssh_keys, folders, sessions, known_hosts, snippets, tunnels
        ├── known_hosts.rs             # (jump_chain_hash, host_port) SHA-256 TOFU + MITM blocker (FR-106)
        ├── pty.rs                     # Cross-platform local PTY engine + WSL discovery (FR-102)
        ├── ssh.rs                     # russh SSHv2 client, interactive auth, legacy mode, ProxyJump chain (FR-105, FR-109)
        ├── sftp.rs                    # Phase 2: russh-sftp browser, OSC 7 tracker, transfer queue, remote edit (FR-201..206)
        ├── serial.rs                  # Phase 3: RS232/USB-Serial stream (FR-301)
        ├── telnet.rs                  # Phase 3: Raw TCP/Telnet client (FR-302)
        ├── tunnels.rs                 # Phase 3: Local -L, Remote -R, Dynamic SOCKS5 -D (FR-303)
        ├── macros.rs                  # Phase 3: SEND/WAIT macro sequencer & variable expansion (FR-305)
        ├── daemons.rs                 # Phase 4: TFTP, HTTP, Syslog, FTP servers (FR-401)
        ├── tools.rs                   # Phase 4: KeyGen, Scanner, CIDR Calc, Text/Folder Diff + CLI wrappers (FR-402/403/406/407)
        ├── highlighter.rs             # ANSI regex syntax highlighter + custom user rules (FR-107)
        ├── logger.rs                  # Sanitized ANSI-stripped session file logger (FR-108)
        └── manager.rs                 # Isolated per-tab tokio task registry & MultiExec fan-out (FR-101, FR-304, NFR-005)
```

---

## 7. Phased Delivery & CI/CD Matrix

1. **Phase 1 Plan:** `docs/superpowers/plans/2026-12-04-rustterm-phase1-mvp.md` (updated for DEK wrapping, `ssh_keys` table, `keyboard-interactive`, legacy Cisco profile, Jump Host chaining, and `(jump_chain_hash, host_port)` `known_hosts` scoping).
2. **Phase 2 Plan:** Auto-SFTP (`russh-sftp`), passive OSC 7 + opt-in Linux hook, transfer queue with cancel, quick remote editor, opt-in Remote Monitoring Bar (`FR-206`).
3. **Phase 3 Plan:** Serial RS232, Telnet, SSH Tunnels (`-L/-R/-D`), MultiExec fan-out, Macro `SEND/WAIT` engine.
4. **Phase 4 Plan:** Daemons (TFTP/HTTP/Syslog/FTP), KeyGen/Scanner/Diff + CLI tool wrappers (`mosh`, `tcpdump`, `iperf3`), X11 Bridge, in-tab RDP/VNC (`ironrdp`/`vnc-rs`) + external fallback, OS Package Manager + declarative extension packs, Customizer & encrypted profile bundles.

### CI/CD Matrix (GitHub Actions)
- `cargo test --workspace` + `npm run build` on `macos-latest`, `ubuntu-latest`, and `windows-latest` on every push.
- `tauri-apps/tauri-action` builds `.dmg`, `.msi`, and `.AppImage`/`.deb` on release tags.

---

## 8. Decisions Left to the Builder
- Internal `tokio` channel capacities and output batch flush intervals (within 8–16 ms frame budget for `NFR-001`).
- SQLite migration numbering and index tuning inside `store.rs`.
- Exact error message copy (must remain user-actionable and never expose raw secret buffers).
