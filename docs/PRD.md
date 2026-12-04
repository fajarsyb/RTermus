# Product Requirements Document (PRD): RustTerm

> **Status:** Approved Baseline (v1.2 — Cross-Platform Verified)
> **Date:** 2026-12-04
> **Reference Benchmark:** `https://mobaxterm.mobatek.net/features.html` (18/18 core capabilities mapped)
> **Architecture Spec:** `docs/superpowers/specs/2026-12-04-rustterm-cross-platform-design.md`
> **Document Role:** Single Source of Truth (SSOT) — Seluruh arsitektur, implementation plan, kode, dan pengujian **wajib** mengacu pada Requirement ID (`FR-xxx` / `NFR-xxx`) di dokumen ini.

---

## 1. Product Vision & Goals

**RustTerm** adalah aplikasi *all-in-one remote computing & network engineering toolbox* lintas platform (prioritas **macOS**, kompatibel **Linux & Windows**) yang terinspirasi dari **MobaXterm**, dibangun dengan **Rust** untuk performa tinggi, konsumsi memori rendah, dan keamanan kredensial yang ketat.

### Target Users
- **Network Engineers:** Mengelola router/switch (Cisco/MikroTik/Juniper) via SSH, Serial Console (RS232), Telnet, dan TFTP backup.
- **SysAdmins & Cloud/DevOps Engineers:** Mengelola banyak server Linux melalui SSH, SFTP drag-and-drop, SSH Tunnels, dan Multi-Execution.

### Product Principles
1. **PRD-Driven Traceability:** Tidak ada fitur di luar PRD yang masuk tanpa pembaruan PRD; setiap task implementasi wajib memetakan ke ID `FR-xxx`.
2. **Security by Default:** Tidak ada kredensial plaintext di disk; kunci privat & password dienkripsi dengan AES-256-GCM + Argon2id; verifikasi *host key* wajib diterapkan.
3. **Fast & Lightweight:** Backend murni Rust async (`tokio`) dengan antarmuka Tauri v2 yang responsif meski membuka puluhan tab sekaligus.

---

## 2. System Architecture & Tech Stack

| Layer | Technology | Responsibility |
| :--- | :--- | :--- |
| **Desktop Shell** | **Tauri v2** (Rust + WebView) | Window management, IPC commands/events, native OS menus, packaging |
| **Async Runtime** | **Rust + `tokio`** | Concurrent I/O untuk SSH, SFTP, PTY, Serial, Tunnels, dan Daemons |
| **SSH & SFTP Engine** | `russh` + `russh-sftp` | Pure Rust async SSHv2 client, channel multiplexing, SFTP subsystem |
| **Local Shell / PTY** | `portable-pty` | Cross-platform local shell (`zsh`, `bash`, `powershell`) |
| **Serial Console** | `tokio-serial` / `serialport` | RS232 / USB-to-Serial untuk console switch/router |
| **Vault & Storage** | `rusqlite` + `argon2` + `aes-gcm` + `zeroize` | Penyimpanan sesi terstruktur & enkripsi kredensial dengan Master Password |
| **Frontend UI** | **React + TypeScript + Vite** | Session tree sidebar, tabs, split panes, SFTP browser, tunnel manager |
| **Terminal Renderer** | **`xterm.js`** (+ Fit, WebLinks, Search addons) | Rendering VT100/ANSI cepat dengan syntax highlighting & copy/paste |

### High-Level Architecture
```text
┌───────────────────────────────────────────────────────────────────────┐
│                     Tauri v2 Frontend (React + TS)                    │
│  [Session Sidebar]  [Tabbed/Split xterm.js]  [SFTP Pane]  [Tunnels]   │
└───────────────────────────────┬───────────────────────────────────────┘
                                │ Tauri IPC (Commands + Event Streams)
┌───────────────────────────────▼───────────────────────────────────────┐
│                    Rust Core Backend (tokio runtime)                  │
│  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐ │
│  │ Session Vault│ │  SSH / SFTP  │ │  Local PTY   │ │ Serial/Tunnel│ │
│  │ (SQLite+AES) │ │ (russh/sftp) │ │(portable-pty)│ │ & Daemons    │ │
│  └──────────────┘ └──────────────┘ └──────────────┘ └──────────────┘ │
└───────────────────────────────────────────────────────────────────────┘
```

---

## 3. Functional Requirements (FR)

Setiap fitur dikelompokkan dalam **4 Fase Rilis** agar pengembangan berjalan inkremental dan selalu menghasilkan software yang dapat diuji pada akhir setiap fase.

### Phase 1 — Core Terminal, Encrypted Session Vault & SSH Client (MVP)

| ID | Feature | Requirement & Acceptance Criteria |
| :--- | :--- | :--- |
| **FR-101** | **Tabbed Terminal Workspace** | Pengguna dapat membuka banyak tab terminal secara bersamaan, mengganti nama tab, menutup tab, dan melihat indikator status koneksi (connecting, connected, disconnected). |
| **FR-102** | **Local Shell (PTY)** | Pengguna dapat membuka tab shell lokal OS (`zsh`/`bash` di macOS/Linux) dengan dukungan resize dinamis (`cols × rows`), warna 256/TrueColor, dan copy/paste. |
| **FR-103** | **Session Manager (CRUD & Folders)** | Pengguna dapat membuat, mengubah, menghapus, dan mengelompokkan sesi ke dalam folder bertingkat (misal `Network/Core`, `Cloud/Prod`) serta mencari sesi dengan *quick filter*. |
| **FR-104** | **Encrypted Credential Vault** | Kredensial (password, passphrase SSH key) dienkripsi menggunakan **AES-256-GCM** dengan kunci yang diturunkan dari **Master Password** menggunakan **Argon2id**. Data plaintext **tidak pernah** ditulis ke disk atau log. |
| **FR-105** | **SSHv2 Client (`russh`)** | Pengguna dapat terhubung ke server SSH menggunakan autentikasi **Password**, **Private Key (Ed25519/RSA)**, atau **SSH Agent**, dengan dukungan *keepalive* dan *terminal resize* (`window_change`). |
| **FR-106** | **Host Key Verification (TOFU)** | Pada koneksi pertama ke host baru, aplikasi menampilkan fingerprint SHA-256 host untuk disetujui pengguna lalu menyimpannya di `known_hosts` lokal; jika fingerprint berubah, koneksi diblokir dengan peringatan MITM. |
| **FR-107** | **Terminal Syntax Highlighting & Custom Rules** | Terminal mendukung pewarnaan otomatis untuk pola umum (IP address, keyword `ERROR`/`WARN`/`UP`/`DOWN`, output Cisco IOS & Linux log) meskipun server remote tidak mendukung warna, serta memungkinkan pengguna membuat **definisi aturan regex/warna kustom** sendiri. |
| **FR-108** | **Session Logging** | Pengguna dapat mengaktifkan pencatatan output terminal otomatis ke file teks (`~/.rustterm/logs/<session>_<timestamp>.log`). |
| **FR-109** | **SSH Gateway (Jump Host / Bastion)** | Pada sesi SSH, Telnet, RDP, atau VNC, pengguna dapat memilih satu atau lebih **SSH Gateway / Jump Host** agar koneksi dirutekan aman melewati server perantara di balik firewall sebelum mencapai target akhir. |

### Phase 2 — Integrated SFTP Sidepane & Remote File Management

| ID | Feature | Requirement & Acceptance Criteria |
| :--- | :--- | :--- |
| **FR-201** | **Auto-SFTP Sidepane** | Saat sesi SSH berhasil terhubung, aplikasi membuka channel SFTP pada koneksi SSH yang sama dan menampilkan pohon direktori remote di panel kiri. |
| **FR-202** | **Follow Terminal Folder** | Opsi toggle agar panel SFTP otomatis berpindah direktori mengikuti perubahan `cd` di terminal SSH (via OSC 7 / prompt hook). |
| **FR-203** | **File Transfer (Upload/Download)** | Mendukung upload & download file/folder via tombol atau *drag-and-drop* dengan progress bar, kecepatan transfer, dan tombol batal (*cancel*). |
| **FR-204** | **Remote File Operations** | Mendukung create folder, rename, delete (dengan konfirmasi), dan ubah permission (`chmod`) langsung dari panel SFTP. |
| **FR-205** | **Quick Remote Text Edit** | Klik kanan → *Edit* mengunduh file sementara ke direktori temp aman, membukanya di editor terintegrasi (atau editor pilihan), dan otomatis mengunggah ulang saat disimpan (*auto-upload on save*). |
| **FR-206** | **Remote Monitoring Bar** | Bar bawah menampilkan RTT latency secara pasif pada seluruh sesi, serta telemetri CPU, RAM, dan Network (`/proc`) secara **opt-in khusus sesi Linux** (non-aktif default pada router/switch). |

### Phase 3 — Network Engineer Essentials

| ID | Feature | Requirement & Acceptance Criteria |
| :--- | :--- | :--- |
| **FR-301** | **Serial Console (RS232 / USB-Serial)** | Mendeteksi port serial aktif (`/dev/tty.*`, `COMx`), mengatur Baud Rate (`9600`, `115200`, dll.), Data Bits, Parity, Stop Bits, dan Flow Control untuk akses console switch/router. |
| **FR-302** | **Telnet Client** | Koneksi TCP raw/Telnet (port 23 atau custom) dengan peringatan visual bahwa protokol tidak terenkripsi. |
| **FR-303** | **SSH Tunnel Manager** | Antarmuka visual untuk membuat, memulai, menghentikan, dan memantau status **Local (`-L`)**, **Remote (`-R`)**, dan **Dynamic SOCKS5 (`-D`)** port forwarding. |
| **FR-304** | **Multi-Execution Mode** | Pengguna dapat memilih beberapa tab terminal aktif dan mengirim input ketikan secara bersamaan ke seluruh tab yang dipilih, dengan indikator banner warna jelas agar tidak salah kirim perintah. |
| **FR-305** | **Macros & Command Snippets** | Pengguna dapat menyimpan potongan perintah (*snippets* — misal Cisco `show` commands) dan merekam/memutar ulang *macro* berurutan pada sesi aktif. |
| **FR-306** | **Split Pane Layout** | Mendukung tampilan split horizontal, vertikal, dan grid 2×2 dalam satu jendela. |

### Phase 4 — Built-in Daemons & Advanced Protocols

| ID | Feature | Requirement & Acceptance Criteria |
| :--- | :--- | :--- |
| **FR-401** | **Built-in Network Servers (Daemons)** | Daemon bawaan tanpa instalasi eksternal: **TFTP (`UDP :69`)**, **HTTP (`TCP :8080`)**, **Syslog Receiver (`UDP :514`)**, **FTP/SFTP (`TCP :2121`)**, dan **SSH/Telnet local daemon** dengan pengaturan root folder, tombol Start/Stop, dan stream log real-time. |
| **FR-402** | **SSH Key Generator (MobaKeyGen)** | Membuat pasangan kunci SSH (**Ed25519** default, atau **RSA 4096**) dengan passphrase opsional, ekspor format OpenSSH/PEM, serta tombol salin public key. |
| **FR-403** | **Network & Port Scanner** | Pemindai subnet (ping sweep & TCP port scan) dengan latensi RTT dan tombol sekali klik `+ Save to Sessions`. |
| **FR-404** | **X11 Server & Enhanced X Extensions** | Mengaktifkan **X11 Forwarding** otomatis tanpa perlu set `DISPLAY` manual (terintegrasi dengan XQuartz di macOS / X.org di Linux), mendukung ekstensi modern (**OpenGL, Composite, RandR**) dan protokol **XDMCP**. |
| **FR-405** | **Multi-Protocol Remote Desktop & Legacy Sessions** | Dukungan lengkap sesi **RDP (Windows Remote Desktop)**, **VNC**, **XDMCP (Remote Unix Desktop)**, **FTP / SFTP standalone**, **Mosh**, dan **Rlogin/Rsh** terintegrasi di Session Manager dan dapat melewati SSH Gateway (`FR-109`). |
| **FR-406** | **Embedded Text Diff & Folder Diff** | Alat perbandingan visual berdampingan untuk teks/konfigurasi (*Text Diff*, misal membandingkan `running-config` vs `startup-config`) dan perbandingan isi direktori (*Folder Diff*). |
| **FR-407** | **Sysadmin & Network Utilities** | Utilitas jaringan tertanam: **CIDR/VLSM Subnet Calculator**, **Open Ports Viewer**, **Packet Capture / TCPCapture wrapper**, serta **Ping / Traceroute / Bandwidth (`iperf`)** visual. |
| **FR-408** | **Package & Plugin Manager** | Pengelola paket/ekstensi bawaan (setara *MobApt / Plugins*) untuk menginstal utilitas CLI tambahan (`mtr`, `nmap`, `jq`, `ansible`, `iperf3`, dll.) serta plugin komunitas langsung dari antarmuka RustTerm. |
| **FR-409** | **Workspace Customizer & Portable Profiles** | Fitur kustomisasi setara *MobaXterm Customizer*: ekspor/impor bundel konfigurasi tim (default settings, tema, startup banner, daftar snippet & sesi terenkripsi) untuk distribusi portabel atau standar tim. |

---

## 4. Non-Functional Requirements (NFR)

| ID | Category | Requirement |
| :--- | :--- | :--- |
| **NFR-001** | **Performance** | Cold start aplikasi < 1.5 detik; konsumsi RAM idle **Rust core backend** < 120 MB RSS; rendering output terminal lancar pada 60 fps saat menerima burst output besar (`cat` / `show tech-support`). |
| **NFR-002** | **Security — Zero Plaintext** | Password, private key, dan master key tidak pernah disimpan plaintext di disk dan dibersihkan dari memori menggunakan `zeroize` setelah selesai dipakai. |
| **NFR-003** | **Security — Vault Lock** | Vault terkunci otomatis saat aplikasi ditutup atau setelah *idle timeout* yang dapat dikonfigurasi (default 15 menit). |
| **NFR-004** | **Cross-Platform** | Kode Rust core bebas ketergantungan OS tertentu (kecuali adapter PTY/Serial yang diabstraksikan); target utama macOS (Apple Silicon & Intel), kompatibel Linux & Windows. |
| **NFR-005** | **Reliability** | Kegagalan/putusnya satu sesi SSH/Serial tidak boleh membuat tab lain atau aplikasi crash; setiap sesi berjalan di `tokio::spawn` task terisolasi dengan cleanup resource otomatis saat ditutup. |
| **NFR-006** | **Testability** | Seluruh logika bisnis core (Crypto/Vault, Session Store, Host Key Verifier, Tunnel Config, Syntax Highlighter) memiliki unit/integration test otomatis (`cargo test`) tanpa memerlukan GUI. |
| **NFR-007** | **Import / Export** | Sesi (struktur folder & host) dapat diekspor/diimpor dalam format JSON terenkripsi untuk backup/migrasi antar perangkat. |

---

## 5. Data Model (Core Entities)

```text
Folder {
  id: UUID,
  parent_id: Option<UUID>,
  name: String,
  sort_order: i32
}

Session {
  id: UUID,
  folder_id: Option<UUID>,
  name: String,
  protocol: Enum(LocalShell | Ssh | Serial | Telnet | Rlogin | Mosh | Ftp | Sftp | Rdp | Vnc | Xdmcp),
  host: Option<String>,
  port: Option<u16>,
  username: Option<String>,
  jump_host_id: Option<UUID>,          // SSH Gateway / ProxyJump (FR-109)
  auth_type: Enum(None | Password | PrivateKey | Agent),
  encrypted_secret: Option<Vec<u8>>,   // AES-256-GCM ciphertext + nonce
  options_json: String,                // syntax highlighting, keepalive, baud rate, etc.
  created_at: DateTime,
  updated_at: DateTime
}

KnownHost {
  jump_chain_hash: String,             // "" for direct; SHA-256 of jump host chain (FR-106 + FR-109)
  host_port: String,                   // e.g. "192.168.1.1:22"
  key_type: String,                    // e.g. "ssh-ed25519"
  fingerprint_sha256: String,
  trusted_at: DateTime
}

EncryptedSshKey {
  id: UUID,
  name: String,
  encrypted_pem: Vec<u8>,              // AES-256-GCM encrypted private key material (optional import)
  encrypted_passphrase: Option<Vec<u8>>,
  public_key: String
}
```

---

## 6. Governance & PRD Compliance Checklist

Setiap kali kita menyusun plan atau mengeksekusi kode, wajib memverifikasi aturan berikut:
1. **Requirement Mapping:** Setiap task di implementation plan wajib mencantumkan ID PRD (`FR-xxx` / `NFR-xxx`).
2. **No Undocumented Scope Creep:** Jika muncul ide fitur baru di tengah jalan, perbarui `docs/PRD.md` terlebih dahulu sebelum menulis kode.
3. **Acceptance Gate:** Sebuah fitur baru dinyatakan *selesai* jika unit/integration test lulus (`cargo test`) dan seluruh kriteria penerimaan pada tabel FR/NFR terpenuhi.
