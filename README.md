# Panduan Menjalankan RTermus di macOS, Windows, dan Linux

Dokumen ini menjelaskan langkah lengkap instalasi prasyarat, menjalankan aplikasi desktop **RTermus**, membangun installer (*release bundle*), menjalankan uji otomatis, serta *troubleshooting* untuk **macOS**, **Windows**, dan **Linux**.

---

## Ringkasan Prasyarat Umum

Untuk menjalankan atau mem-build RTermus dari source code di semua OS, Anda membutuhkan:

- **Git**
- **Node.js 20+ / 22 LTS** (beserta `npm`)
- **Rust toolchain (`stable`)** via [rustup.rs](https://rustup.rs/)

> **Catatan:** Embedded **RDP** (`ironrdp` + `rustls/ring`) dan **VNC** (`vnc-rs`) di RTermus adalah *pure-Rust* — **tidak** memerlukan instalasi CMake, NASM, OpenSSL sistem (untuk RDP), ataupun aplikasi RDP/VNC eksternal.

---

## 1. macOS (Apple Silicon & Intel)

### 1.1 Instalasi Prasyarat

```bash
# 1. Xcode Command Line Tools (compiler & linker macOS)
xcode-select --install

# 2. Instal Node.js 22 LTS & Rust (jika belum terpasang)
brew install node@22
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### 1.2 Clone & Jalankan Aplikasi Desktop

```bash
git clone https://github.com/fajarsyb/rustterm.git
cd rustterm

# Instal dependensi frontend
npm install

# Jalankan aplikasi desktop (mode debug — build cepat)
npm run desktop

# Atau jalankan versi optimal (mode release — performa penuh)
npm run desktop:release
```

### 1.3 Membuat Aplikasi `.app` & Installer `.dmg` (Opsional)

```bash
cargo install tauri-cli --version "^2"
cargo tauri build
```

Hasil bundle akan tersedia di:
- `target/release/bundle/macos/RTermus.app`
- `target/release/bundle/dmg/RTermus_0.1.0_*.dmg`

### 1.4 Lokasi Data & Catatan Khusus macOS

- **Database Vault & Log:** `~/Library/Application Support/io.rustterm.RustTerm/rustterm.db` dan `~/Library/Application Support/io.rustterm.RustTerm/logs/`
- **RDP & VNC:** Langsung berjalan di dalam tab RTermus (*Connect Inside Tab*). Jika ingin opsi **External Client**, Anda bisa memasang *Windows App* (App Store) atau `brew install freerdp`.
- **XDMCP / X11 (opsional):** Pasang [XQuartz](https://www.xquartz.org/) (`brew install --cask xquartz`) lalu logout & login ulang agar `DISPLAY` aktif.
- **Serial RS232:** Port USB-Serial otomatis terdeteksi di `/dev/cu.usbserial-*` atau `/dev/cu.usbmodem*`.

---

## 2. Windows (Windows 10 & Windows 11)

### 2.1 Instalasi Prasyarat

Buka **PowerShell** lalu pasang komponen berikut:

```powershell
# 1. Visual Studio Build Tools 2022 (wajib untuk linker MSVC & Windows SDK)
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

# 2. Node.js LTS & Git
winget install OpenJS.NodeJS.LTS
winget install Git.Git

# 3. Rust toolchain (MSVC)
winget install Rustlang.Rustup
```

> **WebView2 Runtime:** Windows 11 sudah menyertakan WebView2 secara bawaan. Untuk Windows 10 lama, pasang [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) jika belum tersedia.
>
> Setelah instalasi selesai, **tutup lalu buka kembali PowerShell** agar `PATH` (`cargo`, `node`, `npm`, `git`) terbaca.

### 2.2 Clone & Jalankan Aplikasi Desktop

```powershell
git clone https://github.com/fajarsyb/rustterm.git
cd rustterm

# Instal dependensi frontend
npm install

# Jalankan aplikasi desktop (mode debug)
npm run desktop

# Atau jalankan versi optimal (mode release)
npm run desktop:release
```

### 2.3 Membuat Installer `.msi` & `.exe` (Opsional)

```powershell
cargo install tauri-cli --version "^2"
cargo tauri build
```

Hasil installer akan tersedia di:
- `target\release\bundle\msi\RTermus_0.1.0_x64_en-US.msi`
- `target\release\bundle\nsis\RTermus_0.1.0_x64-setup.exe`

### 2.4 Lokasi Data & Catatan Khusus Windows

- **Database Vault & Log:** `%APPDATA%\rustterm\RustTerm\data\rustterm.db` dan `%APPDATA%\rustterm\RustTerm\data\logs\`
- **Local Terminal:** Menggunakan native **Windows ConPTY** (`cmd.exe` / PowerShell).
- **RDP & VNC:** Langsung berjalan di dalam tab RTermus. Tombol **External Client** untuk RDP memakai `mstsc.exe` bawaan Windows.
- **XDMCP / X11 (opsional):** Pasang X Server lokal seperti **VcXsrv** atau **Xming**.
- **Serial RS232:** Menggunakan port standar Windows (`COM1`, `COM3`, dst.).

---

## 3. Linux (Ubuntu / Debian, Fedora, Arch)

### 3.1 Instalasi Dependensi Sistem (Tauri v2 WebKitGTK + Serial)

#### Ubuntu / Debian (22.04 / 24.04+)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential curl git pkg-config libssl-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev \
  librsvg2-dev patchelf libudev-dev libxdo-dev
```

#### Fedora / RHEL

```bash
sudo dnf groupinstall -y "Development Tools"
sudo dnf install -y \
  curl git pkg-config openssl-devel webkit2gtk4.1-devel \
  libappindicator-gtk3-devel librsvg2-devel systemd-devel libxdo-dev
```

#### Arch Linux

```bash
sudo pacman -S --needed \
  base-devel curl git pkgconf openssl webkit2gtk-4.1 \
  appmenu-gtk-module libappindicator-gtk3 librsvg xdotool
```

#### Pasang Node.js 22 & Rust (jika belum ada)

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### 3.2 Clone & Jalankan Aplikasi Desktop

```bash
git clone https://github.com/fajarsyb/rustterm.git
cd rustterm

# Instal dependensi frontend
npm install

# Jalankan aplikasi desktop (mode debug)
npm run desktop

# Atau jalankan versi optimal (mode release)
npm run desktop:release
```

### 3.3 Membuat Paket `.AppImage`, `.deb`, dan `.rpm` (Opsional)

```bash
cargo install tauri-cli --version "^2"
cargo tauri build
```

Hasil paket akan tersedia di `target/release/bundle/` (`appimage/`, `deb/`, `rpm/`).

### 3.4 Lokasi Data & Catatan Khusus Linux

- **Database Vault & Log:** `~/.local/share/rustterm/rustterm.db` dan `~/.local/share/rustterm/logs/`
- **Izin Serial Port (`/dev/ttyUSB0`, `/dev/ttyACM0`):** Tambahkan user Anda ke grup `dialout` (Ubuntu/Debian/Fedora) atau `uucp` (Arch), lalu logout & login ulang:
  ```bash
  sudo usermod -aG dialout "$USER"
  ```
- **XDMCP / External Client (opsional):** Pasang `xserver-xephyr` (XDMCP), `freerdp2-x11` / `freerdp3-x11` (External RDP), atau `xtigervncviewer` (External VNC).
- **NVIDIA + Wayland (jika jendela WebKitGTK blank/hitam):** Jalankan dengan:
  ```bash
  WEBKIT_DISABLE_DMABUF_RENDERER=1 npm run desktop
  ```

---

## 4. Matriks Dukungan Fitur per OS

| Fitur / Protokol | macOS | Windows | Linux | Keterangan |
| :--- | :---: | :---: | :---: | :--- |
| **Local Terminal (PTY / ConPTY)** | Ya | Ya | Ya | Native `portable-pty` |
| **SSHv2 & Jump Host (Multi-Hop)** | Ya | Ya | Ya | Pure-Rust `russh` + TOFU `known_hosts` |
| **SFTP & FTP Client** | Ya | Ya | Ya | Browser file tab penuh + editor teks remote |
| **Telnet (RFC 854) & RSH (RFC 1282)** | Ya | Ya | Ya | Pure-Rust async TCP |
| **Serial RS232** | Ya | Ya | Ya | `/dev/cu.*`, `COM*`, `/dev/ttyUSB*` |
| **Embedded RDP Viewer (TLS/CredSSP)** | Ya | Ya | Ya | Pure-Rust `ironrdp` + TOFU + Toolbar + Clipboard Hub |
| **Embedded VNC Viewer (RFB/ZRLE)** | Ya | Ya | Ya | Pure-Rust `vnc-rs` + Toolbar + Clipboard Hub |
| **Copy-Paste Antar Remote** | Ya | Ya | Ya | Auto-sync CLIPRDR / CutText antar tab RDP & VNC |
| **XDMCP (UDP/177)** | Opsional | Opsional | Ya | Memerlukan X Server lokal (`XQuartz` / `VcXsrv` / `Xephyr`) |
| **Built-in Servers (TFTP/HTTP/Syslog/FTP)** | Ya | Ya | Ya | Berjalan lokal di background tab *Servers* |
| **SSH Port Forwarding (`-L`/`-R`/`-D`)** | Ya | Ya | Ya | SOCKS5 & local/remote forward |
| **Encrypted Vault (Argon2id + AES-256-GCM)** | Ya | Ya | Ya | Data & kredensial disimpan lokal, tidak pernah dikirim ke cloud |

---

## 5. Menjalankan Pengujian & Diagnostik

```bash
# Typecheck frontend + production bundle
npm run build

# Seluruh unit & integration test workspace (core + Tauri commands)
cargo test --workspace

# Strict Clippy lint gate (identik dengan GitHub Actions CI)
cargo clippy --workspace --all-targets -- -D warnings

# Suite uji otomatis lengkap (macOS / Linux)
./scripts/test-features.sh

# Uji socket loopback TCP/UDP nyata (FTP, RDP, VNC, XDMCP, Telnet, RSH, HTTP, Syslog)
LIVE_SOCKET_TESTS=1 cargo run -p rustterm-core --example feature_smoke
```

### Diagnostik Live Server (via Environment Variable)

Jangan pernah menuliskan IP atau password ke dalam kode. Gunakan environment variable langsung di terminal lokal Anda:

```bash
# Diagnostik RDP live (X.224 -> TLS TOFU -> CredSSP/NLA -> Frame)
RDP_HOST=<ip-server> RDP_PORT=3389 RDP_USER=<user> RDP_PASS='<password>' \
  cargo run -p rustterm-core --example rdp_probe

# Diagnostik SSH live
SSH_HOST=<ip-server> SSH_PORT=22 SSH_USER=<user> SSH_PASS='<password>' \
  cargo run -p rustterm-core --example ssh_probe
```

---

## 6. Troubleshooting Umum

- **macOS Gatekeeper saat membuka `.app` / `.dmg` hasil build lokal di Mac lain:**
  Buka *System Settings → Privacy & Security*, lalu klik **Open Anyway** (atau klik kanan pada `RTermus.app` → **Open**).
- **Windows SmartScreen saat menjalankan `.exe` / `.msi` tanpa sertifikat Code Signing:**
  Klik **More info** lalu pilih **Run anyway**.
- **RDP menampilkan prompt verifikasi sertifikat TLS pada koneksi pertama:**
  Itu adalah proteksi **TOFU** (*Trust On First Use*). Cocokkan fingerprint SHA-256 server lalu klik **Trust Certificate & Connect**; koneksi berikutnya ke host tersebut tidak akan meminta konfirmasi lagi kecuali sertifikat server berubah.
- **Browser Preview (`npm run dev`) tidak bisa menjalankan SSH/RDP/Serial nyata:**
  `npm run dev` hanya menjalankan tampilan Vite di browser biasa. Untuk menjalankan koneksi SSH/SFTP/FTP/RDP/VNC/Serial/PTY asli, gunakan **`npm run desktop`** atau **`npm run desktop:release`**.

---

## 7. Lisensi

Proyek ini dirilis di bawah **MIT License** — lihat [LICENSE](LICENSE) untuk detail lengkap.
