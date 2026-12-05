//! X11 Forwarding Bridge, RDP / VNC / XDMCP Protocol Probes & Safe Launchers,
//! and safe OS CLI wrapper builders for Mosh (FR-404, FR-405, FR-407).

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::platform::{current_os, set_private_dir_perms, set_private_file_perms, HostOs};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RemoteDesktopError {
    #[error("invalid {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },
    #[error("probe failed: {0}")]
    ProbeFailed(String),
    #[error("client launch failed: {0}")]
    LaunchFailed(String),
}

fn validate_safe_token(
    field: &'static str,
    value: &str,
    allow_colon_ipv6: bool,
) -> Result<(), RemoteDesktopError> {
    if value.is_empty() {
        return Err(RemoteDesktopError::InvalidInput {
            field,
            reason: "must not be empty".into(),
        });
    }
    if value.starts_with('-') {
        return Err(RemoteDesktopError::InvalidInput {
            field,
            reason: "must not start with '-' (flag injection blocked)".into(),
        });
    }
    for ch in value.chars() {
        if ch.is_control() || ch.is_whitespace() {
            return Err(RemoteDesktopError::InvalidInput {
                field,
                reason: "must not contain whitespace or control characters".into(),
            });
        }
        let forbidden = matches!(
            ch,
            '&' | '?' | '/' | '@' | '\\' | '=' | ';' | '|' | '`' | '$' | '\'' | '"' | '#'
        );
        if forbidden || (!allow_colon_ipv6 && ch == ':') {
            return Err(RemoteDesktopError::InvalidInput {
                field,
                reason: format!("contains forbidden character '{ch}'"),
            });
        }
    }
    Ok(())
}

fn validate_resolution(res: &str) -> Result<(u16, u16), RemoteDesktopError> {
    let parts: Vec<&str> = res.split('x').collect();
    if parts.len() != 2 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "resolution",
            reason: "expected WxH (e.g. 1280x800)".into(),
        });
    }
    let w = parts[0].parse::<u16>().map_err(|_| RemoteDesktopError::InvalidInput {
        field: "resolution",
        reason: "invalid width".into(),
    })?;
    let h = parts[1].parse::<u16>().map_err(|_| RemoteDesktopError::InvalidInput {
        field: "resolution",
        reason: "invalid height".into(),
    })?;
    if w < 320 || h < 200 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "resolution",
            reason: "minimum resolution is 320x200".into(),
        });
    }
    Ok((w, h))
}

fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct X11Environment {
    pub available: bool,
    pub display: Option<String>,
    pub provider_hint: String,
    pub extensions: Vec<String>,
}

/// Detects the local X11 display server across macOS (XQuartz), Linux (X.org/XWayland), and Windows (WSLg/VcXsrv).
pub fn detect_local_x11() -> X11Environment {
    let display = std::env::var("DISPLAY")
        .ok()
        .filter(|d| !d.trim().is_empty());
    let (available, hint) = match current_os() {
        HostOs::MacOs => {
            let xquartz_installed = Path::new("/Applications/Utilities/XQuartz.app").exists()
                || Path::new("/opt/X11/bin/Xquartz").exists();
            (
                display.is_some() || xquartz_installed,
                if xquartz_installed {
                    "XQuartz detected (/opt/X11)".into()
                } else {
                    "Install XQuartz (brew install --cask xquartz) for X11 & XDMCP sessions".into()
                },
            )
        }
        HostOs::Linux => (display.is_some(), "Local X.org / XWayland display".into()),
        HostOs::Windows => (
            display.is_some(),
            "Use WSLg or VcXsrv for X11 & XDMCP sessions".into(),
        ),
        HostOs::Other => (display.is_some(), "X11".into()),
    };

    X11Environment {
        available,
        display,
        provider_hint: hint,
        extensions: vec![
            "OpenGL".into(),
            "Composite".into(),
            "RandR".into(),
            "XDMCP".into(),
        ],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl ExternalCommandSpec {
    pub fn display_preview(&self) -> String {
        if self.args.is_empty() {
            self.program.clone()
        } else {
            format!("{} {}", self.program, self.args.join(" "))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteProbeResult {
    pub protocol: String,
    pub reachable: bool,
    pub rtt_ms: u64,
    pub summary: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteClientStatus {
    pub protocol: String,
    pub installed: bool,
    pub client_name: String,
    pub install_hint: String,
}

fn find_in_paths(candidates: &[&str]) -> Option<String> {
    for &c in candidates {
        if c.contains('/') || c.contains('\\') {
            if Path::new(c).exists() {
                return Some(c.to_string());
            }
        } else if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let full = dir.join(c);
                if full.is_file() {
                    return Some(full.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

/// Detects whether a native OS client is installed for RDP, VNC, or XDMCP.
pub fn detect_remote_client(protocol: &str) -> RemoteClientStatus {
    match protocol.to_lowercase().as_str() {
        "rdp" => match current_os() {
            HostOs::Windows => RemoteClientStatus {
                protocol: "RDP".into(),
                installed: true,
                client_name: "Windows Remote Desktop (mstsc.exe)".into(),
                install_hint: String::new(),
            },
            HostOs::MacOs => {
                if Path::new("/Applications/Windows App.app").exists() {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: true,
                        client_name: "Windows App.app".into(),
                        install_hint: String::new(),
                    }
                } else if Path::new("/Applications/Microsoft Remote Desktop.app").exists() {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: true,
                        client_name: "Microsoft Remote Desktop.app".into(),
                        install_hint: String::new(),
                    }
                } else if let Some(bin) = find_in_paths(&[
                    "/opt/homebrew/bin/sdl-freerdp3",
                    "/opt/homebrew/bin/sdl-freerdp",
                    "/opt/homebrew/bin/xfreerdp3",
                    "/opt/homebrew/bin/xfreerdp",
                    "/usr/local/bin/sdl-freerdp3",
                    "/usr/local/bin/sdl-freerdp",
                    "/usr/local/bin/xfreerdp3",
                    "/usr/local/bin/xfreerdp",
                    "sdl-freerdp3",
                    "sdl-freerdp",
                    "xfreerdp3",
                    "xfreerdp",
                ]) {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: true,
                        client_name: bin,
                        install_hint: String::new(),
                    }
                } else {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: false,
                        client_name: "Not installed".into(),
                        install_hint: "brew install --cask windows-app".into(),
                    }
                }
            }
            _ => {
                if let Some(bin) = find_in_paths(&["xfreerdp3", "xfreerdp", "sdl-freerdp3", "sdl-freerdp"]) {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: true,
                        client_name: bin,
                        install_hint: String::new(),
                    }
                } else {
                    RemoteClientStatus {
                        protocol: "RDP".into(),
                        installed: false,
                        client_name: "Not installed".into(),
                        install_hint: "sudo apt install freerdp2-x11".into(),
                    }
                }
            }
        },
        "vnc" => match current_os() {
            HostOs::MacOs => {
                let name = if Path::new("/System/Library/CoreServices/Applications/Screen Sharing.app").exists() {
                    "macOS Screen Sharing"
                } else if Path::new("/Applications/minimalVNC.app").exists() {
                    "minimalVNC.app"
                } else {
                    "macOS vnc:// handler"
                };
                RemoteClientStatus {
                    protocol: "VNC".into(),
                    installed: true,
                    client_name: name.into(),
                    install_hint: String::new(),
                }
            }
            HostOs::Windows => {
                if let Some(bin) = find_in_paths(&["vncviewer.exe", "vncviewer"]) {
                    RemoteClientStatus {
                        protocol: "VNC".into(),
                        installed: true,
                        client_name: bin,
                        install_hint: String::new(),
                    }
                } else {
                    RemoteClientStatus {
                        protocol: "VNC".into(),
                        installed: false,
                        client_name: "Not installed".into(),
                        install_hint: "winget install TigerVNC.TigerVNC".into(),
                    }
                }
            }
            _ => {
                if let Some(bin) = find_in_paths(&["vncviewer", "xtigervncviewer"]) {
                    RemoteClientStatus {
                        protocol: "VNC".into(),
                        installed: true,
                        client_name: bin,
                        install_hint: String::new(),
                    }
                } else {
                    RemoteClientStatus {
                        protocol: "VNC".into(),
                        installed: false,
                        client_name: "Not installed".into(),
                        install_hint: "sudo apt install tigervnc-viewer".into(),
                    }
                }
            }
        },
        "xdmcp" => {
            let x11 = detect_local_x11();
            let has_bin = match current_os() {
                HostOs::MacOs => find_in_paths(&["/opt/X11/bin/Xephyr", "/opt/X11/bin/Xquartz", "Xephyr"]).is_some(),
                HostOs::Windows => find_in_paths(&["vcxsrv.exe"]).is_some(),
                _ => find_in_paths(&["Xephyr", "Xnest"]).is_some(),
            };
            RemoteClientStatus {
                protocol: "XDMCP".into(),
                installed: has_bin || x11.available,
                client_name: if has_bin || x11.available {
                    x11.provider_hint.clone()
                } else {
                    "Not installed".into()
                },
                install_hint: match current_os() {
                    HostOs::MacOs => "brew install --cask xquartz".into(),
                    HostOs::Windows => "winget install marha.VcXsrv".into(),
                    _ => "sudo apt install xserver-xephyr".into(),
                },
            }
        }
        other => RemoteClientStatus {
            protocol: other.to_uppercase(),
            installed: false,
            client_name: "Unsupported".into(),
            install_hint: String::new(),
        },
    }
}

/// Generates a strictly validated Microsoft `.rdp` connection file (zero passwords on disk).
pub fn generate_rdp_file_content(opts: &RdpLaunchOptions) -> Result<String, RemoteDesktopError> {
    validate_safe_token("host", &opts.host, true)?;
    if opts.port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }
    let clean_user = opts.username.as_deref().filter(|u| !u.is_empty());
    if let Some(u) = clean_user {
        validate_safe_token("username", u, false)?;
    }
    let clean_domain = opts.domain.as_deref().filter(|d| !d.is_empty());
    if let Some(d) = clean_domain {
        validate_safe_token("domain", d, false)?;
    }
    let parsed_res = match opts
        .resolution
        .as_deref()
        .filter(|r| !r.is_empty() && *r != "dynamic")
    {
        Some(r) => Some(validate_resolution(r)?),
        None => None,
    };

    let mut lines = vec![
        format!("full address:s:{}:{}", opts.host, opts.port),
        "prompt for credentials:i:1".to_string(),
        "administrative session:i:0".to_string(),
    ];
    match (clean_domain, clean_user) {
        (Some(d), Some(u)) => lines.push(format!("username:s:{d}\\{u}")),
        (None, Some(u)) => lines.push(format!("username:s:{u}")),
        _ => {}
    }
    if opts.fullscreen {
        lines.push("screen mode id:i:2".to_string());
    } else if let Some((w, h)) = parsed_res {
        lines.push("screen mode id:i:1".to_string());
        lines.push(format!("desktopwidth:i:{w}"));
        lines.push(format!("desktopheight:i:{h}"));
    } else {
        lines.push("screen mode id:i:1".to_string());
        lines.push("dynamic resolution:i:1".to_string());
    }
    Ok(lines.join("\r\n") + "\r\n")
}

/// Writes a temporary `.rdp` file inside a private (`0700`) directory using a CSPRNG filename
/// and `0600` owner-only permissions for OS-native RDP launchers (`Windows App`, `mstsc.exe`).
pub fn write_temp_rdp_file(opts: &RdpLaunchOptions) -> Result<std::path::PathBuf, RemoteDesktopError> {
    let content = generate_rdp_file_content(opts)?;
    let rdp_dir = std::env::temp_dir().join("rtermus-rdp");
    std::fs::create_dir_all(&rdp_dir).map_err(|e| {
        RemoteDesktopError::LaunchFailed(format!("failed creating private .rdp directory: {e}"))
    })?;
    let _ = set_private_dir_perms(&rdp_dir);

    // Best-effort cleanup of stale .rdp profiles older than 5 minutes
    if let Ok(entries) = std::fs::read_dir(&rdp_dir) {
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rdp") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(modified) = meta.modified() {
                        if now.duration_since(modified).unwrap_or_default() > Duration::from_secs(300)
                        {
                            let _ = std::fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }

    let mut rand_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut hex = String::with_capacity(32);
    for b in rand_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    let path = rdp_dir.join(format!("rtermus-{hex}.rdp"));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let mut file = open_opts.open(&path).map_err(|e| {
        RemoteDesktopError::LaunchFailed(format!("failed creating .rdp profile: {e}"))
    })?;
    file.write_all(content.as_bytes()).map_err(|e| {
        RemoteDesktopError::LaunchFailed(format!("failed writing .rdp profile: {e}"))
    })?;
    let _ = set_private_file_perms(&path);
    Ok(path)
}

// =========================================================================
// 1. RDP (TCP 3389): X.224 Connection Request Probe & Safe Launcher
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdpLaunchOptions {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub domain: Option<String>,
    pub resolution: Option<String>,
    pub fullscreen: bool,
}

/// Builds a strictly validated, injection-free OS command to open an external RDP client (FR-405).
pub fn build_external_rdp_command(
    host: &str,
    port: u16,
    username: Option<&str>,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    build_rdp_command_with_options(&RdpLaunchOptions {
        host: host.to_string(),
        port,
        username: username.map(str::to_string),
        domain: None,
        resolution: None,
        fullscreen: false,
    })
}

pub fn build_rdp_command_with_options(
    opts: &RdpLaunchOptions,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    validate_safe_token("host", &opts.host, true)?;
    if opts.port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }
    let clean_user = opts.username.as_deref().filter(|u| !u.is_empty());
    if let Some(u) = clean_user {
        validate_safe_token("username", u, false)?;
    }
    let clean_domain = opts.domain.as_deref().filter(|d| !d.is_empty());
    if let Some(d) = clean_domain {
        validate_safe_token("domain", d, false)?;
    }
    let parsed_res = match opts.resolution.as_deref().filter(|r| !r.is_empty() && *r != "dynamic") {
        Some(r) => Some(validate_resolution(r)?),
        None => None,
    };

    let full_user = match (clean_domain, clean_user) {
        (Some(d), Some(u)) => Some(format!("{d}\\{u}")),
        (None, Some(u)) => Some(u.to_string()),
        _ => None,
    };

    Ok(match current_os() {
        HostOs::Windows => {
            let mut args = vec![format!("/v:{}:{}", opts.host, opts.port)];
            if opts.fullscreen {
                args.push("/f".into());
            } else if let Some((w, h)) = parsed_res {
                args.push(format!("/w:{w}"));
                args.push(format!("/h:{h}"));
            }
            ExternalCommandSpec {
                program: "mstsc.exe".into(),
                args,
            }
        }
        HostOs::MacOs => {
            // 1. Prefer Microsoft Windows App / Microsoft Remote Desktop via standard .rdp file
            // (macOS `open` rejects `rdp://full%20address=s:...` as an invalid RFC 3986 URL!)
            let mac_app = if Path::new("/Applications/Windows App.app").exists() {
                Some("Windows App")
            } else if Path::new("/Applications/Microsoft Remote Desktop.app").exists() {
                Some("Microsoft Remote Desktop")
            } else {
                None
            };

            if let Some(app_name) = mac_app {
                let safe_host: String = opts
                    .host
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
                    .collect();
                let rdp_path = std::env::temp_dir()
                    .join(format!("rustterm-{safe_host}-{}.rdp", opts.port))
                    .to_string_lossy()
                    .into_owned();
                return Ok(ExternalCommandSpec {
                    program: "open".into(),
                    args: vec!["-a".into(), app_name.into(), "--".into(), rdp_path],
                });
            }

            // 2. Fallback to Homebrew FreeRDP (v3 or v2) if installed
            if let Some(bin) = find_in_paths(&[
                "/opt/homebrew/bin/sdl-freerdp3",
                "/opt/homebrew/bin/sdl-freerdp",
                "/opt/homebrew/bin/xfreerdp3",
                "/opt/homebrew/bin/xfreerdp",
                "/usr/local/bin/sdl-freerdp3",
                "/usr/local/bin/sdl-freerdp",
                "/usr/local/bin/xfreerdp3",
                "/usr/local/bin/xfreerdp",
                "sdl-freerdp3",
                "sdl-freerdp",
                "xfreerdp3",
                "xfreerdp",
            ]) {
                let mut args = vec![format!("/v:{}:{}", opts.host, opts.port)];
                if let Some(u) = clean_user {
                    args.push(format!("/u:{u}"));
                }
                if let Some(d) = clean_domain {
                    args.push(format!("/d:{d}"));
                }
                if opts.fullscreen {
                    args.push("/f".into());
                } else if let Some((w, h)) = parsed_res {
                    args.push(format!("/size:{w}x{h}"));
                } else {
                    args.push("/dynamic-resolution".into());
                }
                return Ok(ExternalCommandSpec { program: bin, args });
            }

            // 3. No macOS RDP client installed yet: return a valid `.rdp` preview path so dry_run works,
            // while actual launch reports the exact install command cleanly.
            let _ = full_user;
            let safe_host: String = opts
                .host
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
                .collect();
            let rdp_path = std::env::temp_dir()
                .join(format!("rustterm-{safe_host}-{}.rdp", opts.port))
                .to_string_lossy()
                .into_owned();
            ExternalCommandSpec {
                program: "open".into(),
                args: vec!["-a".into(), "Windows App".into(), "--".into(), rdp_path],
            }
        }
        _ => {
            let bin = find_in_paths(&["xfreerdp3", "xfreerdp", "sdl-freerdp3", "sdl-freerdp"])
                .unwrap_or_else(|| "xfreerdp".into());
            let mut args = vec![format!("/v:{}:{}", opts.host, opts.port)];
            if let Some(u) = clean_user {
                args.push(format!("/u:{u}"));
            }
            if let Some(d) = clean_domain {
                args.push(format!("/d:{d}"));
            }
            if opts.fullscreen {
                args.push("/f".into());
            } else if let Some((w, h)) = parsed_res {
                args.push(format!("/size:{w}x{h}"));
            } else {
                args.push("/dynamic-resolution".into());
            }
            ExternalCommandSpec { program: bin, args }
        }
    })
}

/// Encodes a valid MS-RDPBCGR X.224 Connection Request PDU (TPKT + COTP CR + RDP_NEG_REQ).
pub fn encode_rdp_x224_connection_request(cookie_user: Option<&str>) -> Vec<u8> {
    let mut payload = Vec::new();
    if let Some(user) = cookie_user.filter(|u| !u.is_empty()) {
        let safe: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .take(9)
            .collect();
        if !safe.is_empty() {
            payload.extend_from_slice(format!("Cookie: mstshash={safe}\r\n").as_bytes());
        }
    }
    // RDP_NEG_REQ: type=0x01, flags=0x00, length=8, requestedProtocols = TLS (0x01) | HYBRID/NLA (0x02)
    payload.extend_from_slice(&[0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00]);

    let cotp_len = 6 + payload.len(); // 6 bytes fixed COTP CR header after LI byte
    let total_len = 4 + 1 + cotp_len;

    let mut pkt = Vec::with_capacity(total_len);
    // TPKT header: version 3, reserved 0, big-endian length
    pkt.extend_from_slice(&[0x03, 0x00, (total_len >> 8) as u8, (total_len & 0xff) as u8]);
    // COTP CR: LI, PDU Type 0xE0, DST-REF 0x0000, SRC-REF 0x0000, CLASS 0x00
    pkt.push(cotp_len as u8);
    pkt.extend_from_slice(&[0xE0, 0x00, 0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload);
    pkt
}

/// Parses an MS-RDPBCGR X.224 Connection Confirm PDU (TPKT + COTP CC + optional RDP_NEG_RSP/FAILURE).
pub fn parse_rdp_x224_response(bytes: &[u8]) -> Result<String, RemoteDesktopError> {
    if bytes.len() < 11 || bytes[0] != 0x03 {
        return Err(RemoteDesktopError::ProbeFailed(
            "unexpected non-TPKT response on RDP port".into(),
        ));
    }
    let cotp_type = bytes[5] & 0xF0;
    if cotp_type != 0xD0 {
        return Err(RemoteDesktopError::ProbeFailed(format!(
            "expected X.224 Connection Confirm (0xD0), got 0x{:02X}",
            bytes[5]
        )));
    }
    if bytes.len() >= 19 {
        let neg_type = bytes[11];
        let val = u32::from_le_bytes([bytes[15], bytes[16], bytes[17], bytes[18]]);
        if neg_type == 0x02 {
            let proto = match val {
                0x00 => "Standard RDP Security",
                0x01 => "TLS 1.x (PROTOCOL_SSL)",
                0x02 => "CredSSP / NLA (PROTOCOL_HYBRID)",
                0x03 => "TLS + CredSSP / NLA",
                0x08 => "CredSSP Early User Auth (HYBRID_EX)",
                other => return Ok(format!("RDP Negotiated Protocol 0x{other:X}")),
            };
            return Ok(format!("X.224 Confirmed · {proto}"));
        } else if neg_type == 0x03 {
            return Ok(format!("X.224 Negotiation Failure code 0x{val:X}"));
        }
    }
    Ok("X.224 Connection Confirm (Standard RDP)".into())
}

pub async fn probe_rdp_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    endpoint: &str,
    rtt_ms: u64,
    timeout: Duration,
) -> Result<RemoteProbeResult, RemoteDesktopError> {
    let req = encode_rdp_x224_connection_request(None);
    stream
        .write_all(&req)
        .await
        .map_err(|e| RemoteDesktopError::ProbeFailed(e.to_string()))?;

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(timeout, stream.read(&mut buf))
        .await
        .map_err(|_| {
            RemoteDesktopError::ProbeFailed("timed out waiting for RDP X.224 response".into())
        })?
        .map_err(|e| RemoteDesktopError::ProbeFailed(e.to_string()))?;

    let negotiated = parse_rdp_x224_response(&buf[..n])?;
    Ok(RemoteProbeResult {
        protocol: "RDP".into(),
        reachable: true,
        rtt_ms,
        summary: negotiated.clone(),
        details: vec![
            format!("Endpoint: {endpoint} (TCP)"),
            format!("Handshake: {negotiated}"),
            format!("RTT: {rtt_ms} ms"),
        ],
    })
}

pub async fn probe_rdp(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<RemoteProbeResult, RemoteDesktopError> {
    validate_safe_token("host", host, true)?;
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let start = Instant::now();
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| RemoteDesktopError::ProbeFailed(format!("TCP timeout connecting to {host}:{port}")))?
        .map_err(|e| RemoteDesktopError::ProbeFailed(format!("TCP connect failed: {e}")))?;
    let rtt_ms = start.elapsed().as_millis() as u64;
    probe_rdp_stream(&mut stream, &format!("{host}:{port}"), rtt_ms, timeout).await
}

// =========================================================================
// 2. VNC (TCP 5900+): RFB (RFC 6143) Probe & Safe Launcher
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VncLaunchOptions {
    pub host: String,
    pub port: u16,
    pub view_only: bool,
}

pub fn build_external_vnc_command(
    host: &str,
    port: u16,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    build_vnc_command_with_options(&VncLaunchOptions {
        host: host.to_string(),
        port,
        view_only: false,
    })
}

pub fn build_vnc_command_with_options(
    opts: &VncLaunchOptions,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    validate_safe_token("host", &opts.host, true)?;
    if opts.port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }

    Ok(match current_os() {
        HostOs::MacOs => ExternalCommandSpec {
            program: "open".into(),
            args: vec![
                "--".into(),
                format!(
                    "vnc://{}:{}",
                    percent_encode_uri_component(&opts.host),
                    opts.port
                ),
            ],
        },
        _ => {
            let mut args = Vec::new();
            if opts.view_only {
                args.push("-ViewOnly".into());
            }
            args.push("--".into());
            args.push(format!("{}:{}", opts.host, opts.port));
            ExternalCommandSpec {
                program: "vncviewer".into(),
                args,
            }
        }
    })
}

/// Validates and parses the 12-byte RFC 6143 RFB version greeting (`RFB 003.008\n`).
pub fn parse_rfb_greeting(bytes: &[u8]) -> Result<String, RemoteDesktopError> {
    let text = String::from_utf8_lossy(bytes).trim().to_string();
    if !text.starts_with("RFB ") || text.len() < 11 {
        return Err(RemoteDesktopError::ProbeFailed(format!(
            "unexpected non-RFB greeting: {text}"
        )));
    }
    Ok(text)
}

fn rfb_security_type_name(code: u8) -> &'static str {
    match code {
        1 => "None",
        2 => "VNC Authentication",
        5 => "RA2",
        6 => "RA2ne",
        16 => "Tight",
        18 => "TLS",
        19 => "VeNCrypt",
        30 => "Apple Remote Desktop (ARD)",
        35 => "Apple DH",
        _ => "Extended/Vendor",
    }
}

pub async fn probe_vnc_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    endpoint: &str,
    rtt_ms: u64,
    timeout: Duration,
) -> Result<RemoteProbeResult, RemoteDesktopError> {
    let mut greeting = [0u8; 12];
    tokio::time::timeout(timeout, stream.read_exact(&mut greeting))
        .await
        .map_err(|_| RemoteDesktopError::ProbeFailed("timed out reading RFB greeting".into()))?
        .map_err(|e| RemoteDesktopError::ProbeFailed(e.to_string()))?;

    let version = parse_rfb_greeting(&greeting)?;
    let mut details = vec![
        format!("Endpoint: {endpoint} (TCP)"),
        format!("RFB Banner: {version}"),
        format!("RTT: {rtt_ms} ms"),
    ];

    // Reply with RFB 003.008 to enumerate advertised security types
    if stream.write_all(b"RFB 003.008\n").await.is_ok() {
        let mut count_buf = [0u8; 1];
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut count_buf)).await {
            let count = usize::from(count_buf[0]);
            if count > 0 && count <= 32 {
                let mut types = vec![0u8; count];
                if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut types)).await {
                    let names: Vec<String> = types
                        .iter()
                        .map(|&t| format!("{} ({t})", rfb_security_type_name(t)))
                        .collect();
                    details.push(format!("Security Types: {}", names.join(", ")));
                }
            }
        }
    }

    Ok(RemoteProbeResult {
        protocol: "VNC".into(),
        reachable: true,
        rtt_ms,
        summary: format!("{version} Ready"),
        details,
    })
}

pub async fn probe_vnc(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<RemoteProbeResult, RemoteDesktopError> {
    validate_safe_token("host", host, true)?;
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let start = Instant::now();
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| RemoteDesktopError::ProbeFailed(format!("TCP timeout connecting to {host}:{port}")))?
        .map_err(|e| RemoteDesktopError::ProbeFailed(format!("TCP connect failed: {e}")))?;
    let rtt_ms = start.elapsed().as_millis() as u64;
    probe_vnc_stream(&mut stream, &format!("{host}:{port}"), rtt_ms, timeout).await
}

// =========================================================================
// 3. XDMCP (UDP 177): Pure-Rust Query/Willing Probe & Safe X-Server Launcher
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdmcpMode {
    Query,
    Indirect,
    Broadcast,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XdmcpLaunchOptions {
    pub host: Option<String>,
    pub port: u16,
    pub mode: XdmcpMode,
    pub display: Option<String>,
    pub resolution: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum XdmcpReply {
    Willing {
        authentication: String,
        hostname: String,
        status: String,
    },
    Unwilling {
        hostname: String,
        reason: String,
    },
}

/// Encodes an X.org XDMCP v1 packet (BroadcastQuery=1, Query=2, IndirectQuery=3).
pub fn encode_xdmcp_query(mode: XdmcpMode) -> Vec<u8> {
    let opcode: u16 = match mode {
        XdmcpMode::Broadcast => 1,
        XdmcpMode::Query => 2,
        XdmcpMode::Indirect => 3,
    };
    // Header: version=1 (u16 BE), opcode (u16 BE), length=1 (u16 BE), auth_names_count=0 (u8)
    vec![
        0x00,
        0x01,
        (opcode >> 8) as u8,
        (opcode & 0xff) as u8,
        0x00,
        0x01,
        0x00,
    ]
}

fn read_array8(buf: &[u8], offset: &mut usize) -> Result<String, RemoteDesktopError> {
    if *offset + 2 > buf.len() {
        return Err(RemoteDesktopError::ProbeFailed(
            "truncated XDMCP ARRAY8 length".into(),
        ));
    }
    let len = usize::from(u16::from_be_bytes([buf[*offset], buf[*offset + 1]]));
    *offset += 2;
    if *offset + len > buf.len() {
        return Err(RemoteDesktopError::ProbeFailed(
            "truncated XDMCP ARRAY8 payload".into(),
        ));
    }
    let s = String::from_utf8_lossy(&buf[*offset..*offset + len]).into_owned();
    *offset += len;
    Ok(s)
}

/// Parses an XDMCP `Willing` (opcode 5) or `Unwilling` (opcode 6) UDP reply.
pub fn parse_xdmcp_reply(bytes: &[u8]) -> Result<XdmcpReply, RemoteDesktopError> {
    if bytes.len() < 6 {
        return Err(RemoteDesktopError::ProbeFailed(
            "XDMCP reply shorter than 6-byte header".into(),
        ));
    }
    let version = u16::from_be_bytes([bytes[0], bytes[1]]);
    let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
    if version != 1 {
        return Err(RemoteDesktopError::ProbeFailed(format!(
            "unsupported XDMCP version {version}"
        )));
    }
    let mut off = 6usize;
    match opcode {
        5 => {
            let authentication = read_array8(bytes, &mut off)?;
            let hostname = read_array8(bytes, &mut off)?;
            let status = read_array8(bytes, &mut off)?;
            Ok(XdmcpReply::Willing {
                authentication,
                hostname,
                status,
            })
        }
        6 => {
            let hostname = read_array8(bytes, &mut off)?;
            let reason = read_array8(bytes, &mut off)?;
            Ok(XdmcpReply::Unwilling { hostname, reason })
        }
        other => Err(RemoteDesktopError::ProbeFailed(format!(
            "unexpected XDMCP opcode {other}"
        ))),
    }
}

pub async fn probe_xdmcp(
    host: Option<&str>,
    port: u16,
    mode: XdmcpMode,
    timeout_ms: u64,
) -> Result<RemoteProbeResult, RemoteDesktopError> {
    let target_host = match mode {
        XdmcpMode::Broadcast => host.filter(|h| !h.trim().is_empty()).unwrap_or("255.255.255.255"),
        XdmcpMode::Query | XdmcpMode::Indirect => {
            let h = host.filter(|h| !h.trim().is_empty()).ok_or_else(|| {
                RemoteDesktopError::InvalidInput {
                    field: "host",
                    reason: "host is required for Query/Indirect XDMCP mode".into(),
                }
            })?;
            validate_safe_token("host", h, true)?;
            h
        }
    };
    if port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }

    let sock = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| RemoteDesktopError::ProbeFailed(e.to_string()))?;
    if mode == XdmcpMode::Broadcast {
        let _ = sock.set_broadcast(true);
    }

    let pkt = encode_xdmcp_query(mode);
    let start = Instant::now();
    sock.send_to(&pkt, (target_host, port))
        .await
        .map_err(|e| RemoteDesktopError::ProbeFailed(format!("UDP send failed: {e}")))?;

    let mut buf = [0u8; 1500];
    let timeout = Duration::from_millis(timeout_ms.max(800));
    let (n, peer) = tokio::time::timeout(timeout, sock.recv_from(&mut buf))
        .await
        .map_err(|_| {
            RemoteDesktopError::ProbeFailed(format!(
                "No XDMCP Willing reply from {target_host}:{port} (UDP) within {} ms",
                timeout.as_millis()
            ))
        })?
        .map_err(|e| RemoteDesktopError::ProbeFailed(e.to_string()))?;
    let rtt_ms = start.elapsed().as_millis() as u64;

    let reply = parse_xdmcp_reply(&buf[..n])?;
    match reply {
        XdmcpReply::Willing {
            authentication,
            hostname,
            status,
        } => Ok(RemoteProbeResult {
            protocol: "XDMCP".into(),
            reachable: true,
            rtt_ms,
            summary: format!("Willing · {hostname}"),
            details: vec![
                format!("Responder: {peer} (UDP)"),
                format!("Hostname: {hostname}"),
                format!("Status: {}", if status.is_empty() { "Ready" } else { &status }),
                format!(
                    "Auth: {}",
                    if authentication.is_empty() {
                        "None"
                    } else {
                        &authentication
                    }
                ),
                format!("RTT: {rtt_ms} ms"),
            ],
        }),
        XdmcpReply::Unwilling { hostname, reason } => Ok(RemoteProbeResult {
            protocol: "XDMCP".into(),
            reachable: true,
            rtt_ms,
            summary: format!("Unwilling · {hostname}"),
            details: vec![
                format!("Responder: {peer} (UDP)"),
                format!("Hostname: {hostname}"),
                format!("Reason: {reason}"),
                format!("RTT: {rtt_ms} ms"),
            ],
        }),
    }
}

/// Builds a strictly validated OS X-server command (`Xephyr` / `XQuartz` / `VcXsrv`) for XDMCP.
pub fn build_external_xdmcp_command(
    opts: &XdmcpLaunchOptions,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    if opts.port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }
    let clean_host = opts.host.as_deref().map(str::trim).filter(|h| !h.is_empty());
    if opts.mode != XdmcpMode::Broadcast {
        let h = clean_host.ok_or_else(|| RemoteDesktopError::InvalidInput {
            field: "host",
            reason: "host is required for Query/Indirect mode".into(),
        })?;
        validate_safe_token("host", h, true)?;
    }

    let display = opts
        .display
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .unwrap_or(":1");
    let display_num = display.trim_start_matches(':');
    if display_num.is_empty() || !display_num.chars().all(|c| c.is_ascii_digit()) {
        return Err(RemoteDesktopError::InvalidInput {
            field: "display",
            reason: "expected numeric X display like :1".into(),
        });
    }
    let normalized_display = format!(":{display_num}");

    let res = opts
        .resolution
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or("1280x800");
    let (w, h) = validate_resolution(res)?;
    let screen = format!("{w}x{h}");

    let program = match current_os() {
        HostOs::MacOs => {
            if Path::new("/opt/X11/bin/Xephyr").exists() {
                "/opt/X11/bin/Xephyr".to_string()
            } else if Path::new("/opt/X11/bin/Xquartz").exists() {
                "/opt/X11/bin/Xquartz".to_string()
            } else {
                "Xephyr".to_string()
            }
        }
        HostOs::Windows => "vcxsrv.exe".to_string(),
        _ => "Xephyr".to_string(),
    };

    let mut args = vec![normalized_display, "-screen".into(), screen];
    match opts.mode {
        XdmcpMode::Query => {
            args.push("-query".into());
            args.push(clean_host.unwrap().to_string());
        }
        XdmcpMode::Indirect => {
            args.push("-indirect".into());
            args.push(clean_host.unwrap().to_string());
        }
        XdmcpMode::Broadcast => {
            args.push("-broadcast".into());
        }
    }
    if opts.port != 177 {
        args.push("-port".into());
        args.push(opts.port.to_string());
    }

    Ok(ExternalCommandSpec { program, args })
}

/// Spawns a pre-validated external client directly without shell interpolation.
/// On macOS, `/usr/bin/open` is awaited via `.output()` so LaunchServices failures
/// (e.g. missing application handler) are reported honestly instead of falsely claiming success.
pub fn spawn_external_command(spec: &ExternalCommandSpec) -> Result<String, RemoteDesktopError> {
    if spec.program == "open" {
        let out = std::process::Command::new(&spec.program)
            .args(&spec.args)
            .output()
            .map_err(|e| {
                RemoteDesktopError::LaunchFailed(format!("failed running '{}': {e}", spec.program))
            })?;
        if out.status.success() {
            return Ok(format!("Launched: {}", spec.display_preview()));
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let hint = if stderr.contains("Windows App") || spec.args.iter().any(|a| a.ends_with(".rdp")) {
            " Install Microsoft Windows App (`brew install --cask windows-app`) or FreeRDP (`brew install freerdp`)."
        } else {
            ""
        };
        return Err(RemoteDesktopError::LaunchFailed(format!(
            "{}{}",
            if stderr.is_empty() {
                format!("open exited with {}", out.status)
            } else {
                stderr
            },
            hint
        )));
    }

    std::process::Command::new(&spec.program)
        .args(&spec.args)
        .spawn()
        .map(|_| format!("Launched: {}", spec.display_preview()))
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                let hint = match spec.program.as_str() {
                    "Xephyr" | "/opt/X11/bin/Xephyr" | "/opt/X11/bin/Xquartz" => {
                        "Install XQuartz on macOS (`brew install --cask xquartz`) or `xserver-xephyr` on Linux"
                    }
                    "xfreerdp" | "xfreerdp3" | "sdl-freerdp" | "sdl-freerdp3" => {
                        "Install FreeRDP (`brew install freerdp` or `apt install freerdp2-x11`) or Microsoft Windows App (`brew install --cask windows-app`)"
                    }
                    "vncviewer" => "Install TigerVNC (`apt install tigervnc-viewer`)",
                    "vcxsrv.exe" => "Install VcXsrv Windows X Server (`winget install marha.VcXsrv`)",
                    _ => "Ensure the required native client binary is installed in PATH",
                };
                RemoteDesktopError::LaunchFailed(format!(
                    "'{}' not found. {hint}.",
                    spec.program
                ))
            } else {
                RemoteDesktopError::LaunchFailed(format!("failed launching '{}': {e}", spec.program))
            }
        })
}

/// Safe argument-list builder for wrapped OS network CLI utilities (Mosh).
/// Rejects flag/delimiter injection and terminates option parsing with `--`.
pub fn build_mosh_command(
    user: &str,
    host: &str,
    ssh_port: u16,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    validate_safe_token("user", user, false)?;
    validate_safe_token("host", host, true)?;
    if ssh_port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "ssh_port",
            reason: "port must be non-zero".into(),
        });
    }

    Ok(ExternalCommandSpec {
        program: "mosh".into(),
        args: vec![
            format!("--ssh=ssh -p {ssh_port}"),
            "--".into(),
            format!("{user}@{host}"),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_safe_rdp_vnc_xdmcp_and_mosh_commands_without_shell_interpolation() {
        let rdp = build_external_rdp_command("10.20.1.5", 3389, Some("admin")).unwrap();
        assert!(!rdp.program.is_empty());
        assert!(rdp
            .args
            .iter()
            .any(|a| a.contains("10.20.1.5") && a.contains("3389")));

        let rdp_file = generate_rdp_file_content(&RdpLaunchOptions {
            host: "10.20.1.5".into(),
            port: 3389,
            username: Some("admin".into()),
            domain: Some("CORP".into()),
            resolution: Some("1280x800".into()),
            fullscreen: false,
        })
        .unwrap();
        assert!(rdp_file.contains("full address:s:10.20.1.5:3389"));
        assert!(rdp_file.contains("username:s:CORP\\admin"));
        assert!(rdp_file.contains("desktopwidth:i:1280"));
        assert!(!detect_remote_client("rdp").client_name.is_empty());

        let vnc = build_external_vnc_command("10.20.1.6", 5900).unwrap();
        assert!(vnc.args.iter().any(|a| a.contains("10.20.1.6")));

        let xdmcp = build_external_xdmcp_command(&XdmcpLaunchOptions {
            host: Some("10.20.1.7".into()),
            port: 177,
            mode: XdmcpMode::Query,
            display: Some(":2".into()),
            resolution: Some("1440x900".into()),
        })
        .unwrap();
        assert!(xdmcp.args.contains(&"-query".to_string()));
        assert!(xdmcp.args.contains(&"10.20.1.7".to_string()));
        assert!(xdmcp.args.contains(&":2".to_string()));

        let mosh = build_mosh_command("ubuntu", "203.0.113.10", 2222).unwrap();
        assert_eq!(mosh.program, "mosh");
        assert_eq!(mosh.args[1], "--");
        assert_eq!(mosh.args[2], "ubuntu@203.0.113.10");

        let x11 = detect_local_x11();
        assert!(x11.extensions.contains(&"XDMCP".to_string()));
    }

    #[test]
    fn rejects_option_and_uri_injection_in_external_commands() {
        assert!(build_mosh_command("--ssh=evil", "10.0.0.1", 22).is_err());
        assert!(build_mosh_command("ubuntu", "-oProxyCommand=id", 22).is_err());
        assert!(build_external_rdp_command("10.0.0.1&drive=all", 3389, Some("admin")).is_err());
        assert!(build_external_rdp_command("10.0.0.1", 3389, Some("admin&extra=1")).is_err());
        assert!(build_external_vnc_command("-passwd", 5900).is_err());
        assert!(build_external_xdmcp_command(&XdmcpLaunchOptions {
            host: Some("-exec=evil".into()),
            port: 177,
            mode: XdmcpMode::Query,
            display: Some(":1".into()),
            resolution: Some("1280x800".into()),
        })
        .is_err());
    }

    #[tokio::test]
    async fn probes_rdp_vnc_and_decodes_xdmcp_packets() {
        // 1. Mock RDP X.224 Connection Confirm (TLS + CredSSP NLA) over duplex stream
        let (mut rdp_client, mut rdp_server) = tokio::io::duplex(256);
        let rdp_srv = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = rdp_server.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0x03); // TPKT v3
            assert_eq!(buf[5], 0xE0); // COTP CR
            assert!(n >= 19);
            let resp: [u8; 19] = [
                0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
                0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
            ];
            rdp_server.write_all(&resp).await.unwrap();
        });
        let rdp_probe = probe_rdp_stream(&mut rdp_client, "127.0.0.1:3389", 1, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(rdp_probe.reachable);
        assert!(rdp_probe.summary.contains("CredSSP"));
        rdp_srv.await.unwrap();

        // 2. Mock VNC RFB 003.008 server advertising VNC Auth (2) over duplex stream
        let (mut vnc_client, mut vnc_server) = tokio::io::duplex(256);
        let vnc_srv = tokio::spawn(async move {
            vnc_server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut client_ver = [0u8; 12];
            vnc_server.read_exact(&mut client_ver).await.unwrap();
            assert_eq!(&client_ver, b"RFB 003.008\n");
            vnc_server.write_all(&[1u8, 2u8]).await.unwrap();
        });
        let vnc_probe = probe_vnc_stream(&mut vnc_client, "127.0.0.1:5900", 1, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(vnc_probe.reachable);
        assert!(vnc_probe.summary.contains("RFB 003.008"));
        assert!(vnc_probe.details.iter().any(|d| d.contains("VNC Authentication")));
        vnc_srv.await.unwrap();

        // 3. XDMCP Query / Indirect / Broadcast encoding + Willing & Unwilling decoding
        assert_eq!(encode_xdmcp_query(XdmcpMode::Broadcast), vec![0, 1, 0, 1, 0, 1, 0]);
        assert_eq!(encode_xdmcp_query(XdmcpMode::Query), vec![0, 1, 0, 2, 0, 1, 0]);
        assert_eq!(encode_xdmcp_query(XdmcpMode::Indirect), vec![0, 1, 0, 3, 0, 1, 0]);

        let host = b"linux-ws";
        let status = b"Willing to manage";
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        body.extend_from_slice(host);
        body.extend_from_slice(&(status.len() as u16).to_be_bytes());
        body.extend_from_slice(status);
        let mut willing_pkt = Vec::new();
        willing_pkt.extend_from_slice(&1u16.to_be_bytes());
        willing_pkt.extend_from_slice(&5u16.to_be_bytes());
        willing_pkt.extend_from_slice(&(body.len() as u16).to_be_bytes());
        willing_pkt.extend_from_slice(&body);
        assert_eq!(
            parse_xdmcp_reply(&willing_pkt).unwrap(),
            XdmcpReply::Willing {
                authentication: "".into(),
                hostname: "linux-ws".into(),
                status: "Willing to manage".into(),
            }
        );

        let reason = b"Too many sessions";
        let mut ubody = Vec::new();
        ubody.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ubody.extend_from_slice(host);
        ubody.extend_from_slice(&(reason.len() as u16).to_be_bytes());
        ubody.extend_from_slice(reason);
        let mut unwilling_pkt = Vec::new();
        unwilling_pkt.extend_from_slice(&1u16.to_be_bytes());
        unwilling_pkt.extend_from_slice(&6u16.to_be_bytes());
        unwilling_pkt.extend_from_slice(&(ubody.len() as u16).to_be_bytes());
        unwilling_pkt.extend_from_slice(&ubody);
        assert_eq!(
            parse_xdmcp_reply(&unwilling_pkt).unwrap(),
            XdmcpReply::Unwilling {
                hostname: "linux-ws".into(),
                reason: "Too many sessions".into(),
            }
        );
    }

    #[test]
    fn writes_random_private_temp_rdp_file() {
        let opts = RdpLaunchOptions {
            host: "192.0.2.20".into(),
            port: 3389,
            username: Some("netops".into()),
            domain: None,
            resolution: Some("1280x800".into()),
            fullscreen: false,
        };
        let p1 = write_temp_rdp_file(&opts).unwrap();
        let p2 = write_temp_rdp_file(&opts).unwrap();
        assert_ne!(p1, p2, "temp .rdp filenames must be randomized");
        assert_eq!(p1.parent().unwrap().file_name().unwrap(), "rtermus-rdp");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(p1.parent().unwrap()).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let _ = std::fs::remove_file(&p1);
        let _ = std::fs::remove_file(&p2);
    }
}
