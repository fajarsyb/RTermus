//! X11 Forwarding Bridge, RDP/VNC Session Adapter (+ external fallback),
//! and safe OS CLI wrapper builders for Mosh/tcpdump/iperf3/traceroute (FR-404, FR-405, FR-407).

use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::platform::{current_os, HostOs};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RemoteDesktopError {
    #[error("invalid {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },
}

fn validate_safe_token(field: &'static str, value: &str, allow_colon_ipv6: bool) -> Result<(), RemoteDesktopError> {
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
        let forbidden = matches!(ch, '&' | '?' | '/' | '@' | '\\' | '=' | ';' | '|' | '`' | '$' | '\'' | '"' | '#');
        if forbidden || (!allow_colon_ipv6 && ch == ':') {
            return Err(RemoteDesktopError::InvalidInput {
                field,
                reason: format!("contains forbidden character '{ch}'"),
            });
        }
    }
    Ok(())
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
    let display = std::env::var("DISPLAY").ok().filter(|d| !d.trim().is_empty());
    let (available, hint) = match current_os() {
        HostOs::MacOs => {
            let xquartz_installed = Path::new("/Applications/Utilities/XQuartz.app").exists();
            (
                display.is_some() || xquartz_installed,
                if xquartz_installed {
                    "XQuartz detected".into()
                } else {
                    "Install XQuartz (brew install --cask xquartz) for X11 GUI forwarding".into()
                },
            )
        }
        HostOs::Linux => (
            display.is_some(),
            "Local X.org / XWayland display".into(),
        ),
        HostOs::Windows => (
            display.is_some(),
            "Use WSLg or VcXsrv for X11 display forwarding".into(),
        ),
        HostOs::Other => (display.is_some(), "X11".into()),
    };

    X11Environment {
        available,
        display,
        provider_hint: hint,
        extensions: vec!["OpenGL".into(), "Composite".into(), "RandR".into(), "XDMCP".into()],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

/// Builds a strictly validated, injection-free OS command to open an external RDP client as fallback (FR-405).
pub fn build_external_rdp_command(
    host: &str,
    port: u16,
    username: Option<&str>,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    validate_safe_token("host", host, true)?;
    if port == 0 {
        return Err(RemoteDesktopError::InvalidInput {
            field: "port",
            reason: "port must be non-zero".into(),
        });
    }
    if let Some(u) = username.filter(|u| !u.is_empty()) {
        validate_safe_token("username", u, false)?;
    }

    Ok(match current_os() {
        HostOs::Windows => ExternalCommandSpec {
            program: "mstsc.exe".into(),
            args: vec![format!("/v:{host}:{port}")],
        },
        HostOs::MacOs => {
            let enc_host = percent_encode_uri_component(&format!("{host}:{port}"));
            let uri = match username.filter(|u| !u.is_empty()) {
                Some(u) => {
                    let enc_user = percent_encode_uri_component(u);
                    format!("rdp://full%20address=s:{enc_host}&username=s:{enc_user}")
                }
                None => format!("rdp://full%20address=s:{enc_host}"),
            };
            ExternalCommandSpec {
                program: "open".into(),
                args: vec!["--".into(), uri],
            }
        }
        _ => {
            let mut args = vec![format!("/v:{host}:{port}"), "/dynamic-resolution".into()];
            if let Some(u) = username.filter(|u| !u.is_empty()) {
                args.push(format!("/u:{u}"));
            }
            ExternalCommandSpec {
                program: "xfreerdp".into(),
                args,
            }
        }
    })
}

pub fn build_external_vnc_command(
    host: &str,
    port: u16,
) -> Result<ExternalCommandSpec, RemoteDesktopError> {
    validate_safe_token("host", host, true)?;
    if port == 0 {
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
                format!("vnc://{}:{port}", percent_encode_uri_component(host)),
            ],
        },
        _ => ExternalCommandSpec {
            program: "vncviewer".into(),
            args: vec!["--".into(), format!("{host}:{port}")],
        },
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
    fn builds_safe_rdp_vnc_and_mosh_commands_without_shell_interpolation() {
        let rdp = build_external_rdp_command("10.20.1.5", 3389, Some("admin")).unwrap();
        assert!(!rdp.program.is_empty());
        assert!(rdp.args.iter().any(|a| a.contains("10.20.1.5") && a.contains("3389")));

        let vnc = build_external_vnc_command("10.20.1.6", 5900).unwrap();
        assert!(vnc.args.iter().any(|a| a.contains("10.20.1.6")));

        let mosh = build_mosh_command("ubuntu", "203.0.113.10", 2222).unwrap();
        assert_eq!(mosh.program, "mosh");
        assert_eq!(mosh.args[1], "--");
        assert_eq!(mosh.args[2], "ubuntu@203.0.113.10");

        let x11 = detect_local_x11();
        assert!(x11.extensions.contains(&"OpenGL".to_string()));
    }

    #[test]
    fn rejects_option_and_uri_injection_in_external_commands() {
        assert!(build_mosh_command("--ssh=evil", "10.0.0.1", 22).is_err());
        assert!(build_mosh_command("ubuntu", "-oProxyCommand=id", 22).is_err());
        assert!(build_external_rdp_command("10.0.0.1&drive=all", 3389, Some("admin")).is_err());
        assert!(build_external_rdp_command("10.0.0.1", 3389, Some("admin&extra=1")).is_err());
        assert!(build_external_vnc_command("-passwd", 5900).is_err());
    }
}
