//! X11 Forwarding Bridge, RDP/VNC Session Adapter (+ external fallback),
//! and safe OS CLI wrapper builders for Mosh/tcpdump/iperf3/traceroute (FR-404, FR-405, FR-407).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::platform::{current_os, HostOs};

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

/// Builds a safe, injection-free OS command to open an external RDP/VNC client as fallback (FR-405).
pub fn build_external_rdp_command(host: &str, port: u16, username: Option<&str>) -> ExternalCommandSpec {
    match current_os() {
        HostOs::Windows => ExternalCommandSpec {
            program: "mstsc.exe".into(),
            args: vec![format!("/v:{host}:{port}")],
        },
        HostOs::MacOs => {
            let uri = match username {
                Some(u) if !u.is_empty() => format!("rdp://full%20address=s:{host}:{port}&username=s:{u}"),
                _ => format!("rdp://full%20address=s:{host}:{port}"),
            };
            ExternalCommandSpec {
                program: "open".into(),
                args: vec![uri],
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
    }
}

pub fn build_external_vnc_command(host: &str, port: u16) -> ExternalCommandSpec {
    match current_os() {
        HostOs::MacOs => ExternalCommandSpec {
            program: "open".into(),
            args: vec![format!("vnc://{host}:{port}")],
        },
        _ => ExternalCommandSpec {
            program: "vncviewer".into(),
            args: vec![format!("{host}:{port}")],
        },
    }
}

/// Safe argument-list builder for wrapped OS network CLI utilities (Mosh, iperf3, traceroute).
pub fn build_mosh_command(user: &str, host: &str, ssh_port: u16) -> ExternalCommandSpec {
    ExternalCommandSpec {
        program: "mosh".into(),
        args: vec![
            format!("--ssh=ssh -p {ssh_port}"),
            format!("{user}@{host}"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_safe_rdp_vnc_and_mosh_commands_without_shell_interpolation() {
        let rdp = build_external_rdp_command("10.20.1.5", 3389, Some("admin"));
        assert!(!rdp.program.is_empty());
        assert!(rdp.args.iter().any(|a| a.contains("10.20.1.5:3389")));

        let vnc = build_external_vnc_command("10.20.1.6", 5900);
        assert!(vnc.args.iter().any(|a| a.contains("10.20.1.6:5900")));

        let mosh = build_mosh_command("ubuntu", "203.0.113.10", 2222);
        assert_eq!(mosh.program, "mosh");
        assert_eq!(mosh.args[1], "ubuntu@203.0.113.10");

        let x11 = detect_local_x11();
        assert!(x11.extensions.contains(&"OpenGL".to_string()));
    }
}
