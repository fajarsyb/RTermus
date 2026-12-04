//! Cross-platform OS Package Manager adapter (brew / winget / apt)
//! and declarative JSON Extension Pack loader (FR-408).

use serde::{Deserialize, Serialize};

use crate::highlighter::SyntaxRule;
use crate::platform::{current_os, HostOs};
use crate::remote_desktop::ExternalCommandSpec;
use crate::store::StoredSnippet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliPackageEntry {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub brew_pkg: String,
    pub winget_id: String,
    pub apt_pkg: String,
    pub check_binary: String,
}

pub fn curated_network_packages() -> Vec<CliPackageEntry> {
    vec![
        CliPackageEntry {
            id: "nmap".into(),
            display_name: "nmap".into(),
            description: "Deep network discovery & port fingerprinting".into(),
            brew_pkg: "nmap".into(),
            winget_id: "Insecure.Nmap".into(),
            apt_pkg: "nmap".into(),
            check_binary: "nmap".into(),
        },
        CliPackageEntry {
            id: "mtr".into(),
            display_name: "mtr".into(),
            description: "Real-time combined ping & traceroute diagnostics".into(),
            brew_pkg: "mtr".into(),
            winget_id: "WinMTR.WinMTR".into(),
            apt_pkg: "mtr-tiny".into(),
            check_binary: "mtr".into(),
        },
        CliPackageEntry {
            id: "iperf3".into(),
            display_name: "iperf3".into(),
            description: "TCP/UDP network bandwidth measurement".into(),
            brew_pkg: "iperf3".into(),
            winget_id: "ar51an.iPerf3".into(),
            apt_pkg: "iperf3".into(),
            check_binary: "iperf3".into(),
        },
        CliPackageEntry {
            id: "mosh".into(),
            display_name: "mosh-client".into(),
            description: "Mobile Shell roaming over high-latency links".into(),
            brew_pkg: "mosh".into(),
            winget_id: "mosh".into(),
            apt_pkg: "mosh".into(),
            check_binary: "mosh".into(),
        },
        CliPackageEntry {
            id: "ansible".into(),
            display_name: "ansible-core".into(),
            description: "Agentless network automation playbooks".into(),
            brew_pkg: "ansible".into(),
            winget_id: "Ansible.Ansible".into(),
            apt_pkg: "ansible".into(),
            check_binary: "ansible".into(),
        },
    ]
}

/// Builds a safe, injection-free install command for the host OS package manager.
pub fn build_install_command(pkg: &CliPackageEntry) -> ExternalCommandSpec {
    match current_os() {
        HostOs::MacOs => ExternalCommandSpec {
            program: "brew".into(),
            args: vec!["install".into(), pkg.brew_pkg.clone()],
        },
        HostOs::Windows => ExternalCommandSpec {
            program: "winget".into(),
            args: vec!["install".into(), "--id".into(), pkg.winget_id.clone(), "-e".into()],
        },
        _ => ExternalCommandSpec {
            program: "sudo".into(),
            args: vec!["apt-get".into(), "install".into(), "-y".into(), pkg.apt_pkg.clone()],
        },
    }
}

/// Declarative community extension pack (custom syntax rules + snippet collections).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeExtensionPack {
    pub name: String,
    pub version: String,
    pub author: String,
    pub syntax_rules: Vec<SyntaxRule>,
    pub snippets: Vec<StoredSnippet>,
}

pub fn parse_extension_pack(json: &str) -> Result<DeclarativeExtensionPack, serde_json::Error> {
    serde_json::from_str(json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_os_package_command_and_parses_extension_pack() {
        let pkgs = curated_network_packages();
        let cmd = build_install_command(&pkgs[0]);
        assert!(!cmd.program.is_empty());
        assert!(cmd.args.iter().any(|a| a.to_lowercase().contains("nmap")));

        let raw = r#"{
            "name": "Cisco CCNA Pack",
            "version": "1.0.0",
            "author": "NetOps",
            "syntax_rules": [{"name": "ospf", "pattern": "FULL/DR", "ansi_code": "1;32"}],
            "snippets": [{"id": "s1", "name": "OSPF", "category": "Cisco", "command": "show ip ospf neighbor"}]
        }"#;
        let pack = parse_extension_pack(raw).unwrap();
        assert_eq!(pack.name, "Cisco CCNA Pack");
        assert_eq!(pack.syntax_rules.len(), 1);
        assert_eq!(pack.snippets.len(), 1);
    }
}
