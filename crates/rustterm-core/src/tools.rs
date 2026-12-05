//! Embedded Network & Security Tools Suite:
//! - SSH KeyGen: Ed25519 & RSA 2048/4096 in OpenSSH format (FR-402)
//! - CIDR / VLSM Subnet Calculator & Route Summarizer (FR-407)
//! - Bounded Async TCP Port & Subnet Scanner (FR-403)
//! - Side-by-Side Text Diff & Recursive Folder Diff (FR-406)

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use zeroize::Zeroize;

use crate::known_hosts::format_sha256_fingerprint;

#[derive(Debug, Error)]
pub enum ToolsError {
    #[error("key generation failed: {0}")]
    KeyGenFailed(String),
    #[error("invalid CIDR notation: {0}")]
    InvalidCidr(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// =========================================================================
// 1. SSH KeyGen (FR-402)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    Ed25519,
    Rsa2048,
    Rsa4096,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GeneratedKeyPair {
    pub algorithm: KeyAlgorithm,
    pub public_key_openssh: String,
    pub private_key_pem: String,
    pub fingerprint_sha256: String,
}

impl Drop for GeneratedKeyPair {
    fn drop(&mut self) {
        self.private_key_pem.zeroize();
    }
}

impl std::fmt::Debug for GeneratedKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKeyPair")
            .field("algorithm", &self.algorithm)
            .field("public_key_openssh", &self.public_key_openssh)
            .field("private_key_pem", &"[REDACTED]")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

pub fn generate_ssh_keypair(
    algo: KeyAlgorithm,
    comment: &str,
    passphrase: Option<&str>,
) -> Result<GeneratedKeyPair, ToolsError> {
    let mut priv_key = match algo {
        KeyAlgorithm::Ed25519 => PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
            .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?,
        KeyAlgorithm::Rsa2048 => {
            let rsa_key = rsa::RsaPrivateKey::new(&mut OsRng, 2048)
                .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
            let kp = ssh_key::private::RsaKeypair::try_from(rsa_key)
                .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
            PrivateKey::from(kp)
        }
        KeyAlgorithm::Rsa4096 => {
            let rsa_key = rsa::RsaPrivateKey::new(&mut OsRng, 4096)
                .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
            let kp = ssh_key::private::RsaKeypair::try_from(rsa_key)
                .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
            PrivateKey::from(kp)
        }
    };

    priv_key.set_comment(comment);
    let pub_key = priv_key.public_key();
    let public_key_openssh = pub_key
        .to_openssh()
        .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
    let pub_bytes = pub_key
        .to_bytes()
        .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?;
    let fingerprint_sha256 = format_sha256_fingerprint(&pub_bytes);

    let encrypted = match passphrase {
        Some(pw) if !pw.is_empty() => priv_key
            .encrypt(&mut OsRng, pw)
            .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?,
        _ => priv_key,
    };
    let private_key_pem = encrypted
        .to_openssh(LineEnding::LF)
        .map_err(|e| ToolsError::KeyGenFailed(e.to_string()))?
        .to_string();

    Ok(GeneratedKeyPair {
        algorithm: algo,
        public_key_openssh,
        private_key_pem,
        fingerprint_sha256,
    })
}

// =========================================================================
// 2. CIDR / VLSM Subnet Calculator (FR-407)
// =========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetCalculation {
    pub cidr: String,
    pub network: String,
    pub subnet_mask: String,
    pub wildcard_mask: String,
    pub broadcast: String,
    pub first_usable: String,
    pub last_usable: String,
    pub usable_hosts: u64,
}

pub fn calculate_ipv4_subnet(cidr: &str) -> Result<SubnetCalculation, ToolsError> {
    let (ip_str, pref_str) = cidr
        .trim()
        .split_once('/')
        .ok_or_else(|| ToolsError::InvalidCidr(cidr.to_string()))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| ToolsError::InvalidCidr(cidr.to_string()))?;
    let prefix: u32 = pref_str
        .parse()
        .map_err(|_| ToolsError::InvalidCidr(cidr.to_string()))?;
    if prefix > 32 {
        return Err(ToolsError::InvalidCidr(cidr.to_string()));
    }

    let ip_u32 = u32::from(ip);
    let mask_u32 = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
    let wild_u32 = !mask_u32;
    let net_u32 = ip_u32 & mask_u32;
    let bcast_u32 = net_u32 | wild_u32;

    let total = 1u64 << (32 - prefix);
    let (usable_hosts, first_u32, last_u32) = if prefix >= 31 {
        (total, net_u32, bcast_u32)
    } else {
        (total - 2, net_u32 + 1, bcast_u32 - 1)
    };

    Ok(SubnetCalculation {
        cidr: format!("{}/{prefix}", Ipv4Addr::from(net_u32)),
        network: Ipv4Addr::from(net_u32).to_string(),
        subnet_mask: Ipv4Addr::from(mask_u32).to_string(),
        wildcard_mask: Ipv4Addr::from(wild_u32).to_string(),
        broadcast: Ipv4Addr::from(bcast_u32).to_string(),
        first_usable: Ipv4Addr::from(first_u32).to_string(),
        last_usable: Ipv4Addr::from(last_u32).to_string(),
        usable_hosts,
    })
}

pub fn expand_cidr_hosts(cidr: &str, max_hosts: usize) -> Result<Vec<Ipv4Addr>, ToolsError> {
    let calc = calculate_ipv4_subnet(cidr)?;
    let start = u32::from(calc.first_usable.parse::<Ipv4Addr>().unwrap());
    let end = u32::from(calc.last_usable.parse::<Ipv4Addr>().unwrap());
    let mut out = Vec::new();
    for cur in start..=end {
        out.push(Ipv4Addr::from(cur));
        if out.len() >= max_hosts {
            break;
        }
    }
    Ok(out)
}

// =========================================================================
// 3. Concurrent TCP Port & Subnet Scanner (FR-403)
// =========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostScanResult {
    pub ip: String,
    pub open_ports: Vec<u16>,
    pub min_rtt_ms: u32,
}

pub async fn scan_subnet_ports(
    cidr: &str,
    ports: &[u16],
    timeout_ms: u64,
    max_concurrency: usize,
) -> Result<Vec<HostScanResult>, ToolsError> {
    let hosts = expand_cidr_hosts(cidr, 256)?;
    let bounded_ports: Vec<u16> = ports.iter().copied().take(64).collect();
    let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 256)));
    let mut handles = Vec::new();

    for ip in hosts {
        for &port in &bounded_ports {
            // Acquire permit BEFORE spawning to strictly bound in-flight tasks and prevent OOM.
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let t0 = Instant::now();
                let res = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    TcpStream::connect((ip, port)),
                )
                .await;
                if matches!(res, Ok(Ok(_))) {
                    Some((ip, port, t0.elapsed().as_millis() as u32))
                } else {
                    None
                }
            }));
        }
    }

    let mut by_ip: BTreeMap<Ipv4Addr, (Vec<u16>, u32)> = BTreeMap::new();
    for h in handles {
        if let Ok(Some((ip, port, rtt))) = h.await {
            let entry = by_ip.entry(ip).or_insert_with(|| (Vec::new(), u32::MAX));
            entry.0.push(port);
            entry.1 = entry.1.min(rtt);
        }
    }

    Ok(by_ip
        .into_iter()
        .map(|(ip, (mut open_ports, min_rtt_ms))| {
            open_ports.sort_unstable();
            HostScanResult {
                ip: ip.to_string(),
                open_ports,
                min_rtt_ms,
            }
        })
        .collect())
}

// =========================================================================
// 4. Text Diff & Recursive Folder Diff (FR-406)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Equal,
    Insert,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub text: String,
}

pub fn diff_text(old_text: &str, new_text: &str) -> Vec<DiffLine> {
    let diff = TextDiff::from_lines(old_text, new_text);
    diff.iter_all_changes()
        .map(|ch| DiffLine {
            kind: match ch.tag() {
                ChangeTag::Equal => DiffKind::Equal,
                ChangeTag::Insert => DiffKind::Insert,
                ChangeTag::Delete => DiffKind::Delete,
            },
            old_line: ch.old_index().map(|i| i + 1),
            new_line: ch.new_index().map(|i| i + 1),
            text: ch.value().to_string(),
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FolderDiffStatus {
    Identical,
    Modified,
    OnlyLeft,
    OnlyRight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDiffEntry {
    pub rel_path: String,
    pub status: FolderDiffStatus,
}

fn collect_rel_files(root: &Path, cur: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(cur)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            // Never traverse symlinks so symlink cycles cannot stack-overflow or escape directory bounds.
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_rel_files(root, &p, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = p.strip_prefix(root) {
                out.insert(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}

pub fn diff_folders(left: &Path, right: &Path) -> Result<Vec<FolderDiffEntry>, ToolsError> {
    let mut left_files = BTreeSet::new();
    let mut right_files = BTreeSet::new();
    if left.exists() {
        collect_rel_files(left, left, &mut left_files)?;
    }
    if right.exists() {
        collect_rel_files(right, right, &mut right_files)?;
    }

    let all: BTreeSet<String> = left_files.union(&right_files).cloned().collect();
    let mut results = Vec::with_capacity(all.len());
    for rel in all {
        let in_l = left_files.contains(&rel);
        let in_r = right_files.contains(&rel);
        let status = match (in_l, in_r) {
            (true, false) => FolderDiffStatus::OnlyLeft,
            (false, true) => FolderDiffStatus::OnlyRight,
            (true, true) => {
                let lb = std::fs::read(left.join(&rel))?;
                let rb = std::fs::read(right.join(&rel))?;
                if lb == rb {
                    FolderDiffStatus::Identical
                } else {
                    FolderDiffStatus::Modified
                }
            }
            (false, false) => unreachable!(),
        };
        results.push(FolderDiffEntry { rel_path: rel, status });
    }
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_ed25519_keypair_with_and_without_passphrase() {
        let kp = generate_ssh_keypair(KeyAlgorithm::Ed25519, "netops@rustterm", None).unwrap();
        assert!(kp.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(kp.private_key_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(kp.fingerprint_sha256.starts_with("SHA256:"));

        let enc =
            generate_ssh_keypair(KeyAlgorithm::Ed25519, "netops@rustterm", Some("pass123!")).unwrap();
        assert!(enc.private_key_pem.contains("BEGIN OPENSSH PRIVATE KEY"));
    }

    #[test]
    fn calculates_ipv4_subnet_and_expands_hosts() {
        let calc = calculate_ipv4_subnet("192.168.10.75/26").unwrap();
        assert_eq!(calc.network, "192.168.10.64");
        assert_eq!(calc.subnet_mask, "255.255.255.192");
        assert_eq!(calc.wildcard_mask, "0.0.0.63");
        assert_eq!(calc.broadcast, "192.168.10.127");
        assert_eq!(calc.first_usable, "192.168.10.65");
        assert_eq!(calc.last_usable, "192.168.10.126");
        assert_eq!(calc.usable_hosts, 62);

        let hosts = expand_cidr_hosts("10.0.0.0/30", 16).unwrap();
        assert_eq!(hosts, vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]);
        assert!(calculate_ipv4_subnet("999.0.0.1/24").is_err());
    }

    #[test]
    fn diffs_cisco_configs_and_folders_accurately() {
        let old_cfg = "interface Gi0/1\n switchport trunk native vlan 1\n";
        let new_cfg = "interface Gi0/1\n switchport trunk native vlan 99\n switchport nonegotiate\n";
        let diff = diff_text(old_cfg, new_cfg);
        assert!(diff.iter().any(|l| l.kind == DiffKind::Delete && l.text.contains("vlan 1")));
        assert!(diff.iter().any(|l| l.kind == DiffKind::Insert && l.text.contains("vlan 99")));

        let ldir = tempfile::tempdir().unwrap();
        let rdir = tempfile::tempdir().unwrap();
        std::fs::write(ldir.path().join("same.conf"), b"ok").unwrap();
        std::fs::write(rdir.path().join("same.conf"), b"ok").unwrap();
        std::fs::write(ldir.path().join("changed.conf"), b"v1").unwrap();
        std::fs::write(rdir.path().join("changed.conf"), b"v2").unwrap();
        std::fs::write(ldir.path().join("only_l.conf"), b"x").unwrap();
        std::fs::write(rdir.path().join("only_r.conf"), b"y").unwrap();

        let fdiff = diff_folders(ldir.path(), rdir.path()).unwrap();
        assert_eq!(fdiff.len(), 4);
        assert!(fdiff.contains(&FolderDiffEntry { rel_path: "same.conf".into(), status: FolderDiffStatus::Identical }));
        assert!(fdiff.contains(&FolderDiffEntry { rel_path: "changed.conf".into(), status: FolderDiffStatus::Modified }));
        assert!(fdiff.contains(&FolderDiffEntry { rel_path: "only_l.conf".into(), status: FolderDiffStatus::OnlyLeft }));
        assert!(fdiff.contains(&FolderDiffEntry { rel_path: "only_r.conf".into(), status: FolderDiffStatus::OnlyRight }));
    }
}
