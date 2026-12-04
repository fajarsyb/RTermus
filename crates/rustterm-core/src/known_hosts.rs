//! Jump-host-scoped TOFU SSH host key verification & MITM detection (FR-106, FR-109).

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::{Store, StoreError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum HostKeyDecision {
    Trusted,
    Unknown {
        jump_chain_hash: String,
        host_port: String,
        key_type: String,
        fingerprint_sha256: String,
    },
    Mismatch {
        jump_chain_hash: String,
        host_port: String,
        expected: String,
        actual: String,
    },
}

/// Deterministic SHA-256 scope key for a sequence of jump hosts.
/// Direct connections use empty string `""`.
pub fn compute_jump_chain_hash(jump_chain: &[String]) -> String {
    if jump_chain.is_empty() {
        return String::new();
    }
    let mut hasher = Sha256::new();
    for hop in jump_chain {
        hasher.update(hop.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Formats raw SSH public key bytes into standard OpenSSH `SHA256:<base64-no-pad>`.
pub fn format_sha256_fingerprint(raw_key_bytes: &[u8]) -> String {
    let digest = Sha256::digest(raw_key_bytes);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

pub fn verify_host_key(
    store: &Store,
    jump_chain: &[String],
    host_port: &str,
    key_type: &str,
    raw_key_bytes: &[u8],
) -> Result<HostKeyDecision, StoreError> {
    let chain_hash = compute_jump_chain_hash(jump_chain);
    let actual = format_sha256_fingerprint(raw_key_bytes);

    match store.get_known_host(&chain_hash, host_port)? {
        None => Ok(HostKeyDecision::Unknown {
            jump_chain_hash: chain_hash,
            host_port: host_port.to_string(),
            key_type: key_type.to_string(),
            fingerprint_sha256: actual,
        }),
        Some(existing) if existing.fingerprint_sha256 == actual => Ok(HostKeyDecision::Trusted),
        Some(existing) => Ok(HostKeyDecision::Mismatch {
            jump_chain_hash: chain_hash,
            host_port: host_port.to_string(),
            expected: existing.fingerprint_sha256,
            actual,
        }),
    }
}

pub fn trust_host_key(
    store: &Store,
    jump_chain: &[String],
    host_port: &str,
    key_type: &str,
    raw_key_bytes: &[u8],
) -> Result<String, StoreError> {
    let chain_hash = compute_jump_chain_hash(jump_chain);
    let fp = format_sha256_fingerprint(raw_key_bytes);
    store.save_known_host(&chain_hash, host_port, key_type, &fp)?;
    Ok(fp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tofu_unknown_then_trusted_then_mismatch_blocks() {
        let store = Store::open_in_memory().unwrap();
        let key_a = b"host-key-bytes-v1";
        let key_b = b"host-key-bytes-mitm";

        assert!(matches!(
            verify_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", key_a).unwrap(),
            HostKeyDecision::Unknown { .. }
        ));

        trust_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", key_a).unwrap();

        assert!(matches!(
            verify_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", key_a).unwrap(),
            HostKeyDecision::Trusted
        ));

        assert!(matches!(
            verify_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", key_b).unwrap(),
            HostKeyDecision::Mismatch { .. }
        ));
    }

    #[test]
    fn overlapping_private_ips_behind_different_jump_hosts_do_not_collide() {
        let store = Store::open_in_memory().unwrap();
        let bastion_a = vec!["bastion-a.corp:22".to_string()];
        let bastion_b = vec!["bastion-b.corp:22".to_string()];

        trust_host_key(&store, &bastion_a, "10.0.0.1:22", "ssh-ed25519", b"key-site-a").unwrap();
        trust_host_key(&store, &bastion_b, "10.0.0.1:22", "ssh-ed25519", b"key-site-b").unwrap();

        assert_eq!(
            verify_host_key(&store, &bastion_a, "10.0.0.1:22", "ssh-ed25519", b"key-site-a").unwrap(),
            HostKeyDecision::Trusted
        );
        assert_eq!(
            verify_host_key(&store, &bastion_b, "10.0.0.1:22", "ssh-ed25519", b"key-site-b").unwrap(),
            HostKeyDecision::Trusted
        );
    }

    #[test]
    fn removing_known_host_allows_legitimate_key_rotation() {
        let store = Store::open_in_memory().unwrap();
        trust_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", b"old-key").unwrap();
        assert!(store.remove_known_host("", "10.0.0.1:22").unwrap());
        assert!(matches!(
            verify_host_key(&store, &[], "10.0.0.1:22", "ssh-ed25519", b"rotated-key").unwrap(),
            HostKeyDecision::Unknown { .. }
        ));
    }
}
