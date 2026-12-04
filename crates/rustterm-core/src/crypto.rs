//! Argon2id KEK + AES-256-GCM wrapped DEK credential vault (FR-104, NFR-002, NFR-003, NFR-007).

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
const EXPORT_MAGIC: &[u8; 4] = b"RTB1";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid master password or corrupted vault ciphertext")]
    InvalidMasterPassword,
    #[error("invalid encrypted bundle format")]
    InvalidBundleFormat,
    #[error("cryptographic failure: {0}")]
    CryptoFailure(String),
}

/// Key Encryption Key derived from Master Password via Argon2id.
/// Deliberately does not implement Debug to prevent accidental secret logging.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

/// Random 256-bit Data Encryption Key wrapped by MasterKey for O(1) password rotation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DataEncryptionKey([u8; 32]);

impl MasterKey {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl DataEncryptionKey {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn generate_dek() -> DataEncryptionKey {
    let mut dek = DataEncryptionKey([0u8; 32]);
    OsRng.fill_bytes(&mut dek.0);
    dek
}

pub fn derive_master_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<MasterKey, VaultError> {
    if password.is_empty() {
        return Err(VaultError::InvalidMasterPassword);
    }
    let mut mk = MasterKey([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut mk.0)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    Ok(mk)
}

fn aes_encrypt(raw_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cipher =
        Aes256Gcm::new_from_slice(raw_key).map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| VaultError::CryptoFailure(e.to_string()))?;

    let mut blob = Vec::with_capacity(NONCE_LEN + ct.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

fn aes_decrypt(raw_key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, VaultError> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(VaultError::InvalidMasterPassword);
    }
    let cipher =
        Aes256Gcm::new_from_slice(raw_key).map_err(|e| VaultError::CryptoFailure(e.to_string()))?;
    let nonce = Nonce::from_slice(&blob[..NONCE_LEN]);
    cipher
        .decrypt(nonce, &blob[NONCE_LEN..])
        .map_err(|_| VaultError::InvalidMasterPassword)
}

pub fn wrap_dek(kek: &MasterKey, dek: &DataEncryptionKey) -> Result<Vec<u8>, VaultError> {
    aes_encrypt(kek.as_bytes(), dek.as_bytes())
}

pub fn unwrap_dek(kek: &MasterKey, wrapped_blob: &[u8]) -> Result<DataEncryptionKey, VaultError> {
    let mut plain = aes_decrypt(kek.as_bytes(), wrapped_blob)?;
    if plain.len() != 32 {
        plain.zeroize();
        return Err(VaultError::InvalidMasterPassword);
    }
    let mut dek = DataEncryptionKey([0u8; 32]);
    dek.0.copy_from_slice(&plain);
    plain.zeroize();
    Ok(dek)
}

pub fn encrypt_secret(dek: &DataEncryptionKey, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    aes_encrypt(dek.as_bytes(), plaintext)
}

pub fn decrypt_secret(
    dek: &DataEncryptionKey,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    aes_decrypt(dek.as_bytes(), blob).map(Zeroizing::new)
}

/// Portable encrypted bundle format (`RTB1 || 16-byte salt || 12-byte nonce || ciphertext`)
/// used by NFR-007 and FR-409 profile export/import.
pub fn encrypt_export_bundle(passphrase: &str, payload: &[u8]) -> Result<Vec<u8>, VaultError> {
    let salt = generate_salt();
    let kek = derive_master_key(passphrase, &salt)?;
    let encrypted = aes_encrypt(kek.as_bytes(), payload)?;
    let mut out = Vec::with_capacity(EXPORT_MAGIC.len() + SALT_LEN + encrypted.len());
    out.extend_from_slice(EXPORT_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

pub fn decrypt_export_bundle(
    passphrase: &str,
    bundle: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if bundle.len() < EXPORT_MAGIC.len() + SALT_LEN + NONCE_LEN + 16 {
        return Err(VaultError::InvalidBundleFormat);
    }
    if &bundle[..4] != EXPORT_MAGIC {
        return Err(VaultError::InvalidBundleFormat);
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bundle[4..4 + SALT_LEN]);
    let kek = derive_master_key(passphrase, &salt)?;
    aes_decrypt(kek.as_bytes(), &bundle[4 + SALT_LEN..]).map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_dek_wrap_and_secret_encrypt_succeeds() {
        let salt = generate_salt();
        let kek = derive_master_key("SuperSecretMaster!2026", &salt).unwrap();
        let dek = generate_dek();
        let wrapped = wrap_dek(&kek, &dek).unwrap();
        let unwrapped = unwrap_dek(&kek, &wrapped).unwrap();

        let blob = encrypt_secret(&unwrapped, b"ssh-password-123").unwrap();
        assert_ne!(&blob, b"ssh-password-123");
        let plain = decrypt_secret(&dek, &blob).unwrap();
        assert_eq!(&*plain, b"ssh-password-123");
    }

    #[test]
    fn master_password_rotation_preserves_existing_secrets() {
        let salt1 = generate_salt();
        let _kek1 = derive_master_key("old-master-pass", &salt1).unwrap();
        let dek = generate_dek();
        let secret_blob = encrypt_secret(&dek, b"cisco-enable-secret").unwrap();

        // Rotate password by re-wrapping DEK only
        let salt2 = generate_salt();
        let kek2 = derive_master_key("new-master-pass!", &salt2).unwrap();
        let wrapped2 = wrap_dek(&kek2, &dek).unwrap();

        let recovered_dek = unwrap_dek(&kek2, &wrapped2).unwrap();
        assert_eq!(
            &*decrypt_secret(&recovered_dek, &secret_blob).unwrap(),
            b"cisco-enable-secret"
        );
    }

    #[test]
    fn wrong_password_returns_invalid_master_password() {
        let salt = generate_salt();
        let key1 = derive_master_key("correct-pass", &salt).unwrap();
        let key2 = derive_master_key("wrong-pass", &salt).unwrap();
        let dek = generate_dek();
        let wrapped = wrap_dek(&key1, &dek).unwrap();
        assert!(matches!(
            unwrap_dek(&key2, &wrapped),
            Err(VaultError::InvalidMasterPassword)
        ));
    }

    #[test]
    fn tampered_or_truncated_ciphertext_is_rejected() {
        let dek = generate_dek();
        let mut blob = encrypt_secret(&dek, b"secret").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        assert!(matches!(
            decrypt_secret(&dek, &blob),
            Err(VaultError::InvalidMasterPassword)
        ));
        assert!(matches!(
            decrypt_secret(&dek, b"short"),
            Err(VaultError::InvalidMasterPassword)
        ));
    }

    #[test]
    fn export_bundle_roundtrip_and_wrong_passphrase() {
        let payload = br#"{"sessions": [{"name": "SW-Core-01"}]}"#;
        let bundle = encrypt_export_bundle("team-export-2026", payload).unwrap();
        assert_eq!(
            &*decrypt_export_bundle("team-export-2026", &bundle).unwrap(),
            payload
        );
        assert!(matches!(
            decrypt_export_bundle("bad-pass", &bundle),
            Err(VaultError::InvalidMasterPassword)
        ));
        assert!(matches!(
            decrypt_export_bundle("team-export-2026", b"NOT_A_BUNDLE"),
            Err(VaultError::InvalidBundleFormat)
        ));
    }
}
