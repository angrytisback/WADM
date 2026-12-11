//! At-rest encryption for DNS provider credentials (AES-256-GCM).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use std::path::{Path, PathBuf};

/// Name of the key file inside the data directory.
pub const KEY_FILE_NAME: &str = ".wadm_dns_key";

pub struct CredentialCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for CredentialCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialCipher([REDACTED])")
    }
}

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

impl CredentialCipher {
    /// Loads the 32-byte key from `<data_dir>/.wadm_dns_key`, creating it
    /// (mode 0600) when absent. A key file of the wrong size is an error: it is
    /// never silently regenerated, which would orphan stored credentials.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        let path = Self::key_path(data_dir);
        let key = match std::fs::read(&path) {
            Ok(bytes) if bytes.len() == KEY_LEN => bytes,
            Ok(bytes) => {
                return Err(format!(
                    "DNS key file {} has {} bytes, expected {KEY_LEN}",
                    path.display(),
                    bytes.len()
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = vec![0u8; KEY_LEN];
                rand::thread_rng().fill_bytes(&mut key);
                write_new_key_file(&path, &key)?;
                key
            }
            Err(e) => return Err(format!("cannot read DNS key file: {e}")),
        };
        let cipher =
            Aes256Gcm::new_from_slice(&key).map_err(|e| format!("invalid DNS key: {e}"))?;
        Ok(Self { cipher })
    }

    pub fn key_path(data_dir: &Path) -> PathBuf {
        data_dir.join(KEY_FILE_NAME)
    }

    /// Returns `nonce || ciphertext`. `aad` binds the ciphertext to its context.
    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                &Nonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| "credential encryption failed".to_string())?;
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
        if blob.len() <= NONCE_LEN {
            return Err("stored credential is truncated".to_string());
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| "bad nonce".to_string())?;
        self.cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                "stored credential cannot be decrypted (wrong key or tampered)".to_string()
            })
    }
}

fn write_new_key_file(path: &Path, key: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("cannot create DNS key file: {e}"))?;
    file.write_all(key)
        .map_err(|e| format!("cannot write DNS key file: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_shows_key_material() {
        let dir = tempfile::tempdir().unwrap();
        let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
        assert_eq!(format!("{cipher:?}"), "CredentialCipher([REDACTED])");
    }

    #[test]
    fn unreadable_key_path_is_reported_as_a_read_error_not_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the key file should be: reading fails with a non-NotFound error.
        std::fs::create_dir(CredentialCipher::key_path(dir.path())).unwrap();
        let err = CredentialCipher::load_or_create(dir.path()).unwrap_err();
        assert!(err.contains("cannot read DNS key file"), "{err}");
    }

    #[test]
    fn cipher_round_trips_and_uses_fresh_nonce() {
        let dir = tempfile::tempdir().unwrap();
        let cipher = CredentialCipher::load_or_create(dir.path()).unwrap();
        let a = cipher.encrypt(b"cf-token-123", b"cloudflare").unwrap();
        let b = cipher.encrypt(b"cf-token-123", b"cloudflare").unwrap();
        assert_ne!(a, b, "a fresh nonce must make ciphertexts differ");
        assert!(!a.windows(12).any(|w| w == b"cf-token-123"));
        assert_eq!(cipher.decrypt(&a, b"cloudflare").unwrap(), b"cf-token-123");
    }

    #[test]
    fn wrong_key_or_wrong_aad_fails_to_decrypt() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let c1 = CredentialCipher::load_or_create(d1.path()).unwrap();
        let c2 = CredentialCipher::load_or_create(d2.path()).unwrap();
        let blob = c1.encrypt(b"secret", b"cloudflare").unwrap();
        assert!(c2.decrypt(&blob, b"cloudflare").is_err());
        assert!(c1.decrypt(&blob, b"other-provider").is_err());
        assert!(
            c1.decrypt(&blob[..5], b"cloudflare").is_err(),
            "truncated blob"
        );
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_created_with_mode_0600_and_reused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let c1 = CredentialCipher::load_or_create(dir.path()).unwrap();
        let path = CredentialCipher::key_path(dir.path());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 32);
        let blob = c1.encrypt(b"x", b"a").unwrap();
        let c2 = CredentialCipher::load_or_create(dir.path()).unwrap();
        assert_eq!(
            c2.decrypt(&blob, b"a").unwrap(),
            b"x",
            "second load must reuse the key"
        );
    }

    #[test]
    fn corrupt_key_file_is_rejected_not_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(CredentialCipher::key_path(dir.path()), b"short").unwrap();
        assert!(CredentialCipher::load_or_create(dir.path()).is_err());
    }
}
