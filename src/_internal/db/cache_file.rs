//! On-disk `.safe-migrate.cache` reader and writer with optional XChaCha20-Poly1305 AEAD encryption.
//!
//! Handles framing, magic header verification, key resolution (`SAFE_MIGRATE_CACHE_KEY` or `.env`),
//! and legacy format detection.

use anyhow::{Context, Result, anyhow, bail};
#[cfg(any(feature = "sync", test))]
use chacha20poly1305::aead::Generate;
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use std::fs::File;
use std::io::Read;
use std::path::Path;
#[cfg(any(feature = "sync", test))]
use zeroize::Zeroize;
use zeroize::Zeroizing;

pub(crate) const CACHE_KEY_ENV: &str = "SAFE_MIGRATE_CACHE_KEY";
pub(crate) const MAX_CACHE_FILE_BYTES: u64 = 64 * 1024 * 1024;
// Not AEAD-bound: a modified marker fails the format check, and binding it
// would not detect a cache transplanted from another database because offline
// loading has no independent database identity to compare against.
const ENCRYPTED_CACHE_MAGIC: &[u8] = b"SMENC001";
const NONCE_LENGTH: usize = 24;

pub(crate) fn read_cache_bytes(cache_path: &Path) -> Result<Vec<u8>> {
    read_cache_bytes_with_limit(cache_path, MAX_CACHE_FILE_BYTES)
}

const MAX_INITIAL_READ_CAPACITY: u64 = 1024 * 1024;

#[cfg(unix)]
fn open_cache_file_no_follow(cache_path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    // Open atomically with O_NOFOLLOW | O_NONBLOCK so a symlink swap cannot
    // race the check and a FIFO cannot block before the regular-file check.
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(cache_path)
    {
        Ok(file) => Ok(file),
        Err(err)
            if err.raw_os_error() == Some(libc::ELOOP)
                || std::fs::symlink_metadata(cache_path)
                    .is_ok_and(|meta| meta.file_type().is_symlink()) =>
        {
            bail!(
                "Refusing to read cache file through symlink: {}",
                cache_path.display()
            );
        }
        Err(err) => {
            Err(err).with_context(|| format!("Failed to read cache file: {}", cache_path.display()))
        }
    }
}

#[cfg(not(unix))]
fn open_cache_file_no_follow(cache_path: &Path) -> Result<File> {
    let link_metadata = std::fs::symlink_metadata(cache_path)
        .with_context(|| format!("Failed to read cache file: {}", cache_path.display()))?;
    if link_metadata.file_type().is_symlink() {
        bail!(
            "Refusing to read cache file through symlink: {}",
            cache_path.display()
        );
    }
    if !link_metadata.file_type().is_file() {
        bail!("Cache path is not a regular file: {}", cache_path.display());
    }
    File::open(cache_path)
        .with_context(|| format!("Failed to read cache file: {}", cache_path.display()))
}

fn read_cache_bytes_with_limit(cache_path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = open_cache_file_no_follow(cache_path)?;
    let metadata = file
        .metadata()
        .with_context(|| format!("Failed to inspect cache file: {}", cache_path.display()))?;
    if !metadata.is_file() {
        bail!("Cache path is not a regular file: {}", cache_path.display());
    }
    // Cap upfront allocation so a sparse file cannot force a 64 MiB allocation
    // before any bytes are read.
    let initial_capacity = metadata.len().min(max_bytes).min(MAX_INITIAL_READ_CAPACITY) as usize;
    let mut bytes = Vec::with_capacity(initial_capacity);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("Failed to read cache file: {}", cache_path.display()))?;
    if bytes.len() as u64 > max_bytes {
        bail!(
            "Cache file '{}' exceeds the {} MiB encoded-size limit",
            cache_path.display(),
            max_bytes / (1024 * 1024)
        );
    }
    Ok(bytes)
}

/// Identifies the safe-migrate encryption envelope without attempting to
/// decrypt it. This supports safe metadata inspection without exposing key
/// material or payload contents.
pub(crate) fn is_encrypted_cache_bytes(cache_bytes: &[u8]) -> bool {
    cache_bytes.starts_with(ENCRYPTED_CACHE_MAGIC)
}

/// Encrypts an encoded cache when cache encryption is enabled. The on-disk
/// envelope includes only a format marker and random nonce; the authenticated
/// ciphertext contains all cache metadata.
#[cfg(any(feature = "sync", test))]
pub(crate) fn protect_cache_bytes(
    cache_bytes: Vec<u8>,
    encryption_enabled: bool,
) -> Result<Vec<u8>> {
    if !encryption_enabled {
        return Ok(cache_bytes);
    }

    let cipher = cipher_from_environment()?;
    encrypt_cache_bytes(cache_bytes, &cipher)
}

#[cfg(any(feature = "sync", test))]
pub(crate) fn protect_cache_bytes_with_key(
    cache_bytes: Vec<u8>,
    key: &[u8; 32],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("Cache encryption key must contain exactly 32 bytes"))?;
    encrypt_cache_bytes(cache_bytes, &cipher)
}

#[cfg(any(feature = "sync", test))]
fn encrypt_cache_bytes(mut cache_bytes: Vec<u8>, cipher: &XChaCha20Poly1305) -> Result<Vec<u8>> {
    let nonce = XNonce::generate();
    let encrypted = cipher.encrypt(&nonce, cache_bytes.as_ref());
    cache_bytes.zeroize();
    let ciphertext = encrypted.map_err(|_| anyhow!("Failed to encrypt cache payload"))?;

    let mut envelope =
        Vec::with_capacity(ENCRYPTED_CACHE_MAGIC.len() + NONCE_LENGTH + ciphertext.len());
    envelope.extend_from_slice(ENCRYPTED_CACHE_MAGIC);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

#[cfg(any(feature = "sync", test))]
pub(crate) fn validate_cache_encryption_configuration(encryption_enabled: bool) -> Result<()> {
    if encryption_enabled {
        cipher_from_environment()?;
    }
    Ok(())
}

/// Returns plaintext encoded cache bytes. Encrypted files require both an
/// enabled configuration and the environment-only key; authentication failures
/// intentionally do not distinguish a wrong key from modified ciphertext.
pub(crate) fn unprotect_cache_bytes(
    cache_bytes: Vec<u8>,
    encryption_enabled: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    if !is_encrypted_cache_bytes(&cache_bytes) {
        if encryption_enabled {
            bail!(
                "Cache file is not encrypted, but cache_encryption = true. Run `safe-migrate sync` to create an encrypted cache."
            );
        }
        return Ok(Zeroizing::new(cache_bytes));
    }

    if !encryption_enabled {
        bail!(
            "Cache file is encrypted. Set cache_encryption = true and provide {} to read it.",
            CACHE_KEY_ENV
        );
    }

    let cipher = cipher_from_environment()?;
    decrypt_cache_bytes(cache_bytes, &cipher)
}

pub(crate) fn unprotect_cache_bytes_with_key(
    cache_bytes: Vec<u8>,
    key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    if !is_encrypted_cache_bytes(&cache_bytes) {
        bail!("Cache file is not encrypted, but an encryption key was provided");
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("Cache encryption key must contain exactly 32 bytes"))?;
    decrypt_cache_bytes(cache_bytes, &cipher)
}

fn decrypt_cache_bytes(
    cache_bytes: Vec<u8>,
    cipher: &XChaCha20Poly1305,
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce_end = ENCRYPTED_CACHE_MAGIC.len() + NONCE_LENGTH;
    if cache_bytes.len() <= nonce_end {
        bail!("Encrypted cache file is truncated");
    }

    let nonce = XNonce::try_from(&cache_bytes[ENCRYPTED_CACHE_MAGIC.len()..nonce_end])
        .map_err(|_| anyhow!("Encrypted cache has an invalid nonce"))?;
    cipher
        .decrypt(&nonce, &cache_bytes[nonce_end..])
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("Failed to decrypt cache: key is incorrect or the file was modified"))
}

fn cipher_from_environment() -> Result<XChaCha20Poly1305> {
    let raw_key = Zeroizing::new(std::env::var(CACHE_KEY_ENV).with_context(|| {
        format!(
            "{} must contain a 64-character hexadecimal key when cache_encryption is enabled",
            CACHE_KEY_ENV
        )
    })?);
    let key = decode_hex_key(raw_key.trim())?;
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .map_err(|_| anyhow!("{} must contain exactly 32 key bytes", CACHE_KEY_ENV))
}

pub(crate) fn decode_hex_key(input: &str) -> Result<Zeroizing<[u8; 32]>> {
    if input.len() != 64 {
        bail!("Cache encryption key must be exactly 64 hexadecimal characters");
    }

    let mut key = Zeroizing::new([0u8; 32]);
    for (index, byte) in key.iter_mut().enumerate() {
        let offset = index * 2;
        let high = hex_nibble(input.as_bytes()[offset])?;
        let low = hex_nibble(input.as_bytes()[offset + 1])?;
        *byte = (high << 4) | low;
    }
    Ok(key)
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => bail!("Cache encryption key must contain only hexadecimal characters"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::_internal::test_support::EnvironmentValueGuard;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn with_test_key(test: impl FnOnce()) {
        let _guard = EnvironmentValueGuard::set(CACHE_KEY_ENV, &"42".repeat(32));
        test();
    }

    #[test]
    fn decode_hex_key_requires_exact_hex_key_material() {
        assert!(decode_hex_key(&"a1".repeat(32)).is_ok());
        assert!(decode_hex_key("not-a-key").is_err());
        assert!(decode_hex_key(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn cache_file_reader_rejects_data_beyond_its_limit() {
        let mut cache = NamedTempFile::new().unwrap();
        cache.write_all(b"12345").unwrap();

        let error = read_cache_bytes_with_limit(cache.path(), 4).unwrap_err();
        assert!(error.to_string().contains("encoded-size limit"));
    }

    #[test]
    fn encrypted_cache_round_trip_authenticates_the_payload() {
        with_test_key(|| {
            let plaintext = b"cache payload".to_vec();
            let encrypted = protect_cache_bytes(plaintext.clone(), true).unwrap();
            assert_ne!(encrypted, plaintext);
            assert_eq!(
                unprotect_cache_bytes(encrypted.clone(), true)
                    .unwrap()
                    .as_slice(),
                plaintext
            );

            let mut modified = encrypted;
            let last = modified.len() - 1;
            modified[last] ^= 1;
            assert!(unprotect_cache_bytes(modified, true).is_err());
        });
    }

    #[test]
    fn encrypted_cache_rejects_tampered_envelope_metadata() {
        let key = decode_hex_key(&"42".repeat(32)).unwrap();
        let encrypted = protect_cache_bytes_with_key(b"cache payload".to_vec(), &key).unwrap();

        let mut tampered_magic = encrypted.clone();
        tampered_magic[0] ^= 1;
        assert!(unprotect_cache_bytes_with_key(tampered_magic, &key).is_err());

        let mut tampered_nonce = encrypted;
        tampered_nonce[ENCRYPTED_CACHE_MAGIC.len()] ^= 1;
        assert!(unprotect_cache_bytes_with_key(tampered_nonce, &key).is_err());
    }

    #[test]
    fn explicit_key_round_trip_does_not_require_process_environment() {
        let key = decode_hex_key(&"42".repeat(32)).unwrap();
        let plaintext = b"cache payload".to_vec();
        let encrypted = protect_cache_bytes_with_key(plaintext.clone(), &key).unwrap();

        assert_eq!(
            unprotect_cache_bytes_with_key(encrypted, &key)
                .unwrap()
                .as_slice(),
            plaintext
        );
    }

    #[test]
    fn encryption_required_rejects_plaintext_cache_bytes() {
        let error = unprotect_cache_bytes(b"plaintext cache".to_vec(), true)
            .expect_err("encryption-enabled configuration must reject plaintext caches");
        assert!(error.to_string().contains("not encrypted"));
    }

    #[test]
    fn encryption_configuration_is_validated_without_payload_processing() {
        let _guard = EnvironmentValueGuard::set(CACHE_KEY_ENV, "not-a-key");
        let error = validate_cache_encryption_configuration(true).unwrap_err();
        assert!(error.to_string().contains("64 hexadecimal characters"));
        assert!(validate_cache_encryption_configuration(false).is_ok());
    }

    #[test]
    fn cache_file_reader_rejects_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let dir_err = read_cache_bytes_with_limit(dir.path(), 1024).unwrap_err();
        assert!(dir_err.to_string().contains("not a regular file"));

        #[cfg(unix)]
        {
            let target = dir.path().join("real.cache");
            std::fs::write(&target, b"cache").unwrap();
            let link = dir.path().join("link.cache");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let link_err = read_cache_bytes_with_limit(&link, 1024).unwrap_err();
            assert!(link_err.to_string().contains("symlink"));
        }
    }
}
