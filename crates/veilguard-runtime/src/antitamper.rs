/// Anti-tamper file integrity verification.
///
/// Uses HMAC-SHA256 with the seed-derived key to verify that obfuscated
/// files haven't been modified after obfuscation.

use sha2::Sha256;
use hmac::{Hmac, Mac};

type HmacSha256 = Hmac<Sha256>;

/// Compute HMAC-SHA256 of a file's contents using the stored seed hash.
pub fn compute_file_hmac(file_path: &str, key: &[u8; 32]) -> Result<String, String> {
    let data = std::fs::read(file_path)
        .map_err(|e| format!("Cannot read file {file_path}: {e}"))?;

    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| format!("HMAC init error: {e}"))?;
    mac.update(&data);
    let result = mac.finalize();

    Ok(hex::encode(result.into_bytes()))
}

/// Verify that a file's HMAC matches the expected value.
pub fn verify_file_integrity(file_path: &str, expected_hex: &str) -> Result<bool, String> {
    // Use a fixed key for now — in production this comes from the seed
    let key = crate::loader::get_integrity_key()?;
    let actual = compute_file_hmac(file_path, &key)?;
    Ok(actual == expected_hex)
}
