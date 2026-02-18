/// Anti-tamper file integrity verification.
///
/// Uses HMAC-SHA256 with the seed-derived key to verify that obfuscated
/// files haven't been modified after obfuscation.
///
/// Manifest verification reads `_vg_manifest.json` from the same directory
/// as the runtime, checks self-integrity, then verifies every listed file.

use std::collections::BTreeMap;
use sha2::Sha256;
use hmac::{Hmac, Mac};
use serde::Deserialize;

type HmacSha256 = Hmac<Sha256>;

/// Manifest structure matching the obfuscator's output.
#[derive(Deserialize)]
struct IntegrityManifest {
    #[allow(dead_code)]
    version: String,
    files: BTreeMap<String, String>,
    manifest_hmac: String,
}

/// Derive the integrity HMAC key from the seed_hash.
/// Must match the obfuscator's derivation: HMAC-SHA256(seed_hash, "integrity_hmac").
fn derive_integrity_key(seed_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(seed_hash)
        .expect("HMAC accepts any key size");
    mac.update(b"integrity_hmac");
    let result = mac.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result.into_bytes());
    key
}

/// Compute HMAC-SHA256 of data with the given key.
fn compute_hmac(data: &[u8], key: &[u8; 32]) -> String {
    let mut mac = HmacSha256::new_from_slice(key)
        .expect("HMAC accepts any key size");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Compute manifest-level HMAC over all file entries (must match obfuscator).
fn compute_manifest_hmac(file_hmacs: &BTreeMap<String, String>, key: &[u8; 32]) -> String {
    let mut mac = HmacSha256::new_from_slice(key)
        .expect("HMAC accepts any key size");
    for (path, hmac) in file_hmacs {
        mac.update(path.as_bytes());
        mac.update(b":");
        mac.update(hmac.as_bytes());
        mac.update(b"\n");
    }
    hex::encode(mac.finalize().into_bytes())
}

/// Verify the integrity manifest against files on disk.
///
/// `base_dir` is the directory containing _vg_manifest.json and the obfuscated files.
/// Returns Ok(()) if all files pass, Err with description on failure.
pub fn verify_manifest(base_dir: &str) -> Result<(), String> {
    let seed_hash = crate::loader::get_seed_hash_bytes()?;
    let key = derive_integrity_key(seed_hash);

    // Read and parse manifest
    let manifest_path = std::path::Path::new(base_dir).join("_vg_manifest.json");
    let manifest_data = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Cannot read manifest: {e}"))?;
    let manifest: IntegrityManifest = serde_json::from_str(&manifest_data)
        .map_err(|e| format!("Invalid manifest: {e}"))?;

    // Verify manifest self-integrity
    let expected_manifest_hmac = compute_manifest_hmac(&manifest.files, &key);
    if manifest.manifest_hmac != expected_manifest_hmac {
        return Err("Manifest self-integrity check failed — manifest may be tampered".into());
    }

    // Verify each file
    for (rel_path, expected_hmac) in &manifest.files {
        let file_path = std::path::Path::new(base_dir).join(rel_path);
        if !file_path.exists() {
            return Err(format!("Missing file: {rel_path}"));
        }
        let data = std::fs::read(&file_path)
            .map_err(|e| format!("Cannot read {rel_path}: {e}"))?;
        let actual_hmac = compute_hmac(&data, &key);
        if actual_hmac != *expected_hmac {
            return Err(format!("Integrity check failed for: {rel_path}"));
        }
    }

    Ok(())
}

/// Verify that a single file's HMAC matches the expected value.
pub fn verify_file_integrity(file_path: &str, expected_hex: &str) -> Result<bool, String> {
    let seed_hash = crate::loader::get_seed_hash_bytes()?;
    let key = derive_integrity_key(seed_hash);
    let data = std::fs::read(file_path)
        .map_err(|e| format!("Cannot read file {file_path}: {e}"))?;
    let actual = compute_hmac(&data, &key);
    Ok(actual == expected_hex)
}
