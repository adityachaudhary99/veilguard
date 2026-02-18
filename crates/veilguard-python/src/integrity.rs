/// Output integrity manifest.
///
/// After all obfuscated files are written, computes HMAC-SHA256 of each file
/// and writes `_vg_manifest.json` with file→HMAC mappings. The runtime can
/// verify this manifest on startup to detect tampered files.

use std::collections::BTreeMap;
use std::path::Path;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use veilguard_core::ProjectSeed;

type HmacSha256 = Hmac<Sha256>;

/// Derive integrity HMAC key from the seed_hash.
/// Must match the runtime's derivation: HMAC-SHA256(seed_hash, "integrity_hmac").
fn derive_integrity_key(seed_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(seed_hash).expect("HMAC accepts any key size");
    mac.update(b"integrity_hmac");
    let result = mac.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result.into_bytes());
    key
}

/// Manifest structure written to _vg_manifest.json.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct IntegrityManifest {
    /// VeilGuard version that generated this manifest
    pub version: String,
    /// HMAC of each file (relative path → hex HMAC)
    pub files: BTreeMap<String, String>,
    /// HMAC of the entire files map (for manifest self-integrity)
    pub manifest_hmac: String,
}

/// Generate and write an integrity manifest for all files in the output directory.
pub fn write_integrity_manifest(
    output_dir: &Path,
    seed: &ProjectSeed,
) -> anyhow::Result<()> {
    // Derive integrity key from seed_hash (same chain the runtime uses)
    let seed_hash = seed.derive_key("runtime_auth");
    let hmac_key = derive_integrity_key(&seed_hash);

    // Collect all .py files in output dir recursively
    let mut file_hmacs = BTreeMap::new();
    collect_file_hmacs(output_dir, output_dir, &hmac_key, &mut file_hmacs)?;

    // Compute manifest-level HMAC (over the sorted file→hmac pairs)
    let manifest_hmac = compute_manifest_hmac(&file_hmacs, &hmac_key);

    let manifest = IntegrityManifest {
        version: env!("CARGO_PKG_VERSION").to_string(),
        files: file_hmacs,
        manifest_hmac,
    };

    let manifest_path = output_dir.join("_vg_manifest.json");
    let json = serde_json::to_string_pretty(&manifest)?;
    std::fs::write(&manifest_path, json)?;

    Ok(())
}

/// Recursively compute HMAC-SHA256 for each .py file in a directory.
fn collect_file_hmacs(
    dir: &Path,
    base_dir: &Path,
    key: &[u8; 32],
    hmacs: &mut BTreeMap<String, String>,
) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.is_dir() {
            collect_file_hmacs(&path, base_dir, key, hmacs)?;
        } else if path.extension().is_some_and(|e| e == "py" || e == "vgc") {
            // Skip the manifest itself
            if path.file_name().is_some_and(|n| n == "_vg_manifest.json") {
                continue;
            }
            let rel_path = path.strip_prefix(base_dir)?;
            let rel_str = rel_path.to_str().unwrap_or("").replace('\\', "/");
            let data = std::fs::read(&path)?;
            let hmac_hex = compute_file_hmac(&data, key);
            hmacs.insert(rel_str, hmac_hex);
        }
    }
    Ok(())
}

/// Compute HMAC-SHA256 of file data.
fn compute_file_hmac(data: &[u8], key: &[u8; 32]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    let result = mac.finalize();
    hex::encode(result.into_bytes())
}

/// Compute a manifest-level HMAC over all file entries (for self-integrity).
fn compute_manifest_hmac(file_hmacs: &BTreeMap<String, String>, key: &[u8; 32]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    for (path, hmac) in file_hmacs {
        mac.update(path.as_bytes());
        mac.update(b":");
        mac.update(hmac.as_bytes());
        mac.update(b"\n");
    }
    let result = mac.finalize();
    hex::encode(result.into_bytes())
}

/// Verify an existing manifest against the files on disk.
/// Returns Ok(()) if all files match, Err with details on mismatch.
pub fn verify_manifest(
    output_dir: &Path,
    seed: &ProjectSeed,
) -> anyhow::Result<()> {
    let manifest_path = output_dir.join("_vg_manifest.json");
    let manifest_data = std::fs::read_to_string(&manifest_path)
        .map_err(|e| anyhow::anyhow!("Cannot read manifest: {e}"))?;
    let manifest: IntegrityManifest = serde_json::from_str(&manifest_data)
        .map_err(|e| anyhow::anyhow!("Invalid manifest format: {e}"))?;

    // Derive integrity key from seed_hash (same chain the runtime uses)
    let seed_hash = seed.derive_key("runtime_auth");
    let hmac_key = derive_integrity_key(&seed_hash);

    // Verify manifest-level HMAC first
    let expected_manifest_hmac = compute_manifest_hmac(&manifest.files, &hmac_key);
    if manifest.manifest_hmac != expected_manifest_hmac {
        return Err(anyhow::anyhow!("Manifest self-integrity check failed — manifest may be tampered"));
    }

    // Verify each file
    for (rel_path, expected_hmac) in &manifest.files {
        let file_path = output_dir.join(rel_path);
        if !file_path.exists() {
            return Err(anyhow::anyhow!("Missing file: {rel_path}"));
        }
        let data = std::fs::read(&file_path)?;
        let actual_hmac = compute_file_hmac(&data, &hmac_key);
        if actual_hmac != *expected_hmac {
            return Err(anyhow::anyhow!("Integrity check failed for: {rel_path}"));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_manifest_roundtrip() {
        let seed = ProjectSeed::generate();
        let dir = std::env::temp_dir().join("vg_integrity_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Create test files
        fs::write(dir.join("test.py"), "print('hello')").unwrap();
        fs::write(dir.join("util.py"), "def helper(): pass").unwrap();

        // Write manifest
        write_integrity_manifest(&dir, &seed).unwrap();
        assert!(dir.join("_vg_manifest.json").exists());

        // Verify should pass
        verify_manifest(&dir, &seed).unwrap();

        // Tamper with a file
        fs::write(dir.join("test.py"), "print('HACKED')").unwrap();

        // Verify should fail
        let result = verify_manifest(&dir, &seed);
        assert!(result.is_err());

        // Cleanup
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_manifest_detects_missing_file() {
        let seed = ProjectSeed::generate();
        let dir = std::env::temp_dir().join("vg_integrity_test2");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        fs::write(dir.join("test.py"), "x = 1").unwrap();
        write_integrity_manifest(&dir, &seed).unwrap();

        // Delete the file
        fs::remove_file(dir.join("test.py")).unwrap();

        let result = verify_manifest(&dir, &seed);
        assert!(result.is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
