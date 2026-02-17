use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};

/// 256-bit project seed — the secret parameterization key.
/// All obfuscation decisions are derived deterministically from this seed,
/// making each user's obfuscation output unique while keeping the algorithm public.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectSeed {
    /// Raw 32-byte seed
    pub bytes: [u8; 32],
    /// Human-readable hex representation
    pub hex: String,
    /// When this seed was generated
    pub created_at: String,
}

impl ProjectSeed {
    /// Generate a new cryptographically random 256-bit seed.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let hex = hex::encode(bytes);
        let created_at = chrono_now();
        Self {
            bytes,
            hex,
            created_at,
        }
    }

    /// Derive a sub-key for a specific purpose (e.g., "string_encryption", "bytecode_aes").
    /// Uses HMAC-SHA256(seed, purpose) so different transforms get different keys
    /// without exposing the master seed.
    pub fn derive_key(&self, purpose: &str) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;

        let mut mac =
            HmacSha256::new_from_slice(&self.bytes).expect("HMAC can take key of any size");
        mac.update(purpose.as_bytes());
        let result = mac.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&result.into_bytes());
        key
    }

    /// Derive a deterministic u64 from the seed + context.
    /// Used for selecting junk-code templates, opcode mappings, etc.
    pub fn derive_u64(&self, context: &str) -> u64 {
        let key = self.derive_key(context);
        u64::from_le_bytes(key[..8].try_into().unwrap())
    }

    /// Save seed to a file (JSON).
    pub fn save(&self, path: &Path) -> crate::Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Load seed from a file.
    pub fn load(path: &Path) -> crate::Result<Self> {
        let json = std::fs::read_to_string(path).map_err(|_| {
            crate::VeilGuardError::SeedNotFound(path.display().to_string())
        })?;
        let seed: Self = serde_json::from_str(&json).map_err(|e| {
            crate::VeilGuardError::InvalidSeed(e.to_string())
        })?;
        Ok(seed)
    }

    /// Default seed file path inside the project's .veilguard/ directory.
    pub fn default_path(project_dir: &Path) -> PathBuf {
        project_dir.join(".veilguard").join("seed.json")
    }
}

fn chrono_now() -> String {
    // Simple ISO-8601 timestamp without pulling in chrono for core
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}", dur.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seed_generation() {
        let seed = ProjectSeed::generate();
        assert_eq!(seed.bytes.len(), 32);
        assert_eq!(seed.hex.len(), 64);
    }

    #[test]
    fn test_derive_key_deterministic() {
        let seed = ProjectSeed::generate();
        let k1 = seed.derive_key("bytecode_aes");
        let k2 = seed.derive_key("bytecode_aes");
        assert_eq!(k1, k2);
    }

    #[test]
    fn test_derive_key_different_purposes() {
        let seed = ProjectSeed::generate();
        let k1 = seed.derive_key("bytecode_aes");
        let k2 = seed.derive_key("string_encryption");
        assert_ne!(k1, k2);
    }

    #[test]
    fn test_seed_roundtrip() {
        let seed = ProjectSeed::generate();
        let tmp = std::env::temp_dir().join("veilguard_test_seed.json");
        seed.save(&tmp).unwrap();
        let loaded = ProjectSeed::load(&tmp).unwrap();
        assert_eq!(seed.bytes, loaded.bytes);
        std::fs::remove_file(tmp).ok();
    }
}
