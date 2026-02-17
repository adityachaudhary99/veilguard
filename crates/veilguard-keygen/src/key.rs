/// Runtime key generation and validation.
///
/// A RuntimeKey is an Ed25519-signed blob that contains:
///   - Expiration timestamp
///   - Device binding info (optional)
///   - Custom user data (optional)
///
/// The key is signed with a project-specific Ed25519 keypair derived from
/// the project seed. The public key is embedded in the obfuscated output;
/// the signing key stays with the developer.

use chrono::{NaiveDate, Utc};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use veilguard_core::ProjectSeed;

use crate::device::DeviceFingerprint;

/// The runtime key — distributed to end users of obfuscated scripts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeKey {
    /// Version of the key format
    pub version: u8,

    /// Expiration date (ISO 8601), None = never expires
    pub expires_at: Option<String>,

    /// Device fingerprint binding, None = not bound
    pub device: Option<DeviceFingerprint>,

    /// Custom developer data (e.g., customer ID, license tier)
    pub custom_data: Option<String>,

    /// Ed25519 signature over the payload (hex-encoded)
    pub signature: String,
}

/// The payload that gets signed (everything except the signature itself).
#[derive(Debug, Serialize, Deserialize)]
struct KeyPayload {
    version: u8,
    expires_at: Option<String>,
    device: Option<DeviceFingerprint>,
    custom_data: Option<String>,
}

/// Key generator — creates and validates runtime keys.
pub struct KeyGenerator {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl KeyGenerator {
    /// Create a KeyGenerator from a project seed.
    /// The Ed25519 keypair is deterministically derived from the seed.
    pub fn from_seed(seed: &ProjectSeed) -> Self {
        let key_bytes = seed.derive_key("ed25519_signing");
        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// Get the public key bytes (to embed in obfuscated output).
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// Generate a runtime key.
    pub fn generate_key(
        &self,
        expires_at: Option<String>,
        bind_device: bool,
        custom_data: Option<String>,
    ) -> RuntimeKey {
        let device = if bind_device {
            Some(DeviceFingerprint::collect())
        } else {
            None
        };

        let payload = KeyPayload {
            version: 1,
            expires_at: expires_at.clone(),
            device: device.clone(),
            custom_data: custom_data.clone(),
        };

        let payload_bytes = serde_json::to_vec(&payload).unwrap();
        let signature = self.signing_key.sign(&payload_bytes);

        RuntimeKey {
            version: 1,
            expires_at,
            device,
            custom_data,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    /// Generate a key with an expiration N days from now.
    pub fn generate_key_expiring_in_days(
        &self,
        days: i64,
        bind_device: bool,
        custom_data: Option<String>,
    ) -> RuntimeKey {
        let expiry = Utc::now()
            .checked_add_signed(chrono::Duration::days(days))
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        self.generate_key(Some(expiry), bind_device, custom_data)
    }

    /// Validate a runtime key.
    pub fn validate_key(&self, key: &RuntimeKey) -> Result<(), String> {
        // Step 1: Verify signature
        let payload = KeyPayload {
            version: key.version,
            expires_at: key.expires_at.clone(),
            device: key.device.clone(),
            custom_data: key.custom_data.clone(),
        };
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| format!("Payload serialization error: {e}"))?;

        let sig_bytes = hex::decode(&key.signature)
            .map_err(|e| format!("Invalid signature hex: {e}"))?;
        let signature = ed25519_dalek::Signature::from_bytes(
            sig_bytes
                .as_slice()
                .try_into()
                .map_err(|_| "Invalid signature length")?,
        );

        self.verifying_key
            .verify(&payload_bytes, &signature)
            .map_err(|_| "Signature verification failed — key may be tampered")?;

        // Step 2: Check expiration
        if let Some(ref expiry) = key.expires_at {
            let expiry_date = NaiveDate::parse_from_str(expiry, "%Y-%m-%d")
                .map_err(|e| format!("Invalid expiry date: {e}"))?;
            let today = Utc::now().date_naive();
            if today > expiry_date {
                return Err(format!("Key expired on {expiry}"));
            }
        }

        // Step 3: Check device binding
        if let Some(ref required_device) = key.device {
            let current = DeviceFingerprint::collect();
            if !current.matches(required_device) {
                return Err("Device mismatch — key bound to different hardware".into());
            }
        }

        Ok(())
    }

    /// Serialize key to JSON bytes (for writing to .lic file).
    pub fn key_to_bytes(key: &RuntimeKey) -> Vec<u8> {
        serde_json::to_vec_pretty(key).unwrap()
    }

    /// Deserialize key from JSON bytes.
    pub fn key_from_bytes(data: &[u8]) -> Result<RuntimeKey, String> {
        serde_json::from_slice(data).map_err(|e| format!("Invalid key file: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_validate() {
        let seed = ProjectSeed::generate();
        let kg = KeyGenerator::from_seed(&seed);

        let key = kg.generate_key_expiring_in_days(30, false, None);
        assert!(kg.validate_key(&key).is_ok());
    }

    #[test]
    fn test_expired_key_rejected() {
        let seed = ProjectSeed::generate();
        let kg = KeyGenerator::from_seed(&seed);

        // Generate a key that expired yesterday
        let key = kg.generate_key(Some("2020-01-01".to_string()), false, None);
        let result = kg.validate_key(&key);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("expired"));
    }

    #[test]
    fn test_tampered_key_rejected() {
        let seed = ProjectSeed::generate();
        let kg = KeyGenerator::from_seed(&seed);

        let mut key = kg.generate_key_expiring_in_days(30, false, None);
        // Tamper with the expiry
        key.expires_at = Some("2099-12-31".to_string());
        let result = kg.validate_key(&key);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Signature"));
    }

    #[test]
    fn test_wrong_seed_rejects() {
        let seed1 = ProjectSeed::generate();
        let seed2 = ProjectSeed::generate();
        let kg1 = KeyGenerator::from_seed(&seed1);
        let kg2 = KeyGenerator::from_seed(&seed2);

        let key = kg1.generate_key_expiring_in_days(30, false, None);
        // Validating with a different seed's keypair should fail
        let result = kg2.validate_key(&key);
        assert!(result.is_err());
    }

    #[test]
    fn test_key_serialization_roundtrip() {
        let seed = ProjectSeed::generate();
        let kg = KeyGenerator::from_seed(&seed);
        let key = kg.generate_key_expiring_in_days(30, false, Some("customer_123".into()));

        let bytes = KeyGenerator::key_to_bytes(&key);
        let loaded = KeyGenerator::key_from_bytes(&bytes).unwrap();
        assert_eq!(loaded.expires_at, key.expires_at);
        assert_eq!(loaded.custom_data, key.custom_data);
        assert!(kg.validate_key(&loaded).is_ok());
    }

    #[test]
    fn test_custom_data_preserved() {
        let seed = ProjectSeed::generate();
        let kg = KeyGenerator::from_seed(&seed);
        let key = kg.generate_key(None, false, Some("tier:pro".into()));
        assert_eq!(key.custom_data.as_deref(), Some("tier:pro"));
        assert!(kg.validate_key(&key).is_ok());
    }
}
