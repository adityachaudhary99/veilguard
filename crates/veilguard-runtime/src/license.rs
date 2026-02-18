/// License key validation at runtime.
///
/// Validates the .lic file using the Ed25519 public key embedded
/// during obfuscation. The public key is passed to init() as a hex string.

use ed25519_dalek::{Verifier, VerifyingKey, Signature};
use serde::Deserialize;
use chrono::{NaiveDate, Utc};
use veilguard_keygen::DeviceFingerprint;

#[derive(Debug, Deserialize)]
struct LicenseFile {
    version: u8,
    expires_at: Option<String>,
    device: Option<DeviceFingerprint>,
    custom_data: Option<String>,
    signature: String,
}

/// Payload that was signed (must match keygen's KeyPayload exactly).
#[derive(Debug, serde::Serialize)]
struct KeyPayload {
    version: u8,
    expires_at: Option<String>,
    device: Option<DeviceFingerprint>,
    custom_data: Option<String>,
}

/// Validate a license file against the given public key.
pub fn validate_license(license_path: &str, pubkey_hex: &str) -> Result<(), String> {
    // Read and parse the license file
    let data = std::fs::read_to_string(license_path)
        .map_err(|e| format!("Cannot read license file: {e}"))?;
    let license: LicenseFile = serde_json::from_str(&data)
        .map_err(|e| format!("Invalid license format: {e}"))?;

    // Decode the public key
    let pubkey_bytes = hex::decode(pubkey_hex)
        .map_err(|e| format!("Invalid public key hex: {e}"))?;
    let pubkey_array: [u8; 32] = pubkey_bytes
        .try_into()
        .map_err(|_| "Public key must be 32 bytes")?;
    let verifying_key = VerifyingKey::from_bytes(&pubkey_array)
        .map_err(|e| format!("Invalid public key: {e}"))?;

    // Reconstruct the signed payload
    let payload = KeyPayload {
        version: license.version,
        expires_at: license.expires_at.clone(),
        device: license.device.clone(),
        custom_data: license.custom_data.clone(),
    };
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("Payload serialization error: {e}"))?;

    // Verify signature
    let sig_bytes = hex::decode(&license.signature)
        .map_err(|e| format!("Invalid signature hex: {e}"))?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_array);

    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| "License signature verification failed — file may be tampered".to_string())?;

    // Check expiration
    if let Some(ref expiry) = license.expires_at {
        let expiry_date = NaiveDate::parse_from_str(expiry, "%Y-%m-%d")
            .map_err(|e| format!("Invalid expiry date format: {e}"))?;
        let today = Utc::now().date_naive();
        if today > expiry_date {
            return Err(format!("License expired on {expiry}"));
        }
    }

    // Device binding enforcement — verify current machine matches license
    if let Some(ref required_device) = license.device {
        let current = DeviceFingerprint::collect();
        if !current.matches(required_device) {
            return Err("Device mismatch — license is bound to different hardware".to_string());
        }
    }

    Ok(())
}
