/// Bytecode loader — decrypts AES-256-CTR encrypted bytecode at runtime.
///
/// The seed hash (passed during init) is used to derive the AES key.
/// The encrypted data has a 16-byte IV prepended.

use std::sync::OnceLock;
use aes::Aes256;
use ctr::Ctr64BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::Sha256;
use hmac::{Hmac, Mac};

type Aes256Ctr = Ctr64BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Global seed hash — set once during init(), used for all decryption.
static SEED_HASH: OnceLock<[u8; 32]> = OnceLock::new();

/// Store the seed hash for later use.
pub fn set_seed_hash(hex_str: &str) -> Result<(), String> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| format!("Invalid seed hash hex: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Seed hash must be 32 bytes")?;
    SEED_HASH
        .set(arr)
        .map_err(|_| "Runtime already initialized".to_string())
}

/// Get the stored seed hash (internal).
fn get_seed_hash() -> Result<&'static [u8; 32], String> {
    SEED_HASH.get().ok_or_else(|| "Runtime not initialized — call _veilguard.init() first".into())
}

/// Get the stored seed hash bytes (for use by antitamper).
pub fn get_seed_hash_bytes() -> Result<&'static [u8; 32], String> {
    get_seed_hash()
}

/// Derive a sub-key from the seed hash for a specific purpose.
fn derive_key(seed: &[u8; 32], purpose: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(seed)
        .expect("HMAC can take key of any size");
    mac.update(purpose.as_bytes());
    let result = mac.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result.into_bytes());
    key
}

/// Decrypt AES-256-CTR encrypted data.
/// The first 16 bytes of `encrypted_data` are the IV.
pub fn decrypt_bytecode_data(encrypted_data: &[u8], context: &str) -> Result<Vec<u8>, String> {
    let seed = get_seed_hash()?;

    if encrypted_data.len() < 16 {
        return Err("Encrypted data too short (missing IV)".into());
    }

    let key = derive_key(seed, &format!("{context}_key"));
    let iv = &encrypted_data[..16];
    let ciphertext = &encrypted_data[16..];

    let mut cipher = Aes256Ctr::new(
        key.as_ref().into(),
        iv.into(),
    );
    let mut buffer = ciphertext.to_vec();
    cipher.apply_keystream(&mut buffer);

    Ok(buffer)
}

/// Get the integrity verification key (derived from seed).
pub fn get_integrity_key() -> Result<[u8; 32], String> {
    let seed = get_seed_hash()?;
    Ok(derive_key(seed, "file_integrity"))
}
