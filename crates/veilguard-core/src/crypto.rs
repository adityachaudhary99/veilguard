use crate::seed::ProjectSeed;
use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};

type Aes256Ctr = ctr::Ctr64BE<Aes256>;

/// AES-256-CTR encryption using a key derived from the project seed.
///
/// The IV is derived from the seed + a context string (e.g., filename),
/// ensuring deterministic but unique encryption per file.
pub fn encrypt_aes256_ctr(
    seed: &ProjectSeed,
    purpose: &str,
    plaintext: &[u8],
) -> Vec<u8> {
    let key = seed.derive_key(purpose);
    // Derive a 16-byte IV from seed + purpose + "_iv"
    let iv_full = seed.derive_key(&format!("{purpose}_iv"));
    let iv: [u8; 16] = iv_full[..16].try_into().unwrap();

    let mut buf = plaintext.to_vec();
    let mut cipher = Aes256Ctr::new(&key.into(), &iv.into());
    cipher.apply_keystream(&mut buf);
    buf
}

/// AES-256-CTR decryption (symmetric — same as encryption for CTR mode).
pub fn decrypt_aes256_ctr(
    seed: &ProjectSeed,
    purpose: &str,
    ciphertext: &[u8],
) -> Vec<u8> {
    // CTR mode: encrypt == decrypt
    encrypt_aes256_ctr(seed, purpose, ciphertext)
}

/// Encrypt data using the same protocol as the native runtime's `decrypt_bytecode_data`.
///
/// Key derivation: `HMAC-SHA256(seed_hash, "{context}_key")`
/// IV: random 16 bytes, prepended to the ciphertext
/// Output: `[16-byte IV || ciphertext]`
///
/// This must match `loader.rs::decrypt_bytecode_data` in veilguard-runtime exactly.
pub fn encrypt_for_runtime(seed_hash: &[u8; 32], context: &str, plaintext: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    // Derive key: HMAC(seed_hash, "{context}_key") — matches runtime's derive_key
    let mut mac = HmacSha256::new_from_slice(seed_hash)
        .expect("HMAC can take key of any size");
    mac.update(format!("{context}_key").as_bytes());
    let key: [u8; 32] = mac.finalize().into_bytes().into();

    // Random 16-byte IV
    let iv = random_bytes(16);

    let mut buf = plaintext.to_vec();
    let mut cipher = Aes256Ctr::new(&key.into(), iv.as_slice().into());
    cipher.apply_keystream(&mut buf);

    // Prepend IV to ciphertext — matches runtime's expectation
    let mut output = iv;
    output.extend_from_slice(&buf);
    output
}

/// XOR-based string obfuscation with a key derived from the seed.
/// Lighter than AES, used for individual string constants where
/// AES setup overhead per-string would be excessive.
pub fn xor_encrypt(key_bytes: &[u8], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key_bytes[i % key_bytes.len()])
        .collect()
}

/// Generate a random nonce/IV (not seed-derived — for one-off uses).
pub fn random_bytes(len: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut buf = vec![0u8; len];
    rand::rng().fill_bytes(&mut buf);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_roundtrip() {
        let seed = ProjectSeed::generate();
        let plaintext = b"hello world, this is a secret python bytecode";
        let encrypted = encrypt_aes256_ctr(&seed, "test", plaintext);
        assert_ne!(&encrypted, plaintext);
        let decrypted = decrypt_aes256_ctr(&seed, "test", &encrypted);
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_xor_roundtrip() {
        let key = b"secret_key_1234567890";
        let data = b"obfuscate this string constant";
        let encrypted = xor_encrypt(key, data);
        assert_ne!(&encrypted, data.as_ref());
        let decrypted = xor_encrypt(key, &encrypted);
        assert_eq!(&decrypted, data.as_ref());
    }

    #[test]
    fn test_different_purposes_different_output() {
        let seed = ProjectSeed::generate();
        let plaintext = b"same input data";
        let enc1 = encrypt_aes256_ctr(&seed, "purpose_a", plaintext);
        let enc2 = encrypt_aes256_ctr(&seed, "purpose_b", plaintext);
        assert_ne!(enc1, enc2);
    }
}
