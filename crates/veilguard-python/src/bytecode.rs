/// Python bytecode (.pyc) parser and encryptor.
///
/// CPython .pyc format (3.8+):
///   - 4 bytes: magic number (version-specific)
///   - 4 bytes: bit field (PEP 552)
///   - 4 bytes: timestamp (or hash)
///   - 4 bytes: source size
///   - rest: marshalled code object
///
/// We encrypt the marshalled code object portion, leaving the header intact
/// so the Python loader can identify the file and hand off to our native runtime.

use veilguard_core::crypto;
use veilguard_core::ProjectSeed;

/// Magic numbers for common CPython versions.
/// The .pyc magic identifies the bytecode version.
pub const PYMAGIC_3_8: u32 = 0x550D0D0A;  // 3.8
pub const PYMAGIC_3_9: u32 = 0x610D0D0A;  // 3.9
pub const PYMAGIC_3_10: u32 = 0x6F0D0D0A; // 3.10
pub const PYMAGIC_3_11: u32 = 0x830D0D0A; // 3.11 (approx)
pub const PYMAGIC_3_12: u32 = 0xCB0D0D0A; // 3.12 (approx)

const PYC_HEADER_SIZE: usize = 16;

/// VeilGuard encrypted .pyc format:
///   - 4 bytes: VG magic (0x56470001 = "VG\x00\x01")
///   - 4 bytes: original Python magic (preserved for version detection)
///   - 4 bytes: encrypted payload length
///   - 4 bytes: reserved
///   - rest:   AES-256-CTR encrypted marshalled code object
pub const VG_MAGIC: u32 = 0x56470001;
const VG_HEADER_SIZE: usize = 16;

/// Parsed Python .pyc file.
#[derive(Debug)]
pub struct PycFile {
    pub magic: u32,
    pub flags: u32,
    pub timestamp_or_hash: u32,
    pub source_size: u32,
    pub code_object_bytes: Vec<u8>,
}

impl PycFile {
    /// Parse a .pyc file from raw bytes.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        if data.len() < PYC_HEADER_SIZE {
            return Err("File too small to be a valid .pyc".into());
        }

        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let timestamp_or_hash = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let source_size = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let code_object_bytes = data[PYC_HEADER_SIZE..].to_vec();

        Ok(Self {
            magic,
            flags,
            timestamp_or_hash,
            source_size,
            code_object_bytes,
        })
    }

    /// Serialize back to raw .pyc bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PYC_HEADER_SIZE + self.code_object_bytes.len());
        out.extend_from_slice(&self.magic.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.timestamp_or_hash.to_le_bytes());
        out.extend_from_slice(&self.source_size.to_le_bytes());
        out.extend_from_slice(&self.code_object_bytes);
        out
    }
}

/// Encrypt a .pyc file's code object, producing a VeilGuard encrypted .pyc.
pub fn encrypt_pyc(pyc: &PycFile, seed: &ProjectSeed) -> Vec<u8> {
    let encrypted_code = crypto::encrypt_aes256_ctr(
        seed,
        "bytecode_aes",
        &pyc.code_object_bytes,
    );

    let payload_len = encrypted_code.len() as u32;

    let mut out = Vec::with_capacity(VG_HEADER_SIZE + encrypted_code.len());
    out.extend_from_slice(&VG_MAGIC.to_le_bytes());
    out.extend_from_slice(&pyc.magic.to_le_bytes()); // preserve original magic
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&encrypted_code);
    out
}

/// Decrypt a VeilGuard encrypted .pyc back to the original code object bytes.
pub fn decrypt_pyc(vg_data: &[u8], seed: &ProjectSeed) -> Result<PycFile, String> {
    if vg_data.len() < VG_HEADER_SIZE {
        return Err("File too small to be a VeilGuard encrypted .pyc".into());
    }

    let magic = u32::from_le_bytes(vg_data[0..4].try_into().unwrap());
    if magic != VG_MAGIC {
        return Err(format!(
            "Not a VeilGuard file (magic: 0x{:08X}, expected: 0x{:08X})",
            magic, VG_MAGIC
        ));
    }

    let py_magic = u32::from_le_bytes(vg_data[4..8].try_into().unwrap());
    let payload_len = u32::from_le_bytes(vg_data[8..12].try_into().unwrap()) as usize;
    let encrypted = &vg_data[VG_HEADER_SIZE..VG_HEADER_SIZE + payload_len];

    let code_object_bytes = crypto::decrypt_aes256_ctr(seed, "bytecode_aes", encrypted);

    Ok(PycFile {
        magic: py_magic,
        flags: 0,
        timestamp_or_hash: 0,
        source_size: 0,
        code_object_bytes,
    })
}

/// Compile a .py file to .pyc using the system Python, then return the raw bytes.
/// Requires Python 3 on the PATH.
pub fn compile_py_to_pyc(py_path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::process::Command;

    let pyc_path = py_path.with_extension("pyc");

    let output = Command::new("python")
        .args([
            "-c",
            &format!(
                "import py_compile; py_compile.compile('{}', '{}', doraise=True)",
                py_path.display().to_string().replace('\\', "\\\\"),
                pyc_path.display().to_string().replace('\\', "\\\\"),
            ),
        ])
        .output()
        .map_err(|e| format!("Failed to invoke python: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("Python compilation failed: {stderr}"));
    }

    let data = std::fs::read(&pyc_path)
        .map_err(|e| format!("Failed to read compiled .pyc: {e}"))?;

    // Clean up the intermediate .pyc
    std::fs::remove_file(&pyc_path).ok();

    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let seed = ProjectSeed::generate();
        let pyc = PycFile {
            magic: PYMAGIC_3_11,
            flags: 0,
            timestamp_or_hash: 12345,
            source_size: 100,
            code_object_bytes: b"fake marshalled code object data here".to_vec(),
        };

        let encrypted = encrypt_pyc(&pyc, &seed);

        // Verify VG magic
        let vg_magic = u32::from_le_bytes(encrypted[0..4].try_into().unwrap());
        assert_eq!(vg_magic, VG_MAGIC);

        // Decrypt and verify roundtrip
        let decrypted = decrypt_pyc(&encrypted, &seed).unwrap();
        assert_eq!(decrypted.code_object_bytes, pyc.code_object_bytes);
        assert_eq!(decrypted.magic, PYMAGIC_3_11);
    }

    #[test]
    fn test_wrong_seed_fails() {
        let seed1 = ProjectSeed::generate();
        let seed2 = ProjectSeed::generate();
        let pyc = PycFile {
            magic: PYMAGIC_3_11,
            flags: 0,
            timestamp_or_hash: 0,
            source_size: 0,
            code_object_bytes: b"secret bytecode".to_vec(),
        };

        let encrypted = encrypt_pyc(&pyc, &seed1);
        let decrypted = decrypt_pyc(&encrypted, &seed2).unwrap();
        // Decryption "succeeds" (CTR mode), but output is garbage
        assert_ne!(decrypted.code_object_bytes, pyc.code_object_bytes);
    }
}
