/// VeilGuard Native Python Runtime
///
/// This is the Rust-powered Python C-extension (.pyd/.so) that provides:
///   1. License key validation on import
///   2. Anti-debug protection
///   3. Anti-tamper integrity checks (per-file + manifest)
///   4. Encrypted bytecode import hook (decrypts .pyc in memory)
///
/// Usage in obfuscated Python code:
///   import _veilguard
///   _veilguard.init(seed_hash="<hex>", pubkey="<hex>", license_path="veilguard.lic")
///
/// The obfuscator injects this import at the top of the entry point file.

mod antidebug;
mod antitamper;
mod license;
mod loader;

use pyo3::prelude::*;
use pyo3::exceptions::PyRuntimeError;

/// Initialize the VeilGuard runtime.
/// Must be called before any protected code runs.
///
/// Args:
///   pubkey:       Hex-encoded Ed25519 public key (for license validation)
///   license_path: Path to the .lic file (optional — if None, license check is skipped)
///   seed_hash:    Hex-encoded seed hash (for bytecode decryption key derivation)
///   check_debug:  Whether to check for debuggers (default: True)
///   verify_files: Whether to verify output integrity manifest (default: True)
///   base_dir:     Directory containing obfuscated files (default: auto-detect from __file__)
#[pyfunction]
#[pyo3(signature = (pubkey, seed_hash, license_path=None, check_debug=true, verify_files=true, base_dir=None))]
fn init(
    pubkey: &str,
    seed_hash: &str,
    license_path: Option<&str>,
    check_debug: bool,
    verify_files: bool,
    base_dir: Option<&str>,
) -> PyResult<()> {
    // Step 1: Anti-debug check
    if check_debug {
        if antidebug::is_debugger_present() {
            return Err(PyRuntimeError::new_err(
                "Runtime integrity check failed [0x01]"
            ));
        }
    }

    // Step 2: Validate license if provided
    if let Some(lic_path) = license_path {
        license::validate_license(lic_path, pubkey)
            .map_err(|e| PyRuntimeError::new_err(format!("License error: {e}")))?;
    }

    // Step 3: Store seed hash for bytecode decryption
    loader::set_seed_hash(seed_hash)
        .map_err(|e| PyRuntimeError::new_err(format!("Init error: {e}")))?;

    // Step 4: Verify output integrity manifest
    if verify_files {
        let dir = match base_dir {
            Some(d) => d.to_string(),
            None => detect_base_dir(),
        };
        // Only verify if manifest exists (non-fatal if missing — allows basic mode)
        let manifest_path = std::path::Path::new(&dir).join("_vg_manifest.json");
        if manifest_path.exists() {
            antitamper::verify_manifest(&dir)
                .map_err(|e| PyRuntimeError::new_err(
                    format!("Integrity check failed: {e}")
                ))?;
        }
    }

    Ok(())
}

/// Auto-detect the base directory (where _veilguard.pyd/.so lives).
fn detect_base_dir() -> String {
    // Try to find our own .pyd/.so location via DLL path on Windows
    #[cfg(target_os = "windows")]
    {
        if let Some(dir) = detect_dll_dir_windows() {
            return dir;
        }
    }
    // Fallback: current working directory
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".into())
}

#[cfg(target_os = "windows")]
fn detect_dll_dir_windows() -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut std::ffi::c_void;
        fn GetModuleFileNameW(module: *mut std::ffi::c_void, buf: *mut u16, size: u32) -> u32;
    }

    let module_name: Vec<u16> = "_veilguard\0".encode_utf16().collect();
    let handle = unsafe { GetModuleHandleW(module_name.as_ptr()) };
    if handle.is_null() {
        return None;
    }

    let mut buf = vec![0u16; 512];
    let len = unsafe { GetModuleFileNameW(handle, buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 {
        return None;
    }

    let path = OsString::from_wide(&buf[..len as usize]);
    let path = std::path::PathBuf::from(path);
    path.parent().map(|p| p.to_string_lossy().into_owned())
}

/// Decrypt an AES-256-CTR encrypted bytecode blob.
/// Used by the custom import hook to decrypt .pyc files in memory.
///
/// Args:
///   encrypted_data: bytes — the encrypted code object (with prepended IV)
///   context:        str — the derivation context (e.g. "bytecode_aes")
///
/// Returns: bytes — the decrypted code object
#[pyfunction]
fn decrypt_bytecode(encrypted_data: &[u8], context: &str) -> PyResult<Vec<u8>> {
    loader::decrypt_bytecode_data(encrypted_data, context)
        .map_err(|e| PyRuntimeError::new_err(format!("Decryption failed: {e}")))
}

/// Verify the integrity manifest for a directory of obfuscated files.
///
/// Args:
///   base_dir: str — directory containing _vg_manifest.json and obfuscated files
///
/// Returns: None on success, raises RuntimeError on failure
#[pyfunction]
fn verify_manifest(base_dir: &str) -> PyResult<()> {
    antitamper::verify_manifest(base_dir)
        .map_err(|e| PyRuntimeError::new_err(format!("Integrity check failed: {e}")))
}

/// Check file integrity using HMAC-SHA256.
///
/// Args:
///   file_path: str — path to the file to verify
///   expected:  str — hex-encoded expected HMAC
///
/// Returns: bool — True if integrity check passes
#[pyfunction]
fn verify_integrity(file_path: &str, expected: &str) -> PyResult<bool> {
    antitamper::verify_file_integrity(file_path, expected)
        .map_err(|e| PyRuntimeError::new_err(format!("Integrity check error: {e}")))
}

/// Check if a debugger is currently attached.
#[pyfunction]
fn check_debugger() -> bool {
    antidebug::is_debugger_present()
}

/// Get runtime version info.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The Python module definition.
#[pymodule]
fn _veilguard(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(init, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_bytecode, m)?)?;
    m.add_function(wrap_pyfunction!(verify_manifest, m)?)?;
    m.add_function(wrap_pyfunction!(verify_integrity, m)?)?;
    m.add_function(wrap_pyfunction!(check_debugger, m)?)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    Ok(())
}
