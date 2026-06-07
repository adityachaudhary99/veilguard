pub mod bcc;
pub mod bytecode;
pub mod cff;
pub mod integrity;
pub mod strings;
pub mod renamer;
pub mod wrap;

use std::path::{Path, PathBuf};
use std::collections::{HashMap, HashSet};
use veilguard_core::{ProjectSeed, VeilGuardConfig};

/// Result of an obfuscation run — returned to the CLI for post-processing.
pub struct ObfuscateResult {
    /// Files that were processed
    pub processed_files: Vec<String>,
    /// The Ed25519 public key hex (for embedding in runtime init)
    pub pubkey_hex: String,
    /// The seed hash hex (for runtime bytecode decryption)
    pub seed_hash_hex: String,
}

/// Obfuscate a single Python file using the configured transforms.
pub fn obfuscate_file(
    source_path: &Path,
    output_path: &Path,
    seed: &ProjectSeed,
    config: &VeilGuardConfig,
) -> anyhow::Result<()> {
    let source = std::fs::read_to_string(source_path)?;
    let mut result = source.clone();

    if config.obfuscation.flatten_control_flow {
        result = cff::flatten_control_flow(&result, seed);
    }

    if config.obfuscation.rename_identifiers {
        result = renamer::rename_identifiers(&result, seed);
    }

    if config.obfuscation.encrypt_strings {
        result = strings::encrypt_strings(&result, seed);
    }

    if config.obfuscation.wrap_mode {
        let seed_hash: [u8; 32] = seed.derive_key("runtime_auth");
        result = wrap::wrap_functions(&result, seed, &seed_hash);
    }

    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_path, result)?;

    Ok(())
}

/// Obfuscate all .py files in a directory (recursively).
/// Uses the global two-pass renamer for cross-file consistency.
/// Returns an ObfuscateResult with metadata needed for runtime bundling.
pub fn obfuscate_dir(
    source_dir: &Path,
    output_dir: &Path,
    seed: &ProjectSeed,
    config: &VeilGuardConfig,
    recursive: bool,
    entry_point: Option<&str>,
) -> anyhow::Result<ObfuscateResult> {
    let files = collect_py_files(source_dir, recursive, Some(output_dir))?;

    if files.is_empty() {
        return Ok(ObfuscateResult {
            processed_files: vec![],
            pubkey_hex: String::new(),
            seed_hash_hex: String::new(),
        });
    }

    // Read all sources
    let mut file_sources: Vec<(PathBuf, String)> = Vec::new();
    for file_path in &files {
        let source = std::fs::read_to_string(file_path)?;
        file_sources.push((file_path.clone(), source));
    }

    // Derive runtime keys from seed
    let pubkey_hex = derive_pubkey_hex(seed);
    let seed_hash: [u8; 32] = seed.derive_key("runtime_auth");
    let seed_hash_hex = hex::encode(seed_hash);

    // Pre-pass: Apply CFF before renaming so injected names get into the rename map
    if config.obfuscation.flatten_control_flow {
        for (_path, source) in file_sources.iter_mut() {
            *source = cff::flatten_control_flow(source, seed);
        }
    }

    // Pass 1: Build global rename map across ALL files (after CFF)
    let (global_rename_map, module_scope_names) = if config.obfuscation.rename_identifiers {
        let sources_ref: Vec<(&str, &str)> = file_sources
            .iter()
            .map(|(p, s)| {
                let filename = p.file_name().unwrap().to_str().unwrap();
                (filename, s.as_str())
            })
            .collect();
        renamer::build_global_rename_map(&sources_ref, seed)
    } else {
        (HashMap::new(), HashSet::new())
    };

    // Determine which file is the entry point
    let entry_filename = entry_point.unwrap_or("main.py");

    // Pass 2: Apply transforms to each file
    let mut processed = Vec::new();
    for (file_path, source) in &file_sources {
        let mut result = source.clone();

        // CFF already applied in pre-pass (before rename map was built)

        if config.obfuscation.rename_identifiers {
            result = renamer::apply_rename_map(&result, &global_rename_map, &module_scope_names);
        }

        if config.obfuscation.encrypt_strings {
            result = strings::encrypt_strings(&result, seed);
        }

        if config.obfuscation.wrap_mode {
            result = wrap::wrap_functions(&result, seed, &seed_hash);
        }

        // Inject runtime init into the entry point file
        let rel_path = file_path.strip_prefix(source_dir).unwrap_or(file_path);
        let rel_str = rel_path.to_str().unwrap_or("");
        let filename = file_path.file_name().unwrap().to_str().unwrap_or("");

        if filename == entry_filename || rel_str == entry_filename {
            result = inject_runtime_init(&result, &pubkey_hex, &seed_hash_hex);
        }

        let out_path = output_dir.join(rel_path);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, result)?;
        processed.push(file_path.display().to_string());
    }

    // Write the VeilGuard import hook loader
    write_import_hook(output_dir)?;

    // Generate integrity manifest (HMAC of all output files)
    integrity::write_integrity_manifest(output_dir, seed)?;

    Ok(ObfuscateResult {
        processed_files: processed,
        pubkey_hex,
        seed_hash_hex,
    })
}

/// Derive the Ed25519 public key hex from the seed (same derivation as keygen).
fn derive_pubkey_hex(seed: &ProjectSeed) -> String {
    use ed25519_dalek::SigningKey;
    let key_bytes = seed.derive_key("ed25519_signing");
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let verifying_key = signing_key.verifying_key();
    hex::encode(verifying_key.to_bytes())
}

/// Inject the runtime initialization code into the entry point, placed AFTER any
/// `from __future__` imports so Python's placement requirement is satisfied.
fn inject_runtime_init(source: &str, pubkey_hex: &str, seed_hash_hex: &str) -> String {
    let init_block = format!(
        r#"# VeilGuard runtime initialization
import os as _vg_os, sys as _vg_sys
_vg_base = _vg_os.path.dirname(_vg_os.path.abspath(__file__))
_vg_sys.path.insert(0, _vg_base)
try:
    import _veilguard
    _vg_lic = _vg_os.path.join(_vg_base, "veilguard.lic")
    _veilguard.init(
        pubkey="{pubkey_hex}",
        seed_hash="{seed_hash_hex}",
        license_path=_vg_lic if _vg_os.path.exists(_vg_lic) else None,
        check_debug=True,
        verify_files=True,
        base_dir=_vg_base
    )
    import _vg_loader
except Exception:
    pass  # Runtime not bundled or init failed - basic obfuscation mode
"#
    );

    // Insert AFTER any `from __future__` imports so Python's placement rule is satisfied.
    // The source at this point may already contain a decoder stub injected by encrypt_strings,
    // which itself was placed after __future__ imports — so we must scan for __future__ again.
    let insert_at = find_post_future_imports_for_runtime(source);
    format!("{}{}\n{}", &source[..insert_at], init_block, &source[insert_at..])
}

/// Find the byte offset after any leading `from __future__` imports in already-processed source.
/// Skips: blank lines, `#` comments, and `from __future__ import ...` lines.
/// Does NOT skip the decoder stub function (def ...) — the runtime init goes before it.
fn find_post_future_imports_for_runtime(source: &str) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut pos = 0;

    let skip_blank = |mut p: usize| -> usize {
        while p < len && (bytes[p] == b' ' || bytes[p] == b'\t' || bytes[p] == b'\r' || bytes[p] == b'\n') {
            p += 1;
        }
        p
    };

    let skip_line = |mut p: usize| -> usize {
        while p < len && bytes[p] != b'\n' {
            p += 1;
        }
        if p < len { p += 1; }
        p
    };

    pos = skip_blank(pos);

    // Skip `from __future__ import ...` lines and interleaved comments
    loop {
        pos = skip_blank(pos);
        if pos >= len { break; }
        let rest = &source[pos..];
        if rest.starts_with("from __future__ import") {
            pos = skip_line(pos);
        } else if bytes[pos] == b'#' {
            pos = skip_line(pos);
        } else {
            break;
        }
    }

    pos
}

/// Write the Python import hook for encrypted .vgc bytecode files.
fn write_import_hook(output_dir: &Path) -> anyhow::Result<()> {
    let hook_code = r#""""VeilGuard encrypted bytecode import hook.

Intercepts Python imports to transparently load .vgc (VeilGuard encrypted
bytecode) files. When a module has a .vgc file, this hook:
  1. Reads the encrypted bytecode
  2. Calls _veilguard.decrypt_bytecode() to decrypt in memory
  3. Loads the decrypted code object using marshal + exec

Encrypted modules are never written to disk in plaintext.
"""

import importlib
import importlib.abc
import importlib.machinery
import marshal
import os
import sys
import types


class VeilGuardFinder(importlib.abc.MetaPathFinder):
    """Finds .vgc (VeilGuard encrypted bytecode) files on sys.path."""

    def find_module(self, fullname, path=None):
        """Legacy finder interface - returns loader if .vgc exists."""
        parts = fullname.split(".")
        tail = parts[-1]

        search_paths = path if path else sys.path

        for base in search_paths:
            # Check for package: <base>/<tail>/__init__.vgc
            pkg_init = os.path.join(base, tail, "__init__.vgc")
            if os.path.isfile(pkg_init):
                return VeilGuardLoader(pkg_init, is_package=True)

            # Check for module: <base>/<tail>.vgc
            mod_path = os.path.join(base, tail + ".vgc")
            if os.path.isfile(mod_path):
                return VeilGuardLoader(mod_path, is_package=False)

        return None


class VeilGuardLoader(importlib.abc.Loader):
    """Loads and decrypts .vgc files using the native runtime."""

    def __init__(self, path, is_package=False):
        self.path = path
        self.is_package = is_package

    def load_module(self, fullname):
        """Load an encrypted bytecode module."""
        if fullname in sys.modules:
            return sys.modules[fullname]

        # Read encrypted data
        with open(self.path, "rb") as f:
            encrypted_data = f.read()

        # Skip VeilGuard header (16 bytes: 4 magic + 4 python_magic + 4 flags + 4 size)
        VG_HEADER_SIZE = 16
        if len(encrypted_data) <= VG_HEADER_SIZE:
            raise ImportError(f"Invalid .vgc file: {self.path}")

        payload = encrypted_data[VG_HEADER_SIZE:]

        # Decrypt using native runtime
        import _veilguard
        decrypted = _veilguard.decrypt_bytecode(bytes(payload), "bytecode_aes")

        # Unmarshal the code object
        code = marshal.loads(decrypted)

        # Create the module
        mod = types.ModuleType(fullname)
        mod.__file__ = self.path
        mod.__loader__ = self

        if self.is_package:
            mod.__path__ = [os.path.dirname(self.path)]
            mod.__package__ = fullname
        else:
            mod.__package__ = fullname.rpartition(".")[0]

        sys.modules[fullname] = mod

        # Execute the module code
        exec(code, mod.__dict__)

        return mod


# Install the hook when this module is imported
sys.meta_path.insert(0, VeilGuardFinder())
"#;

    let hook_path = output_dir.join("_vg_loader.py");
    std::fs::write(&hook_path, hook_code)?;
    Ok(())
}

/// Recursively collect all .py files in a directory, skipping the output dir.
fn collect_py_files(dir: &Path, recursive: bool, skip_dir: Option<&Path>) -> anyhow::Result<Vec<PathBuf>> {
    let mut files = Vec::new();

    // Canonicalize the skip dir for reliable comparison
    let skip_canonical = skip_dir.and_then(|d| std::fs::canonicalize(d).ok());

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.is_dir() {
            // Skip output directory, hidden directories, __pycache__, and dist dirs
            let dir_name = path.file_name().unwrap_or_default().to_str().unwrap_or("");
            if dir_name.starts_with('.')
                || dir_name == "__pycache__"
                || dir_name == "dist"
                || dir_name.starts_with("dist_")
            {
                continue;
            }
            if let Some(ref skip) = skip_canonical {
                if let Ok(candidate) = std::fs::canonicalize(&path) {
                    if candidate == *skip {
                        continue;
                    }
                }
            }
            if recursive {
                let mut sub = collect_py_files(&path, recursive, skip_dir)?;
                files.append(&mut sub);
            }
        } else if path.extension().is_some_and(|e| e == "py") {
            files.push(path);
        }
    }

    Ok(files)
}

