pub mod bytecode;
pub mod strings;
pub mod renamer;

use std::path::Path;
use veilguard_core::{ProjectSeed, VeilGuardConfig};

/// Obfuscate a single Python file using the configured transforms.
pub fn obfuscate_file(
    source_path: &Path,
    output_path: &Path,
    seed: &ProjectSeed,
    config: &VeilGuardConfig,
) -> anyhow::Result<()> {
    let source = std::fs::read_to_string(source_path)?;
    let mut result = source.clone();

    // Step 1: Rename identifiers
    if config.obfuscation.rename_identifiers {
        result = renamer::rename_identifiers(&result, seed);
    }

    // Step 2: Encrypt string constants
    if config.obfuscation.encrypt_strings {
        result = strings::encrypt_strings(&result, seed);
    }

    // Step 3: Add wrap-mode instrumentation
    if config.obfuscation.wrap_mode {
        result = add_wrap_mode_header(&result);
    }

    // Write output
    if let Some(parent) = output_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_path, result)?;

    Ok(())
}

/// Obfuscate all .py files in a directory (recursively).
pub fn obfuscate_dir(
    source_dir: &Path,
    output_dir: &Path,
    seed: &ProjectSeed,
    config: &VeilGuardConfig,
    recursive: bool,
) -> anyhow::Result<Vec<String>> {
    let mut processed = Vec::new();

    for entry in std::fs::read_dir(source_dir)? {
        let entry = entry?;
        let path = entry.path();

        if path.is_dir() && recursive {
            let rel = path.file_name().unwrap();
            let sub_output = output_dir.join(rel);
            let mut sub = obfuscate_dir(&path, &sub_output, seed, config, recursive)?;
            processed.append(&mut sub);
        } else if path.extension().is_some_and(|e| e == "py") {
            let filename = path.file_name().unwrap();
            let out = output_dir.join(filename);
            obfuscate_file(&path, &out, seed, config)?;
            processed.push(path.display().to_string());
        }
    }

    Ok(processed)
}

fn add_wrap_mode_header(source: &str) -> String {
    let header = r#"# VeilGuard wrap-mode runtime
import sys as _vg_sys
def __vg_enter__(_f):
    """Decrypt function bytecode before execution."""
    pass  # Native runtime replaces this
def __vg_exit__(_f):
    """Re-encrypt function bytecode after execution."""
    pass  # Native runtime replaces this
"#;
    format!("{header}\n{source}")
}
