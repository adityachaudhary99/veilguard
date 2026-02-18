use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use std::path::Path;
use veilguard_core::config::VeilGuardConfig;
use veilguard_core::seed::ProjectSeed;

pub fn run(
    input: &Path,
    output: &Path,
    recursive: bool,
    encrypt_strings: bool,
    rename: bool,
    wrap_mode: bool,
    flatten: bool,
    entry_point: Option<String>,
    bundle_runtime: bool,
) -> anyhow::Result<()> {
    let project_dir = std::env::current_dir()?;

    // Load seed
    let seed_path = ProjectSeed::default_path(&project_dir);
    let seed = ProjectSeed::load(&seed_path).map_err(|_| {
        anyhow::anyhow!(
            "Project not initialized. Run {} first.",
            "veilguard init".cyan()
        )
    })?;

    // Load config
    let config_path = VeilGuardConfig::default_path(&project_dir);
    let mut config = if config_path.exists() {
        VeilGuardConfig::load(&config_path)?
    } else {
        VeilGuardConfig::default_python("project")
    };

    // Apply CLI overrides
    config.obfuscation.encrypt_strings = encrypt_strings;
    config.obfuscation.rename_identifiers = rename;
    config.obfuscation.wrap_mode = wrap_mode;
    config.obfuscation.flatten_control_flow = flatten;

    println!(
        "{} Obfuscating {} → {}",
        "▸".cyan().bold(),
        input.display().to_string().bold(),
        output.display().to_string().bold()
    );
    println!(
        "  {} strings={} rename={} wrap={} flatten={} runtime={}",
        "options:".dimmed(),
        flag(encrypt_strings),
        flag(rename),
        flag(wrap_mode),
        flag(flatten),
        flag(bundle_runtime),
    );
    if let Some(ref ep) = entry_point {
        println!("  {} {}", "entry:".dimmed(), ep.cyan());
    }
    println!();

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.cyan} {msg}")
            .unwrap(),
    );
    spinner.set_message("Processing...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(80));

    if input.is_dir() {
        let result = veilguard_python::obfuscate_dir(
            input,
            output,
            &seed,
            &config,
            recursive,
            entry_point.as_deref(),
        )?;

        spinner.finish_and_clear();

        // Bundle native runtime if requested
        if bundle_runtime {
            bundle_native_runtime(output)?;
        }

        println!(
            "{} {} file(s) obfuscated successfully!",
            "✓".green().bold(),
            result.processed_files.len()
        );
        for f in &result.processed_files {
            println!("  {} {}", "→".dimmed(), f);
        }
        if bundle_runtime {
            println!(
                "  {} {} (native runtime)",
                "→".dimmed(),
                "_veilguard.pyd/.so"
            );
            println!(
                "  {} {} (import hook)",
                "→".dimmed(),
                "_vg_loader.py"
            );
        }
    } else {
        veilguard_python::obfuscate_file(input, &output.join(input.file_name().unwrap()), &seed, &config)?;

        spinner.finish_and_clear();

        println!(
            "{} 1 file obfuscated successfully!",
            "✓".green().bold(),
        );
        println!("  {} {}", "→".dimmed(), input.display());
    };

    println!();
    println!(
        "  Output: {}",
        output.display().to_string().cyan()
    );

    Ok(())
}

/// Find and copy the native runtime library to the output directory.
/// If not pre-built, attempts to build it automatically.
fn bundle_native_runtime(output_dir: &Path) -> anyhow::Result<()> {
    let candidates = find_runtime_candidates();
    let workspace_root = find_workspace_root();

    // Try to find a pre-built runtime
    let runtime_path = match candidates.iter().find(|p| p.exists()) {
        Some(p) => p.clone(),
        None => {
            // Not found — attempt to build it automatically
            if let Some(ref root) = workspace_root {
                println!(
                    "  {} Native runtime not found, building...",
                    "⟳".cyan()
                );
                let status = std::process::Command::new("cargo")
                    .args(["build", "--release", "-p", "veilguard-runtime"])
                    .current_dir(root)
                    .status();

                match status {
                    Ok(s) if s.success() => {
                        // Find the freshly built binary
                        let fresh = candidates.iter().find(|p| p.exists());
                        match fresh {
                            Some(p) => p.clone(),
                            None => anyhow::bail!(
                                "Runtime build succeeded but binary not found.\n  \
                                 Searched: {:?}",
                                candidates
                            ),
                        }
                    }
                    Ok(_) => {
                        anyhow::bail!(
                            "Failed to build native runtime. Ensure Python is installed (required by pyo3).\n  \
                             You can also run without wrap mode: --wrap-mode false --bundle-runtime false"
                        );
                    }
                    Err(e) => {
                        anyhow::bail!(
                            "Failed to run cargo build: {}\n  \
                             Build manually: cargo build --release -p veilguard-runtime\n  \
                             Or run without wrap mode: --wrap-mode false --bundle-runtime false",
                            e
                        );
                    }
                }
            } else {
                anyhow::bail!(
                    "Native runtime not found and workspace root not detected.\n  \
                     Build manually: cargo build --release -p veilguard-runtime\n  \
                     Or run without wrap mode: --wrap-mode false --bundle-runtime false"
                );
            }
        }
    };

    // Determine target extension based on current OS
    let target_name = if cfg!(target_os = "windows") {
        "_veilguard.pyd"
    } else {
        "_veilguard.so"
    };

    let dest = output_dir.join(target_name);
    std::fs::copy(&runtime_path, &dest)?;

    println!(
        "  {} Bundled runtime: {} ({:.1} MB)",
        "✓".green(),
        target_name,
        std::fs::metadata(&dest)?.len() as f64 / 1_048_576.0
    );

    Ok(())
}

/// Walk up from cwd to find the Cargo workspace root.
fn find_workspace_root() -> Option<std::path::PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    let mut dir = cwd.as_path();
    loop {
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.exists() {
            if let Ok(content) = std::fs::read_to_string(&cargo_toml) {
                if content.contains("[workspace]") {
                    return Some(dir.to_path_buf());
                }
            }
        }
        dir = dir.parent()?;
    }
}

/// Find the compiled runtime library in known build directories.
fn find_runtime_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();

    if let Some(root) = find_workspace_root() {
        let lib_name = if cfg!(target_os = "windows") {
            "_veilguard.dll"
        } else if cfg!(target_os = "macos") {
            "lib_veilguard.dylib"
        } else {
            "lib_veilguard.so"
        };
        // Prefer release, fall back to debug
        candidates.push(root.join("target/release").join(lib_name));
        candidates.push(root.join("target/debug").join(lib_name));
    }

    candidates
}

fn flag(v: bool) -> String {
    if v {
        "on".green().to_string()
    } else {
        "off".dimmed().to_string()
    }
}
