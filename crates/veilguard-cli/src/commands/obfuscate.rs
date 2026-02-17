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

    println!(
        "{} Obfuscating {} → {}",
        "▸".cyan().bold(),
        input.display().to_string().bold(),
        output.display().to_string().bold()
    );
    println!(
        "  {} strings={} rename={} wrap={}",
        "options:".dimmed(),
        flag(encrypt_strings),
        flag(rename),
        flag(wrap_mode),
    );
    println!();

    let spinner = ProgressBar::new_spinner();
    spinner.set_style(
        ProgressStyle::default_spinner()
            .template("{spinner:.cyan} {msg}")
            .unwrap(),
    );
    spinner.set_message("Processing...");
    spinner.enable_steady_tick(std::time::Duration::from_millis(80));

    let processed = if input.is_dir() {
        veilguard_python::obfuscate_dir(input, output, &seed, &config, recursive)?
    } else {
        let out_file = output.join(input.file_name().unwrap());
        veilguard_python::obfuscate_file(input, &out_file, &seed, &config)?;
        vec![input.display().to_string()]
    };

    spinner.finish_and_clear();

    println!(
        "{} {} file(s) obfuscated successfully!",
        "✓".green().bold(),
        processed.len()
    );
    for f in &processed {
        println!("  {} {}", "→".dimmed(), f);
    }
    println!();
    println!(
        "  Output: {}",
        output.display().to_string().cyan()
    );

    Ok(())
}

fn flag(v: bool) -> String {
    if v {
        "on".green().to_string()
    } else {
        "off".dimmed().to_string()
    }
}
