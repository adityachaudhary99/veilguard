use colored::Colorize;
use veilguard_core::config::VeilGuardConfig;

pub fn run(show: bool) -> anyhow::Result<()> {
    let project_dir = std::env::current_dir()?;
    let config_path = VeilGuardConfig::default_path(&project_dir);

    if !config_path.exists() {
        anyhow::bail!(
            "No config found. Run {} first.",
            "veilguard init".cyan()
        );
    }

    let config = VeilGuardConfig::load(&config_path)?;

    if show {
        println!("{}", "VeilGuard Configuration".bold().underline());
        println!();
        println!("  {} {}", "Project:".bold(), config.project_name);
        println!("  {} {}", "Language:".bold(), config.language);
        println!("  {} {}", "Output:".bold(), config.output_dir.display());
        println!();
        println!("  {}", "Obfuscation:".bold().underline());
        println!(
            "    encrypt_bytecode: {}",
            flag(config.obfuscation.encrypt_bytecode)
        );
        println!(
            "    encrypt_strings:  {}",
            flag(config.obfuscation.encrypt_strings)
        );
        println!(
            "    rename:           {}",
            flag(config.obfuscation.rename_identifiers)
        );
        println!(
            "    flatten_cf:       {}",
            flag(config.obfuscation.flatten_control_flow)
        );
        println!(
            "    opaque_preds:     {}",
            flag(config.obfuscation.opaque_predicates)
        );
        println!(
            "    dead_code:        {}",
            flag(config.obfuscation.dead_code_injection)
        );
        println!(
            "    wrap_mode:        {}",
            flag(config.obfuscation.wrap_mode)
        );
        println!(
            "    virtualize:       {}",
            flag(config.obfuscation.virtualize)
        );
        println!();
        println!("  {}", "License:".bold().underline());
        println!(
            "    expiry:     {}",
            config
                .license
                .expiry
                .as_deref()
                .unwrap_or("none")
        );
        println!("    bind_mac:   {}", flag(config.license.bind_mac));
        println!("    bind_hdd:   {}", flag(config.license.bind_hdd));
        println!("    bind_ip:    {}", flag(config.license.bind_ip));
        println!("    outer_key:  {}", flag(config.license.outer_key));
    } else {
        println!("Config path: {}", config_path.display());
        println!("Use {} to view settings.", "--show".cyan());
    }

    Ok(())
}

fn flag(v: bool) -> String {
    if v {
        "on".green().to_string()
    } else {
        "off".dimmed().to_string()
    }
}
