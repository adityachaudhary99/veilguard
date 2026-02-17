use colored::Colorize;
use std::path::Path;
use veilguard_core::seed::ProjectSeed;
use veilguard_keygen::KeyGenerator;

pub fn run(
    expire: Option<String>,
    bind_device: bool,
    custom_data: Option<String>,
    output: &Path,
) -> anyhow::Result<()> {
    let project_dir = std::env::current_dir()?;
    let seed_path = ProjectSeed::default_path(&project_dir);
    let seed = ProjectSeed::load(&seed_path).map_err(|_| {
        anyhow::anyhow!(
            "Project not initialized. Run {} first.",
            "veilguard init".cyan()
        )
    })?;

    let kg = KeyGenerator::from_seed(&seed);

    // Parse expire: either a date (YYYY-MM-DD) or number of days
    let expire_date = match &expire {
        Some(s) => {
            if let Ok(days) = s.parse::<i64>() {
                let date = chrono::Utc::now()
                    .checked_add_signed(chrono::Duration::days(days))
                    .unwrap()
                    .format("%Y-%m-%d")
                    .to_string();
                println!("  {} expires in {} days ({})", "⏱".dimmed(), days, date);
                Some(date)
            } else {
                println!("  {} expires on {}", "⏱".dimmed(), s);
                Some(s.clone())
            }
        }
        None => {
            println!("  {} no expiration", "∞".dimmed());
            None
        }
    };

    if bind_device {
        let fp = veilguard_keygen::DeviceFingerprint::collect();
        println!("  {} bound to: {}", "🔒".dimmed(), fp.hostname);
        if let Some(ref mac) = fp.mac_address {
            println!("    MAC: {}", mac);
        }
    }

    let key = kg.generate_key(expire_date, bind_device, custom_data.clone());

    // Write key to file
    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let key_bytes = KeyGenerator::key_to_bytes(&key);
    std::fs::write(output, &key_bytes)?;

    // Validate the key we just created (sanity check)
    kg.validate_key(&key)
        .map_err(|e| anyhow::anyhow!("Key validation failed: {e}"))?;

    println!();
    println!("{} Runtime key generated!", "✓".green().bold());
    println!("  {} {}", "File:".bold(), output.display());
    println!("  {} {} bytes", "Size:".bold(), key_bytes.len());
    if let Some(ref data) = custom_data {
        println!("  {} {}", "Data:".bold(), data);
    }
    println!();
    println!(
        "  Distribute this {} file with your obfuscated code.",
        ".lic".cyan()
    );

    Ok(())
}
