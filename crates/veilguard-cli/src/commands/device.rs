use colored::Colorize;
use veilguard_keygen::DeviceFingerprint;

pub fn run() -> anyhow::Result<()> {
    let fp = DeviceFingerprint::collect();

    println!("{}", "Device Fingerprint".bold().underline());
    println!();
    println!("  {} {}", "Hostname:".bold(), fp.hostname);
    println!(
        "  {} {}",
        "MAC:".bold(),
        fp.mac_address.as_deref().unwrap_or("not available")
    );
    println!(
        "  {} {}",
        "HDD Serial:".bold(),
        fp.hdd_serial.as_deref().unwrap_or("not available")
    );
    println!("  {} {}", "OS:".bold(), fp.os);
    println!("  {} {}", "Arch:".bold(), fp.arch);
    println!();
    println!(
        "  Use {} to lock keys to this device.",
        "veilguard keygen --bind-device".cyan()
    );

    Ok(())
}
