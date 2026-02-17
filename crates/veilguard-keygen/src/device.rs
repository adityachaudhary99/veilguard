/// Device fingerprinting for hardware-binding obfuscated scripts.
///
/// Collects: MAC address, hostname, and OS info.
/// HDD serial requires platform-specific calls (stubbed for now).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceFingerprint {
    pub hostname: String,
    pub mac_address: Option<String>,
    pub hdd_serial: Option<String>,
    pub os: String,
    pub arch: String,
}

impl DeviceFingerprint {
    /// Collect the current device's fingerprint.
    pub fn collect() -> Self {
        Self {
            hostname: get_hostname(),
            mac_address: get_mac_address(),
            hdd_serial: get_hdd_serial(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        }
    }

    /// Check if this fingerprint matches another (for device binding validation).
    /// Only checks fields that are Some in `required`.
    pub fn matches(&self, required: &DeviceFingerprint) -> bool {
        if required.mac_address.is_some() && self.mac_address != required.mac_address {
            return false;
        }
        if required.hdd_serial.is_some() && self.hdd_serial != required.hdd_serial {
            return false;
        }
        // Hostname is always checked if present
        if !required.hostname.is_empty() && self.hostname != required.hostname {
            return false;
        }
        true
    }
}

fn get_hostname() -> String {
    hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

fn get_mac_address() -> Option<String> {
    // Use a cross-platform approach via network interfaces
    // For MVP, try reading from system commands
    #[cfg(target_os = "windows")]
    {
        get_mac_windows()
    }
    #[cfg(target_os = "linux")]
    {
        get_mac_linux()
    }
    #[cfg(target_os = "macos")]
    {
        get_mac_macos()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(target_os = "windows")]
fn get_mac_windows() -> Option<String> {
    use std::process::Command;
    let output = Command::new("getmac")
        .args(["/fo", "csv", "/nh"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    // First line, first field (MAC address)
    text.lines()
        .next()
        .and_then(|line| line.split(',').next())
        .map(|mac| mac.trim_matches('"').to_string())
        .filter(|mac| !mac.is_empty() && mac != "N/A")
}

#[cfg(target_os = "linux")]
fn get_mac_linux() -> Option<String> {
    // Read from /sys/class/net/*/address
    for entry in std::fs::read_dir("/sys/class/net").ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let addr_path = entry.path().join("address");
        if let Ok(addr) = std::fs::read_to_string(addr_path) {
            let mac = addr.trim().to_string();
            if mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn get_mac_macos() -> Option<String> {
    use std::process::Command;
    let output = Command::new("ifconfig")
        .arg("en0")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("ether ") {
            return Some(trimmed.strip_prefix("ether ")?.trim().to_string());
        }
    }
    None
}

fn get_hdd_serial() -> Option<String> {
    // Platform-specific HDD serial retrieval
    // Stubbed for MVP — will use WMI on Windows, lsblk on Linux
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let output = Command::new("wmic")
            .args(["diskdrive", "get", "serialnumber"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        text.lines()
            .nth(1) // Skip header
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collect_fingerprint() {
        let fp = DeviceFingerprint::collect();
        assert!(!fp.hostname.is_empty());
        assert!(!fp.os.is_empty());
        assert!(!fp.arch.is_empty());
    }

    #[test]
    fn test_fingerprint_self_matches() {
        let fp = DeviceFingerprint::collect();
        assert!(fp.matches(&fp));
    }
}
