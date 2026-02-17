use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Project-level configuration stored in .veilguard/config.json
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeilGuardConfig {
    /// Project name (used in output naming)
    pub project_name: String,

    /// Target language for this project
    pub language: Language,

    /// Output directory for obfuscated files
    pub output_dir: PathBuf,

    /// Obfuscation settings
    pub obfuscation: ObfuscationConfig,

    /// License/key settings for the obfuscated output
    pub license: LicenseConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    JavaScript,
    Java,
    CSharp,
    Cpp,
    Rust,
    Go,
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Language::Python => write!(f, "python"),
            Language::JavaScript => write!(f, "javascript"),
            Language::Java => write!(f, "java"),
            Language::CSharp => write!(f, "csharp"),
            Language::Cpp => write!(f, "cpp"),
            Language::Rust => write!(f, "rust"),
            Language::Go => write!(f, "go"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObfuscationConfig {
    /// Encrypt bytecode / compiled code objects
    pub encrypt_bytecode: bool,

    /// Encrypt string constants
    pub encrypt_strings: bool,

    /// Rename identifiers (functions, classes, variables)
    pub rename_identifiers: bool,

    /// Enable control-flow flattening
    pub flatten_control_flow: bool,

    /// Insert opaque predicates
    pub opaque_predicates: bool,

    /// Inject dead code
    pub dead_code_injection: bool,

    /// Enable wrap mode (JIT decrypt/re-encrypt per function call)
    pub wrap_mode: bool,

    /// Enable virtualization for marked functions (heaviest protection)
    pub virtualize: bool,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        Self {
            encrypt_bytecode: true,
            encrypt_strings: true,
            rename_identifiers: true,
            flatten_control_flow: false, // off by default, moderate perf impact
            opaque_predicates: false,
            dead_code_injection: false,
            wrap_mode: true,
            virtualize: false, // opt-in only, heavy perf impact
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseConfig {
    /// Embed expiration date in obfuscated output
    pub expiry: Option<String>,

    /// Bind to device MAC address
    pub bind_mac: bool,

    /// Bind to device HDD serial
    pub bind_hdd: bool,

    /// Bind to device IP address
    pub bind_ip: bool,

    /// Periodic key re-validation interval (seconds), 0 = disabled
    pub periodic_check_secs: u64,

    /// Use outer key file (separate .lic file)
    pub outer_key: bool,
}

impl Default for LicenseConfig {
    fn default() -> Self {
        Self {
            expiry: None,
            bind_mac: false,
            bind_hdd: false,
            bind_ip: false,
            periodic_check_secs: 0,
            outer_key: false,
        }
    }
}

impl VeilGuardConfig {
    pub fn default_python(project_name: &str) -> Self {
        Self {
            project_name: project_name.to_string(),
            language: Language::Python,
            output_dir: PathBuf::from("dist"),
            obfuscation: ObfuscationConfig::default(),
            license: LicenseConfig::default(),
        }
    }

    pub fn save(&self, path: &Path) -> crate::Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    pub fn load(path: &Path) -> crate::Result<Self> {
        let json = std::fs::read_to_string(path)?;
        let config: Self = serde_json::from_str(&json)?;
        Ok(config)
    }

    pub fn default_path(project_dir: &Path) -> PathBuf {
        project_dir.join(".veilguard").join("config.json")
    }
}
