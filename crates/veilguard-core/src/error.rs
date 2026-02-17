use thiserror::Error;

#[derive(Error, Debug)]
pub enum VeilGuardError {
    #[error("Project not initialized. Run `veilguard init` first.")]
    NotInitialized,

    #[error("Seed file not found at {0}")]
    SeedNotFound(String),

    #[error("Invalid seed file: {0}")]
    InvalidSeed(String),

    #[error("Encryption error: {0}")]
    Encryption(String),

    #[error("Decryption error: {0}")]
    Decryption(String),

    #[error("Key generation error: {0}")]
    KeyGen(String),

    #[error("Key validation failed: {0}")]
    KeyValidation(String),

    #[error("Unsupported language: {0}")]
    UnsupportedLanguage(String),

    #[error("Python bytecode error: {0}")]
    PythonBytecode(String),

    #[error("File I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VeilGuardError>;
