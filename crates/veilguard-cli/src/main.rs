use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::PathBuf;

mod commands;

#[derive(Parser)]
#[command(
    name = "veilguard",
    about = "Universal code obfuscation tool — free, open-source, no limits",
    version,
    author
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new VeilGuard project (generates secret seed + config)
    Init {
        /// Project name
        #[arg(short, long, default_value = "my_project")]
        name: String,

        /// Target language
        #[arg(short, long, default_value = "python")]
        language: String,
    },

    /// Obfuscate source files
    Obfuscate {
        /// Input file or directory
        #[arg(required = true)]
        input: PathBuf,

        /// Output directory
        #[arg(short, long, default_value = "dist")]
        output: PathBuf,

        /// Process directories recursively
        #[arg(short, long)]
        recursive: bool,

        /// Enable string encryption
        #[arg(long, default_value_t = true)]
        encrypt_strings: bool,

        /// Enable identifier renaming
        #[arg(long, default_value_t = true)]
        rename: bool,

        /// Enable wrap mode (JIT decrypt/re-encrypt)
        #[arg(long, default_value_t = true)]
        wrap_mode: bool,

        /// Enable control flow flattening
        #[arg(long)]
        flatten: bool,

        /// Entry point file (receives runtime init injection)
        #[arg(short, long)]
        entry: Option<String>,

        /// Bundle native runtime (_veilguard.pyd/.so) with output
        #[arg(long, default_value_t = true)]
        bundle_runtime: bool,
    },

    /// Generate a runtime license key for obfuscated scripts
    Keygen {
        /// Expiration date (YYYY-MM-DD) or number of days (e.g., "30")
        #[arg(short, long)]
        expire: Option<String>,

        /// Bind key to current device
        #[arg(short, long)]
        bind_device: bool,

        /// Custom data to embed in key
        #[arg(short, long)]
        data: Option<String>,

        /// Output path for the key file
        #[arg(short, long, default_value = "dist/veilguard.lic")]
        output: PathBuf,
    },

    /// Show or modify project configuration
    Config {
        /// Show current config
        #[arg(short, long)]
        show: bool,
    },

    /// Generate a PyInstaller spec file for the obfuscated output
    Freeze {
        /// Path to the obfuscated output directory
        #[arg(short, long, default_value = "dist")]
        dist: PathBuf,

        /// Entry point file (relative to dist dir)
        #[arg(short, long, default_value = "app.py")]
        entry: String,

        /// Application name for the executable
        #[arg(short, long)]
        name: Option<String>,

        /// Create a single-file executable (default: directory bundle)
        #[arg(long)]
        onefile: bool,
    },

    /// Show current device fingerprint
    Device,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Init { name, language } => commands::init::run(&name, &language),
        Commands::Obfuscate {
            input,
            output,
            recursive,
            encrypt_strings,
            rename,
            wrap_mode,
            flatten,
            entry,
            bundle_runtime,
        } => commands::obfuscate::run(
            &input,
            &output,
            recursive,
            encrypt_strings,
            rename,
            wrap_mode,
            flatten,
            entry,
            bundle_runtime,
        ),
        Commands::Keygen {
            expire,
            bind_device,
            data,
            output,
        } => commands::keygen::run(expire, bind_device, data, &output),
        Commands::Freeze {
            dist,
            entry,
            name,
            onefile,
        } => commands::freeze::run(&dist, &entry, name.as_deref(), onefile),
        Commands::Config { show } => commands::config::run(show),
        Commands::Device => commands::device::run(),
    };

    if let Err(e) = result {
        eprintln!("{} {}", "error:".red().bold(), e);
        std::process::exit(1);
    }
}
