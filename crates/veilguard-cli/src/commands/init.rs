use colored::Colorize;
use std::path::Path;
use veilguard_core::config::{Language, VeilGuardConfig};
use veilguard_core::seed::ProjectSeed;

pub fn run(name: &str, language: &str) -> anyhow::Result<()> {
    let project_dir = std::env::current_dir()?;
    let vg_dir = project_dir.join(".veilguard");

    if vg_dir.exists() {
        println!(
            "{} Project already initialized in {}",
            "warning:".yellow().bold(),
            vg_dir.display()
        );
        println!("  Delete .veilguard/ to reinitialize.");
        return Ok(());
    }

    std::fs::create_dir_all(&vg_dir)?;

    // Generate the secret seed
    let seed = ProjectSeed::generate();
    let seed_path = ProjectSeed::default_path(&project_dir);
    seed.save(&seed_path)?;

    // Parse language
    let lang = match language.to_lowercase().as_str() {
        "python" | "py" => Language::Python,
        "javascript" | "js" => Language::JavaScript,
        "java" => Language::Java,
        "csharp" | "cs" | "c#" => Language::CSharp,
        "cpp" | "c++" | "c" => Language::Cpp,
        "rust" | "rs" => Language::Rust,
        "go" | "golang" => Language::Go,
        _ => {
            println!(
                "{} Unknown language '{}', defaulting to Python",
                "warning:".yellow().bold(),
                language
            );
            Language::Python
        }
    };

    // Create default config
    let config = VeilGuardConfig {
        project_name: name.to_string(),
        language: lang,
        output_dir: "dist".into(),
        obfuscation: Default::default(),
        license: Default::default(),
    };
    let config_path = VeilGuardConfig::default_path(&project_dir);
    config.save(&config_path)?;

    // Add .veilguard/seed.json to .gitignore
    let gitignore_path = project_dir.join(".gitignore");
    append_gitignore(&gitignore_path)?;

    println!("{}", "✓ VeilGuard initialized!".green().bold());
    println!();
    println!("  {} {}", "Project:".bold(), name);
    println!("  {} {}", "Language:".bold(), config.language);
    println!("  {} {}", "Seed:".bold(), seed_path.display());
    println!("  {} {}", "Config:".bold(), config_path.display());
    println!();
    println!(
        "  {} The seed file is your secret key. {} share it.",
        "⚠".yellow(),
        "Do NOT".red().bold()
    );
    println!(
        "  It's been added to .gitignore automatically."
    );
    println!();
    println!("  Next: {} to protect your code.", "veilguard obfuscate <file>".cyan());

    Ok(())
}

fn append_gitignore(path: &Path) -> anyhow::Result<()> {
    let entry = "\n# VeilGuard secret seed — NEVER commit this\n.veilguard/seed.json\n";

    if path.exists() {
        let content = std::fs::read_to_string(path)?;
        if content.contains(".veilguard/seed.json") {
            return Ok(()); // already there
        }
        std::fs::write(path, format!("{content}{entry}"))?;
    } else {
        std::fs::write(path, entry)?;
    }

    Ok(())
}
