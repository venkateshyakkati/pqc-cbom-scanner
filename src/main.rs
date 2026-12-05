use clap::Parser;
use ignore::WalkBuilder;
use std::path::PathBuf;

/// Offline-first Post-Quantum Cryptography (PQC) CBOM Scanner
#[derive(Parser, Debug)]
#[command(name = "pqc-cbom-scanner", version, about)]
struct Cli {
    /// Path to the folder or repository to scan
    #[arg(short, long, default_value = ".")]
    path: PathBuf,
}

fn main() {
    // 1. Read the arguments typed by the user in the terminal
    let cli = Cli::parse();

    println!("Scanning target: {}", cli.path.display());

    let mut file_count = 0;

    // 2. Walk the folder while respecting .gitignore
    for result in WalkBuilder::new(&cli.path).build() {
        match result {
            Ok(entry) => {
                // Only count actual files, skip folder names
                if entry.file_type().is_some_and(|ft| ft.is_file()) {
                    file_count += 1;
                    println!("  [FILE] {}", entry.path().display());
                }
            }
            Err(err) => {
                eprintln!("  [ERROR] {}", err);
            }
        }
    }

    println!("\nDone! Total files discovered: {}", file_count);
}