mod cert_scanner;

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
    let cli = Cli::parse();
    println!("Scanning target: {}\n", cli.path.display());

    let mut files_scanned = 0;
    let mut total_findings = 0;

    for result in WalkBuilder::new(&cli.path).build() {
        if let Ok(entry) = result {
            let path = entry.path();
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                files_scanned += 1;

                // If it's a certificate or key file, scan it
                if cert_scanner::is_cert_or_key_file(path) {
                    let findings = cert_scanner::scan_file(path);
                    for f in findings {
                        total_findings += 1;
                        println!("[{}] {}", f.risk_level, f.asset_type);
                        println!("  File:      {}", f.file_path);
                        println!("  Algorithm: {}", f.algorithm);
                        println!("  Details:   {}\n", f.details);
                    }
                }
            }
        }
    }

    println!(
        "Scan complete. Files checked: {} | Cryptographic assets found: {}",
        files_scanned, total_findings
    );
}