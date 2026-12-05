mod cbom;
mod cert_scanner;
mod code_scanner;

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

    /// Output path for the CycloneDX 1.6 CBOM JSON file
    #[arg(short, long, default_value = "cbom.json")]
    output: PathBuf,
}

fn main() {
    let cli = Cli::parse();
    println!("Scanning target: {}\n", cli.path.display());

    let mut files_scanned = 0;
    let mut all_findings = Vec::new();

    for result in WalkBuilder::new(&cli.path).build() {
        if let Ok(entry) = result {
            let path = entry.path();
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                files_scanned += 1;

                let findings = if cert_scanner::is_cert_or_key_file(path) {
                    cert_scanner::scan_file(path)
                } else if code_scanner::is_source_code_file(path) {
                    code_scanner::scan_file(path)
                } else {
                    Vec::new()
                };

                for f in findings {
                    println!(
                        "[{}] {} ({}) -> {} | {}",
                        f.risk_level, f.asset_type, f.algorithm, f.file_path, f.details
                    );
                    all_findings.push(f);
                }
            }
        }
    }

    println!(
        "\nScan complete. Files checked: {} | Cryptographic assets found: {}",
        files_scanned,
        all_findings.len()
    );

    match cbom::write_cbom(&all_findings, &cli.output) {
        Ok(_) => println!("CycloneDX 1.6 CBOM saved to: {}", cli.output.display()),
        Err(err) => eprintln!("Error exporting CBOM: {}", err),
    }
}