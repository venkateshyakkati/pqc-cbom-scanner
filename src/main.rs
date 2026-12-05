mod cbom;
mod cert_scanner;
mod code_scanner;
mod config_scanner;
mod dep_scanner;
mod report;
mod tls_scanner;

use clap::Parser;
use ignore::WalkBuilder;
use std::path::PathBuf;
use std::process;

/// Offline-first Post-Quantum Cryptography (PQC) CBOM Scanner
#[derive(Parser, Debug)]
#[command(name = "pqc-cbom-scanner", version, about)]
struct Cli {
    /// Path to the folder or repository to scan
    #[arg(short, long, default_value = ".")]
    path: PathBuf,

    /// Optional live TLS endpoint to probe (e.g., example.com:443)
    #[arg(short, long)]
    target: Option<String>,

    /// Output path for the CycloneDX 1.6 CBOM JSON file
    #[arg(short, long, default_value = "cbom.json")]
    output: PathBuf,

    /// Output path for the Executive HTML/PDF Readiness Report
    #[arg(short, long, default_value = "pqc-report.html")]
    report: PathBuf,

    /// Optional agency/company name to white-label the executive HTML/PDF report
    #[arg(long)]
    company_name: Option<String>,

    /// Optional path to a local PNG, JPG, or SVG logo to embed in the HTML/PDF report
    #[arg(long)]
    logo: Option<PathBuf>,

    /// Exit with status code 1 if any HIGH or CRITICAL findings are detected (for CI/CD pipelines)
    #[arg(long, default_value_t = false)]
    fail_on_high: bool,
}

fn main() {
    let cli = Cli::parse();
    println!("Scanning folder: {}\n", cli.path.display());

    let mut files_scanned = 0;
    let mut all_findings = Vec::new();

    // 1. Scan local files (certs, keys, source code)
    for result in WalkBuilder::new(&cli.path).build() {
        if let Ok(entry) = result {
            let path = entry.path();
            if entry.file_type().is_some_and(|ft| ft.is_file()) {
                files_scanned += 1;

                let findings = if cert_scanner::is_cert_or_key_file(path) {
                    cert_scanner::scan_file(path)
                } else if dep_scanner::is_dependency_file(path) {
                    dep_scanner::scan_file(path)
                } else if config_scanner::is_config_file(path) {
                    config_scanner::scan_file(path)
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

    // 2. Optional live TLS endpoint scan
    if let Some(ref target) = cli.target {
        println!("\nProbing live TLS endpoint: {}", target);
        let tls_findings = tls_scanner::scan_endpoint(target);
        for f in tls_findings {
            println!(
                "[{}] {} ({}) -> {} | {}",
                f.risk_level, f.asset_type, f.algorithm, f.file_path, f.details
            );
            all_findings.push(f);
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

    match report::write_html_report(
        &all_findings,
        &cli.path,
        files_scanned,
        &cli.report,
        cli.company_name.as_deref(),
        cli.logo.as_deref(),
    ) {
        Ok(_) => println!("Executive HTML report saved to: {}", cli.report.display()),
        Err(err) => eprintln!("Error exporting HTML report: {}", err),
    }

    // 3. CI/CD Gate: Fail the pipeline if HIGH or CRITICAL risks exist
    if cli.fail_on_high {
        let has_blocking_risk = all_findings
            .iter()
            .any(|f| f.risk_level.contains("HIGH") || f.risk_level.contains("CRITICAL"));

        if has_blocking_risk {
            eprintln!("\n[CI GATE FAILED] HIGH or CRITICAL cryptographic risks detected.");
            process::exit(1);
        }
    }
}