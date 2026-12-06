use clap::Parser;
use ignore::WalkBuilder;
use pqc_cbom_scanner::models::{AssetState, CbomAssetKind, CryptoFinding, make_scan_error};
use pqc_cbom_scanner::{
    cbom, cert_scanner, code_scanner, config_scanner, dep_scanner, report, tls_scanner,
};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

/// Offline-first Post-Quantum Cryptography (PQC) CBOM Scanner
#[derive(Parser, Debug)]
#[command(name = "pqc-cbom-scanner", version, about)]
struct Cli {
    /// Path to the folder or repository to scan (defaults to '.' when no TLS targets are provided; omit with --target/--targets-file for TLS-only mode)
    #[arg(short, long)]
    path: Option<PathBuf>,

    /// Optional live TLS endpoint to probe (e.g., example.com:443)
    #[arg(short, long)]
    target: Option<String>,

    /// Optional path to a text file containing one live TLS endpoint per line
    #[arg(long)]
    targets_file: Option<PathBuf>,

    /// Optional path to a custom PEM CA bundle for probing endpoints signed by private enterprise CAs
    #[arg(long)]
    ca_bundle: Option<PathBuf>,

    /// Output path for the CycloneDX 1.6 CBOM JSON file
    #[arg(short, long, default_value = "cbom.json")]
    output: PathBuf,

    /// Output path for the HTML Readiness Report
    #[arg(short, long, default_value = "pqc-report.html")]
    report: PathBuf,

    /// Exit with status code 1 if any HIGH or CRITICAL findings are detected (for CI/CD pipelines)
    #[arg(long, default_value_t = false)]
    fail_on_high: bool,

    /// Exit with status code 3 if any INCONCLUSIVE items or scan errors occur (for strict CI/CD pipelines)
    #[arg(long, default_value_t = false)]
    fail_on_inconclusive: bool,
}

fn print_finding(f: &CryptoFinding) {
    println!(
        "[{}] [{} | {} Conf] {} ({}) -> {} | {}",
        f.risk_level, f.state, f.confidence, f.asset_type, f.algorithm, f.file_path, f.details
    );
}

fn main() {
    let cli = Cli::parse();

    let local_scan_path: Option<PathBuf> = match (&cli.path, &cli.target, &cli.targets_file) {
        (Some(p), _, _) => Some(p.clone()),
        (None, None, None) => Some(PathBuf::from(".")),
        (None, _, _) => None,
    };

    let mut files_scanned = 0usize;
    let mut all_findings = Vec::new();
    let mut had_export_or_io_error = false;

    // 1. Optional local filesystem scan (skipped automatically in TLS-only mode)
    if let Some(ref scan_dir) = local_scan_path {
        println!("Scanning folder: {}\n", scan_dir.display());

        let ignored_dirs = [
            "venv",
            ".venv",
            "env",
            "node_modules",
            "target",
            "dist",
            "build",
            "__pycache__",
            ".git",
            ".next",
            "vendor",
        ];

        let walker = WalkBuilder::new(scan_dir)
            .filter_entry(move |entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if entry.file_type().is_some_and(|ft| ft.is_dir())
                    && let Some(name) = entry.file_name().to_str()
                    && ignored_dirs.iter().any(|&d| d.eq_ignore_ascii_case(name))
                {
                    return false;
                }
                true
            })
            .build();

        for result in walker {
            match result {
                Ok(entry) => {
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
                            print_finding(&f);
                            all_findings.push(f);
                        }
                    }
                }
                Err(err) => {
                    let f = make_scan_error(
                        scan_dir.display().to_string(),
                        "Filesystem Traversal",
                        "Directory Traversal Failed",
                        "directory-walker",
                        err.to_string(),
                    );
                    print_finding(&f);
                    all_findings.push(f);
                }
            }
        }
    } else {
        println!("Running in TLS-only mode (local filesystem scan skipped).");
    }

    // 2. Optional single live TLS endpoint scan
    if let Some(ref target) = cli.target {
        println!("\nProbing live TLS endpoint: {}", target);
        for f in tls_scanner::scan_endpoint_with_ca(target, cli.ca_bundle.as_deref()) {
            print_finding(&f);
            all_findings.push(f);
        }
    }

    // 3. Optional batch live TLS endpoint scan from a file
    if let Some(ref targets_path) = cli.targets_file {
        match fs::read_to_string(targets_path) {
            Ok(content) => {
                for line in content.lines() {
                    let target = line.trim();
                    if target.is_empty() || target.starts_with('#') {
                        continue;
                    }
                    println!("\nProbing live TLS endpoint: {}", target);
                    for f in tls_scanner::scan_endpoint_with_ca(target, cli.ca_bundle.as_deref()) {
                        print_finding(&f);
                        all_findings.push(f);
                    }
                }
            }
            Err(e) => {
                had_export_or_io_error = true;
                let f = make_scan_error(
                    targets_path.display().to_string(),
                    "Targets File",
                    "Targets File Read Failed",
                    "batch-tls-loader",
                    format!("Could not read targets file: {}", e),
                );
                print_finding(&f);
                all_findings.push(f);
            }
        }
    }

    let inconclusive_count = all_findings
        .iter()
        .filter(|f| f.state == AssetState::Inconclusive || f.cbom_kind == CbomAssetKind::ScanError)
        .count();
    let unique_assets = all_findings
        .iter()
        .filter(|f| f.state != AssetState::Inconclusive && f.cbom_kind != CbomAssetKind::ScanError)
        .map(|f| f.asset_id.as_str())
        .collect::<HashSet<_>>()
        .len();
    let unique_confirmed = all_findings
        .iter()
        .filter(|f| {
            matches!(f.state, AssetState::Observed | AssetState::Configured)
                && !f.risk_level.starts_with("INFO")
        })
        .map(|f| f.asset_id.as_str())
        .collect::<HashSet<_>>()
        .len();
    let review_count = all_findings
        .iter()
        .filter(|f| {
            f.state != AssetState::Inconclusive
                && f.cbom_kind != CbomAssetKind::ScanError
                && !(matches!(f.state, AssetState::Observed | AssetState::Configured)
                    && !f.risk_level.starts_with("INFO"))
        })
        .count();

    println!(
        "\nScan complete. Files checked: {} | Unique assets: {} | Unique confirmed: {} | Review: {} | Inconclusive: {}",
        files_scanned, unique_assets, unique_confirmed, review_count, inconclusive_count
    );

    if inconclusive_count > 0 {
        eprintln!(
            "[WARNING] {} item(s) returned INCONCLUSIVE results. Do not treat incomplete scans as clean.",
            inconclusive_count
        );
    }

    match cbom::write_cbom(&all_findings, &cli.output) {
        Ok(_) => println!("CycloneDX 1.6 CBOM saved to: {}", cli.output.display()),
        Err(err) => {
            eprintln!("[ERROR] Failed to export CBOM: {}", err);
            had_export_or_io_error = true;
        }
    }

    let report_scope = local_scan_path
        .as_deref()
        .unwrap_or_else(|| Path::new("Live TLS Endpoints Only"));

    match report::write_html_report(&all_findings, report_scope, files_scanned, &cli.report) {
        Ok(_) => println!("HTML report saved to: {}", cli.report.display()),
        Err(err) => {
            eprintln!("[ERROR] Failed to export HTML report: {}", err);
            had_export_or_io_error = true;
        }
    }

    if had_export_or_io_error {
        eprintln!("\n[SCAN ERROR] One or more required files failed to read or export.");
        process::exit(2);
    }

    // 4. CI/CD Gate: Fail the pipeline if HIGH or CRITICAL risks exist
    if cli.fail_on_high {
        let has_blocking_risk = all_findings
            .iter()
            .any(|f| f.risk_level.contains("HIGH") || f.risk_level.contains("CRITICAL"));

        if has_blocking_risk {
            eprintln!("\n[CI GATE FAILED] HIGH or CRITICAL cryptographic risks detected.");
            process::exit(1);
        }
    }

    // 5. Strict CI/CD Gate: Fail the pipeline if any targets/files were inconclusive
    if cli.fail_on_inconclusive && inconclusive_count > 0 {
        eprintln!(
            "\n[CI GATE FAILED] {} INCONCLUSIVE item(s) detected. Incomplete scans are blocked by --fail-on-inconclusive.",
            inconclusive_count
        );
        process::exit(3);
    }
}
