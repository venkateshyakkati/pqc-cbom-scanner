use crate::cert_scanner::CryptoFinding;
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

struct CodeRule {
    algorithm: &'static str,
    risk_level: &'static str,
    regex: Regex,
}

/// Compiles our detection rules ONCE and reuses them across all files
fn get_rules() -> &'static Vec<CodeRule> {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CodeRule {
                algorithm: "MD5",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(hashlib\.md5|createHash\(['"]md5['"]\)|getInstance\(['"]MD5['"]\)|md5\.New\()"#
                ).unwrap(),
            },
            CodeRule {
                algorithm: "SHA-1",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(hashlib\.sha1|createHash\(['"]sha1['"]\)|getInstance\(['"]SHA-?1['"]\)|sha1\.New\()"#
                ).unwrap(),
            },
            CodeRule {
                algorithm: "RSA",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(
                    r#"(?i)(rsa\.generate_private_key|RSA\.generate|generateKeyPair\(['"]rsa['"]|getInstance\(['"]RSA['"]\)|rsa\.GenerateKey|['"]RS(256|384|512)['"])"#
                ).unwrap(),
            },
            CodeRule {
                algorithm: "ECC / ECDSA / Ed25519",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(
                    r#"(?i)(ec\.generate_private_key|ecdsa\.GenerateKey|getInstance\(['"]EC['"]\)|['"]ES(256|384|512)['"]|SECP256R1|Ed25519)"#
                ).unwrap(),
            },
        ]
    })
}

/// Checks if a file is a supported source-code file
pub fn is_source_code_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_lowercase().as_str(),
            "py" | "js" | "ts" | "jsx" | "tsx" | "java" | "go" | "c" | "cpp" | "h" | "hpp" | "cs" | "php" | "rb"
        ),
        None => false,
    }
}

/// Scans a source-code file line-by-line for weak or quantum-vulnerable crypto APIs
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();

    // Read file as UTF-8 text (skip binary or unreadable files)
    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return findings,
    };

    let rules = get_rules();
    let path_str = path.display().to_string();

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();

        // Skip empty lines and basic single-line comments to reduce false positives
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }

        for rule in rules {
            if rule.regex.is_match(trimmed) {
                findings.push(CryptoFinding {
                    file_path: path_str.clone(),
                    asset_type: "Source Code Reference".to_string(),
                    algorithm: rule.algorithm.to_string(),
                    risk_level: rule.risk_level.to_string(),
                    details: format!("Line {}: {}", line_idx + 1, trimmed),
                });
            }
        }
    }

    findings
}