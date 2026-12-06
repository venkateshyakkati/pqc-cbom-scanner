use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error};
use regex::Regex;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

struct CodeRule {
    rule_id: &'static str,
    algorithm: &'static str,
    primitive: &'static str,
    risk_level: &'static str,
    regex: Regex,
}

fn get_rules() -> &'static Vec<CodeRule> {
    static RULES: OnceLock<Vec<CodeRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            CodeRule {
                rule_id: "CODE-HASH-MD5",
                algorithm: "MD5",
                primitive: "hash",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(hashlib\.md5|createHash\(['"]md5['"]\)|getInstance\(['"]MD5['"]\)|md5\.New\(|md5::(?:compute|Md5::new|Context::new)|Md5::digest\()"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-HASH-SHA1",
                algorithm: "SHA-1",
                primitive: "hash",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(hashlib\.sha1|createHash\(['"]sha1['"]\)|getInstance\(['"]SHA-?1['"]\)|sha1\.New\(|sha1::(?:Sha1::new|Sha1::digest)|ring::digest::SHA1(?:_FOR_LEGACY_USE_ONLY)?)"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-CIPHER-DES",
                algorithm: "DES / 3DES",
                primitive: "block-cipher",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(DES3?\.new\(|createCipheriv\(['"](?:des|des-ede3)|getInstance\(['"](?:DES|DESede)['"/])"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-CIPHER-RC4",
                algorithm: "RC4",
                primitive: "stream-cipher",
                risk_level: "CRITICAL (Broken Classical)",
                regex: Regex::new(
                    r#"(?i)(ARC4\.new\(|createCipheriv\(['"]rc4|getInstance\(['"](?:RC4|ARCFOUR)['"/])"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-SIG-RSA-JWT",
                algorithm: "RSA (JWT/Signature)",
                primitive: "signature",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(r#"(?i)['"]RS(256|384|512)['"]"#).unwrap(),
            },
            CodeRule {
                rule_id: "CODE-PKE-RSA",
                algorithm: "RSA",
                primitive: "pke",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(
                    r#"(?i)(rsa\.generate_private_key|RSA\.generate|generateKeyPair\(['"]rsa['"]|getInstance\(['"]RSA['"]\)|rsa\.GenerateKey|rsa::(?:RsaPrivateKey|RsaPublicKey|Pkcs1v15|Oaep)|ring::signature::RSA_|openssl::rsa::)"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-KEX-ECDH",
                algorithm: "ECDH / X25519",
                primitive: "key-agree",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(
                    r#"(?i)(ring::agreement::(?:X25519|ECDH_)|x25519_dalek::(?:EphemeralSecret|StaticSecret|PublicKey)|createECDH\(|KeyAgreement\.getInstance\(['"]ECDH['"]\))"#,
                )
                .unwrap(),
            },
            CodeRule {
                rule_id: "CODE-SIG-ECC",
                algorithm: "ECC / ECDSA / Ed25519",
                primitive: "signature",
                risk_level: "HIGH (Quantum-Vulnerable)",
                regex: Regex::new(
                    r#"(?i)(ec\.generate_private_key|ecdsa\.GenerateKey|getInstance\(['"]EC['"]\)|['"]ES(256|384|512)['"]|SECP(?:256|384)R1|Ed25519(?:Private|Public)Key|ed25519\.GenerateKey|ed25519_dalek::(?:SigningKey|VerifyingKey)|ring::signature::(?:ECDSA_|ED25519)|(?:p256|p384|k256)::(?:SecretKey|SigningKey|ecdsa)|openssl::ec::)"#,
                )
                .unwrap(),
            },
        ]
    })
}

/// Checks if a file is a supported source-code file (15 languages including Rust)
pub fn is_source_code_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_lowercase().as_str(),
            "rs" | "py"
                | "js"
                | "ts"
                | "jsx"
                | "tsx"
                | "java"
                | "go"
                | "c"
                | "cpp"
                | "h"
                | "hpp"
                | "cs"
                | "php"
                | "rb"
        ),
        None => false,
    }
}

/// Scans source code for weak or quantum-vulnerable crypto APIs without exporting raw source lines
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    let path_str = path.display().to_string();

    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            let stage = match e.kind() {
                ErrorKind::PermissionDenied => "Permission Denied",
                ErrorKind::InvalidData => "Non-UTF8 / Unreadable Source File",
                _ => "File Read Failed",
            };
            findings.push(make_scan_error(
                path_str,
                "Source Code File",
                stage,
                "static-regex",
                format!("Could not read source file: {}", e),
            ));
            return findings;
        }
    };

    let rules = get_rules();

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();

        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }

        // Skip Python hashes explicitly marked as non-cryptographic (cache keys, ETags, etc.)
        if trimmed
            .to_lowercase()
            .replace(' ', "")
            .contains("usedforsecurity=false")
        {
            continue;
        }

        for rule in rules {
            if let Some(m) = rule.regex.find(trimmed) {
                findings.push(CryptoFinding {
                    asset_id: format!("code:{}:{}", rule.rule_id, path_str),
                    file_path: path_str.clone(),
                    asset_type: "Source Code Reference".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: rule.algorithm.to_string(),
                    package_version: None,
                    primitive: Some(rule.primitive.to_string()),
                    oid: None,
                    signature_algorithm: None,
                    key_size_bits: None,
                    key_material_type: None,
                    protocol_type: None,
                    protocol_version: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: Some(0),
                    risk_level: rule.risk_level.to_string(),
                    confidence: Confidence::Low,
                    state: AssetState::Discovered,
                    detection_method: "static-regex".to_string(),
                    // Sanitized evidence only -- never export raw source line (prevents secret leakage)
                    details: format!(
                        "Line {} | Rule: {} | Matched token: {}",
                        line_idx + 1,
                        rule.rule_id,
                        m.as_str()
                    ),
                });
            }
        }
    }

    findings
}
