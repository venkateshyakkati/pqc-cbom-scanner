use crate::cert_scanner::CryptoFinding;
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

struct DepRule {
    ecosystem: &'static str,
    library: &'static str,
    risk_level: &'static str,
    note: &'static str,
    regex: Regex,
}

fn get_rules() -> &'static Vec<DepRule> {
    static RULES: OnceLock<Vec<DepRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // Node.js (package.json)
            DepRule {
                ecosystem: "Node.js",
                library: "jsonwebtoken / node-rsa / elliptic",
                risk_level: "HIGH (Quantum-Vulnerable Dependency)",
                note: "Relies on classical RSA/ECC signatures; plan migration to ML-DSA",
                regex: Regex::new(r#"(?i)"(jsonwebtoken|node-rsa|elliptic|node-forge)"\s*:"#).unwrap(),
            },
            DepRule {
                ecosystem: "Node.js",
                library: "md5 / sha1 / crypto-js",
                risk_level: "CRITICAL (Broken / Legacy Crypto Dependency)",
                note: "Contains weak classical hashes or deprecated symmetric primitives",
                regex: Regex::new(r#"(?i)"(md5|sha1|crypto-js)"\s*:"#).unwrap(),
            },
            // Python (requirements.txt)
            DepRule {
                ecosystem: "Python",
                library: "pycrypto",
                risk_level: "CRITICAL (Unmaintained & Vulnerable)",
                note: "Abandoned library with known vulnerabilities; replace immediately",
                regex: Regex::new(r"(?i)^pycrypto(\b|==|>=|<=|~=|!=)").unwrap(),
            },
            DepRule {
                ecosystem: "Python",
                library: "pycryptodome / cryptography / pyjwt / rsa / ecdsa / paramiko",
                risk_level: "HIGH (Quantum-Vulnerable Dependency)",
                note: "Verify RSA/ECC usage and track PQC (ML-KEM/ML-DSA) upgrades",
                regex: Regex::new(r"(?i)^(pycryptodome|pycryptodomex|cryptography|pyjwt|rsa|ecdsa|paramiko)(\b|==|>=|<=|~=|!=)").unwrap(),
            },
            // Java (pom.xml)
            DepRule {
                ecosystem: "Java",
                library: "Bouncy Castle / JJWT / Auth0 Java-JWT / Nimbus JOSE",
                risk_level: "HIGH (Quantum-Vulnerable Dependency)",
                note: "Audit classical RSA/ECDSA key usage; upgrade to Bouncy Castle PQC APIs",
                regex: Regex::new(r"(?i)<artifactId>(bcprov-jdk\w*|jjwt\S*|java-jwt|nimbus-jose-jwt)</artifactId>").unwrap(),
            },
            // Go (go.mod)
            DepRule {
                ecosystem: "Go",
                library: "github.com/dgrijalva/jwt-go",
                risk_level: "CRITICAL (Deprecated & Vulnerable JWT Library)",
                note: "Unmaintained library with known CVEs; migrate away immediately",
                regex: Regex::new(r"(?i)github\.com/dgrijalva/jwt-go").unwrap(),
            },
            DepRule {
                ecosystem: "Go",
                library: "golang.org/x/crypto / golang-jwt",
                risk_level: "HIGH (Quantum-Vulnerable Dependency)",
                note: "Inspect for classical SSH/RSA/ECDSA usage; enable Go PQC TLS defaults",
                regex: Regex::new(r"(?i)(golang\.org/x/crypto|github\.com/golang-jwt/jwt)").unwrap(),
            },
        ]
    })
}

/// Checks if a file is a supported dependency manifest
pub fn is_dependency_file(path: &Path) -> bool {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => matches!(
            name.to_lowercase().as_str(),
            "package.json" | "requirements.txt" | "pom.xml" | "go.mod"
        ),
        None => false,
    }
}

/// Scans dependency manifests for classical or broken cryptographic libraries
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(_) => return findings,
    };

    let rules = get_rules();
    let path_str = path.display().to_string();

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }

        for rule in rules {
            if rule.regex.is_match(trimmed) {
                findings.push(CryptoFinding {
                    file_path: path_str.clone(),
                    asset_type: format!("{} Dependency", rule.ecosystem),
                    algorithm: rule.library.to_string(),
                    risk_level: rule.risk_level.to_string(),
                    details: format!("Line {}: {} ({})", line_idx + 1, trimmed, rule.note),
                });
            }
        }
    }

    findings
}