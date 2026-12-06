use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error};
use regex::Regex;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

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

struct DepRegexes {
    node_pkg: Regex,
    python_pkg: Regex,
    maven_artifact: Regex,
    maven_version: Regex,
    go_mod_pkg: Regex,
}

fn get_regexes() -> &'static DepRegexes {
    static RE: OnceLock<DepRegexes> = OnceLock::new();
    RE.get_or_init(|| DepRegexes {
        node_pkg: Regex::new(
            r#"(?i)"(md5|sha1|jsonwebtoken|node-rsa|elliptic|node-forge|crypto-js)"\s*:\s*"([^"]+)""#,
        )
        .unwrap(),
        python_pkg: Regex::new(
            r"(?i)^(pycrypto|pycryptodome|pycryptodomex|cryptography|pyjwt|rsa|ecdsa|paramiko)(?:\[[^\]]*\])?\s*((?:==|>=|<=|~=|!=|>|<)[^\s;#]+)?",
        )
        .unwrap(),
        maven_artifact: Regex::new(
            r"(?i)<artifactId>(bcprov-jdk\w*|jjwt\S*|java-jwt|nimbus-jose-jwt)</artifactId>",
        )
        .unwrap(),
        maven_version: Regex::new(r"(?i)<version>([^<]+)</version>").unwrap(),
        go_mod_pkg: Regex::new(
            r"(?i)^(?:require\s+)?(github\.com/dgrijalva/jwt-go|golang\.org/x/crypto|github\.com/golang-jwt/jwt(?:/v\d+)?)\s+(v[^\s]+)",
        )
        .unwrap(),
    })
}

#[allow(clippy::too_many_arguments)]
fn make_dep_finding(
    path_str: &str,
    ecosystem: &str,
    pkg_name: String,
    version: Option<String>,
    risk_level: &str,
    confidence: Confidence,
    line_no: usize,
    note: &str,
) -> CryptoFinding {
    let ver_display = version.as_deref().unwrap_or("unspecified");
    let asset_id = format!(
        "dep:{}:{}@{}",
        ecosystem.to_lowercase(),
        pkg_name,
        ver_display
    );
    let details = format!(
        "Line {} | Package: {} | Version: {} | {}",
        line_no, pkg_name, ver_display, note
    );

    CryptoFinding {
        asset_id,
        file_path: path_str.to_string(),
        asset_type: format!("{} Dependency", ecosystem),
        cbom_kind: CbomAssetKind::Library,
        algorithm: pkg_name,
        package_version: version,
        primitive: None,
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
        nist_quantum_level: None,
        risk_level: risk_level.to_string(),
        confidence,
        state: AssetState::Discovered,
        detection_method: "dependency-manifest-parser".to_string(),
        details,
    }
}

/// Scans dependency manifests for broken or crypto-capable libraries with exact package names & versions
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    let path_str = path.display().to_string();

    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            let stage = if e.kind() == ErrorKind::PermissionDenied {
                "Permission Denied"
            } else {
                "File Read Failed"
            };
            findings.push(make_scan_error(
                path_str,
                "Dependency Manifest",
                stage,
                "dependency-manifest-parser",
                format!("Could not read dependency manifest: {}", e),
            ));
            return findings;
        }
    };

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let re = get_regexes();
    let lines: Vec<&str> = content.lines().collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let line_no = idx + 1;

        match file_name.as_str() {
            "package.json" => {
                for cap in re.node_pkg.captures_iter(trimmed) {
                    let pkg = cap[1].to_lowercase();
                    let ver = Some(cap[2].to_string());
                    let (risk, conf, note) = match pkg.as_str() {
                        "md5" | "sha1" => (
                            "CRITICAL (Broken Hash Dependency)",
                            Confidence::High,
                            "Implements a broken classical hash; verify and migrate to SHA-256+",
                        ),
                        _ => (
                            "INFO (Crypto-Capable Dependency — Inspect Algorithm Usage)",
                            Confidence::Medium,
                            "Supports multiple algorithms (including HMAC/AES); inspect actual usage",
                        ),
                    };
                    findings.push(make_dep_finding(
                        &path_str, "Node.js", pkg, ver, risk, conf, line_no, note,
                    ));
                }
            }
            "requirements.txt" => {
                if let Some(cap) = re.python_pkg.captures(trimmed) {
                    let pkg = cap[1].to_lowercase();
                    let ver = cap.get(2).map(|m| m.as_str().to_string());
                    let (risk, conf, note) = if pkg == "pycrypto" {
                        (
                            "CRITICAL (Unmaintained & Vulnerable Dependency)",
                            Confidence::High,
                            "Abandoned library with known vulnerabilities; replace immediately",
                        )
                    } else {
                        (
                            "INFO (Crypto-Capable Dependency — Inspect Algorithm Usage)",
                            Confidence::Medium,
                            "Inspect actual code paths to confirm whether RSA/ECC algorithms are used",
                        )
                    };
                    findings.push(make_dep_finding(
                        &path_str, "Python", pkg, ver, risk, conf, line_no, note,
                    ));
                }
            }
            "pom.xml" => {
                if let Some(cap) = re.maven_artifact.captures(trimmed) {
                    let pkg = cap[1].to_string();
                    let mut ver = None;
                    for lookahead in lines.iter().skip(idx + 1).take(3) {
                        if lookahead.contains("</dependency>") {
                            break;
                        }
                        if let Some(vcap) = re.maven_version.captures(lookahead) {
                            ver = Some(vcap[1].trim().to_string());
                            break;
                        }
                    }
                    findings.push(make_dep_finding(
                        &path_str,
                        "Java",
                        pkg,
                        ver,
                        "INFO (Crypto-Capable Dependency — Inspect Algorithm Usage)",
                        Confidence::Medium,
                        line_no,
                        "Audit invoked primitives/algorithms; Bouncy Castle also supports NIST PQC APIs",
                    ));
                }
            }
            "go.mod" => {
                if let Some(cap) = re.go_mod_pkg.captures(trimmed) {
                    let pkg = cap[1].to_string();
                    let ver = Some(cap[2].to_string());
                    let (risk, conf, note) = if pkg
                        .eq_ignore_ascii_case("github.com/dgrijalva/jwt-go")
                    {
                        (
                            "CRITICAL (Deprecated & Vulnerable JWT Library)",
                            Confidence::High,
                            "Unmaintained library with known CVEs; migrate to a maintained JWT library",
                        )
                    } else {
                        (
                            "INFO (Crypto-Capable Dependency — Inspect Algorithm Usage)",
                            Confidence::Medium,
                            "Inspect actual SSH/TLS/JWT algorithm configuration",
                        )
                    };
                    findings.push(make_dep_finding(
                        &path_str, "Go", pkg, ver, risk, conf, line_no, note,
                    ));
                }
            }
            _ => {}
        }
    }

    findings
}
