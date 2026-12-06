use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error};
use regex::Regex;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

/// Checks if a file is a supported server or container configuration file
pub fn is_config_file(path: &Path) -> bool {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => {
            let lower = name.to_lowercase();
            lower == "nginx.conf"
                || lower == "sshd_config"
                || lower == "dockerfile"
                || lower.starts_with("dockerfile.")
        }
        None => false,
    }
}

/// Parses an Nginx `ssl_ciphers` directive semantically, ignoring excluded (`!` / `-`) ciphers
fn find_enabled_weak_nginx_ciphers(line: &str) -> Vec<String> {
    let lower = line.to_lowercase();
    if !lower.starts_with("ssl_ciphers") {
        return Vec::new();
    }

    // Strip directive name, trailing semicolon, and surrounding quotes
    let rest = line["ssl_ciphers".len()..]
        .trim()
        .trim_end_matches(';')
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');

    let mut weak_found = Vec::new();

    for raw_token in rest.split(|c: char| c == ':' || c.is_whitespace()) {
        let token = raw_token.trim();
        if token.is_empty() || token.starts_with('!') || token.starts_with('-') {
            // Explicitly excluded or removed from OpenSSL cipher list
            continue;
        }

        let cleaned = token.trim_start_matches('+');
        let upper = cleaned.to_uppercase();

        let is_weak = upper.split(['-', '_']).any(|part| {
            matches!(
                part,
                "RC4"
                    | "DES"
                    | "3DES"
                    | "CBC3"
                    | "MD5"
                    | "NULL"
                    | "ANULL"
                    | "ENULL"
                    | "EXPORT"
                    | "EXP"
                    | "ADH"
                    | "AECDH"
                    | "LOW"
            )
        });

        if is_weak && !weak_found.contains(&cleaned.to_string()) {
            weak_found.push(cleaned.to_string());
        }
    }

    weak_found
}

struct ConfigRegexes {
    nginx_legacy_tls: Regex,
    nginx_dhparam: Regex,
    ssh_dsa_hostkey: Regex,
    ssh_classical_hostkey: Regex,
    ssh_classical_kex: Regex,
    docker_old_base: Regex,
    docker_keygen: Regex,
}

fn get_regexes() -> &'static ConfigRegexes {
    static RE: OnceLock<ConfigRegexes> = OnceLock::new();
    RE.get_or_init(|| ConfigRegexes {
        nginx_legacy_tls: Regex::new(
            r"(?i)(?:^|\s)(SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)(?:\s|;|$)",
        )
        .unwrap(),
        nginx_dhparam: Regex::new(r"(?i)^\s*ssl_dhparam\s+").unwrap(),
        ssh_dsa_hostkey: Regex::new(r"(?i)^HostKey\s+.*ssh_host_dsa_key").unwrap(),
        ssh_classical_hostkey: Regex::new(
            r"(?i)^HostKey\s+.*ssh_host_(rsa|ecdsa|ed25519)_key",
        )
        .unwrap(),
        ssh_classical_kex: Regex::new(r"(?i)^KexAlgorithms\s+.*(diffie-hellman|ecdh-sha2)")
            .unwrap(),
        docker_old_base: Regex::new(
            r"(?i)^FROM\s+(ubuntu:(?:16|18|20)\.04|debian:(?:buster|bullseye)|alpine:3\.(?:1[0-8])|node:(?:12|14|16)|python:3\.(?:7|8|9))\b",
        )
        .unwrap(),
        docker_keygen: Regex::new(
            r"(?i)(openssl\s+genrsa|ssh-keygen\s+[^#\n]*-t\s+(rsa|dsa|ecdsa))",
        )
        .unwrap(),
    })
}

/// Scans Nginx, SSH, and Docker configs without exporting raw lines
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
                "Configuration File",
                stage,
                "config-parser",
                format!("Could not read config file: {}", e),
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

    for (line_idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line_no = line_idx + 1;

        // 1. Nginx configuration rules
        if file_name == "nginx.conf" {
            if trimmed.to_lowercase().starts_with("ssl_protocols") {
                let matched_protos: Vec<String> = re
                    .nginx_legacy_tls
                    .captures_iter(trimmed)
                    .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_string()))
                    .collect();
                if !matched_protos.is_empty() {
                    findings.push(CryptoFinding {
                        asset_id: format!("config:CONFIG-NGINX-LEGACY-TLS:{}", path_str),
                        file_path: path_str.clone(),
                        asset_type: "Nginx Config".to_string(),
                        cbom_kind: CbomAssetKind::Protocol,
                        algorithm: "Legacy SSL/TLS Protocol (SSLv2/SSLv3/TLS 1.0/1.1)".to_string(),
                        package_version: None,
                        primitive: None,
                        oid: None,
                        signature_algorithm: None,
                        key_size_bits: None,
                        key_material_type: None,
                        protocol_type: Some("tls".to_string()),
                        protocol_version: Some(matched_protos.join(",")),
                        cert_subject: None,
                        cert_issuer: None,
                        cert_serial: None,
                        cert_not_before: None,
                        cert_not_after: None,
                        cert_fingerprint_sha256: None,
                        nist_quantum_level: Some(0),
                        risk_level: "CRITICAL (Broken Classical TLS)".to_string(),
                        confidence: Confidence::High,
                        state: AssetState::Configured,
                        detection_method: "config-parser".to_string(),
                        details: format!(
                            "Line {} | Rule: CONFIG-NGINX-LEGACY-TLS | Enabled legacy protocol(s): {}",
                            line_no,
                            matched_protos.join(", ")
                        ),
                    });
                }
            }

            let weak_ciphers = find_enabled_weak_nginx_ciphers(trimmed);
            if !weak_ciphers.is_empty() {
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-NGINX-WEAK-CIPHER:{}", path_str),
                    file_path: path_str.clone(),
                    asset_type: "Nginx Config".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: "Weak Cipher Suite (RC4/DES/3DES/MD5/NULL)".to_string(),
                    package_version: None,
                    primitive: Some("stream-cipher".to_string()),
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
                    risk_level: "CRITICAL (Broken Cipher Suite)".to_string(),
                    confidence: Confidence::High,
                    state: AssetState::Configured,
                    detection_method: "config-cipher-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-NGINX-WEAK-CIPHER | Enabled weak cipher(s): {}",
                        line_no,
                        weak_ciphers.join(", ")
                    ),
                });
            }

            if re.nginx_dhparam.is_match(trimmed) {
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-NGINX-DHPARAM:{}", path_str),
                    file_path: path_str.clone(),
                    asset_type: "Nginx Config".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: "Classical Diffie-Hellman (ssl_dhparam)".to_string(),
                    package_version: None,
                    primitive: Some("key-agree".to_string()),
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
                    risk_level: "HIGH (Quantum-Vulnerable Key Exchange)".to_string(),
                    confidence: Confidence::Medium,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-NGINX-DHPARAM | Directive: ssl_dhparam",
                        line_no
                    ),
                });
            }
        }

        // 2. SSH server configuration rules
        if file_name == "sshd_config" {
            if re.ssh_dsa_hostkey.is_match(trimmed) {
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-SSH-DSA:{}", path_str),
                    file_path: path_str.clone(),
                    asset_type: "SSH Server Config".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: "DSA Host Key".to_string(),
                    package_version: None,
                    primitive: Some("signature".to_string()),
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
                    risk_level: "CRITICAL (Deprecated & Quantum-Vulnerable)".to_string(),
                    confidence: Confidence::High,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-SSH-DSA | Directive: HostKey (DSA)",
                        line_no
                    ),
                });
            } else if let Some(cap) = re.ssh_classical_hostkey.captures(trimmed) {
                let key_type = cap.get(1).map(|m| m.as_str()).unwrap_or("classical");
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-SSH-HOSTKEY-{}:{}", key_type, path_str),
                    file_path: path_str.clone(),
                    asset_type: "SSH Server Config".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: format!("Classical SSH Host Key ({})", key_type.to_uppercase()),
                    package_version: None,
                    primitive: Some("signature".to_string()),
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
                    risk_level: "HIGH (Quantum-Vulnerable SSH Host Key)".to_string(),
                    confidence: Confidence::Medium,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-SSH-HOSTKEY | Directive: HostKey ({})",
                        line_no, key_type
                    ),
                });
            }

            if let Some(cap) = re.ssh_classical_kex.captures(trimmed) {
                let kex = cap.get(1).map(|m| m.as_str()).unwrap_or("classical");
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-SSH-KEX:{}", path_str),
                    file_path: path_str.clone(),
                    asset_type: "SSH Server Config".to_string(),
                    cbom_kind: CbomAssetKind::Protocol,
                    algorithm: "Classical SSH Key Exchange (DH/ECDH)".to_string(),
                    package_version: None,
                    primitive: Some("key-agree".to_string()),
                    oid: None,
                    signature_algorithm: None,
                    key_size_bits: None,
                    key_material_type: None,
                    protocol_type: Some("ssh".to_string()),
                    protocol_version: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: Some(0),
                    risk_level: "HIGH (Quantum-Vulnerable SSH KEX — Enable Hybrid PQC)".to_string(),
                    confidence: Confidence::Medium,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-SSH-KEX | Matched KEX family: {}",
                        line_no, kex
                    ),
                });
            }
        }

        // 3. Dockerfile rules
        if file_name == "dockerfile" || file_name.starts_with("dockerfile.") {
            if let Some(cap) = re.docker_old_base.captures(trimmed) {
                let image = cap.get(1).map(|m| m.as_str()).unwrap_or("legacy-image");
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-DOCKER-BASE-{}:{}", image, path_str),
                    file_path: path_str.clone(),
                    asset_type: "Dockerfile Base Image".to_string(),
                    cbom_kind: CbomAssetKind::Library,
                    algorithm: format!("Container Base Image ({})", image),
                    package_version: None,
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
                    risk_level: "INFO (Lifecycle / PQC Compatibility Review)".to_string(),
                    confidence: Confidence::Low,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    details: format!(
                        "Line {} | Rule: CONFIG-DOCKER-BASE | Base image: {} (verify OpenSSL/TLS version)",
                        line_no, image
                    ),
                });
            }

            if re.docker_keygen.is_match(trimmed) {
                findings.push(CryptoFinding {
                    asset_id: format!("config:CONFIG-DOCKER-KEYGEN:{}", path_str),
                    file_path: path_str.clone(),
                    asset_type: "Dockerfile Build Command".to_string(),
                    cbom_kind: CbomAssetKind::Algorithm,
                    algorithm: "Hardcoded RSA/DSA/ECDSA Key Generation".to_string(),
                    package_version: None,
                    primitive: Some("signature".to_string()),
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
                    risk_level: "HIGH (Quantum-Vulnerable Key Generation in Container)".to_string(),
                    confidence: Confidence::Medium,
                    state: AssetState::Configured,
                    detection_method: "config-parser".to_string(),
                    // Never log raw RUN command (may contain key passphrases or secrets)
                    details: format!(
                        "Line {} | Rule: CONFIG-DOCKER-KEYGEN | Detected classical key generation command (line redacted)",
                        line_no
                    ),
                });
            }
        }
    }

    findings
}
