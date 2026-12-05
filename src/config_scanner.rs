use crate::cert_scanner::CryptoFinding;
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

struct ConfigRule {
    asset_type: &'static str,
    algorithm: &'static str,
    risk_level: &'static str,
    regex: Regex,
}

fn get_rules() -> &'static Vec<ConfigRule> {
    static RULES: OnceLock<Vec<ConfigRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // Nginx TLS & Cipher misconfigurations
            ConfigRule {
                asset_type: "Nginx Config",
                algorithm: "Legacy SSL/TLS Protocol (SSLv2/SSLv3/TLS 1.0/1.1)",
                risk_level: "CRITICAL (Broken Classical TLS)",
                regex: Regex::new(r"(?i)ssl_protocols\s+.*\b(SSLv2|SSLv3|TLSv1(\.0|\.1)?)\b").unwrap(),
            },
            ConfigRule {
                asset_type: "Nginx Config",
                algorithm: "Weak Cipher Suite (RC4/DES/3DES/MD5/NULL)",
                risk_level: "CRITICAL (Broken Cipher Suite)",
                regex: Regex::new(r"(?i)ssl_ciphers\s+.*\b(RC4|DES|3DES|MD5|NULL|EXPORT)\b").unwrap(),
            },
            ConfigRule {
                asset_type: "Nginx Config",
                algorithm: "Classical Diffie-Hellman (ssl_dhparam)",
                risk_level: "HIGH (Quantum-Vulnerable Key Exchange)",
                regex: Regex::new(r"(?i)^\s*ssl_dhparam\s+").unwrap(),
            },
            // SSH Server (sshd_config)
            ConfigRule {
                asset_type: "SSH Server Config",
                algorithm: "DSA Host Key",
                risk_level: "CRITICAL (Deprecated & Quantum-Vulnerable)",
                regex: Regex::new(r"(?i)HostKey\s+.*ssh_host_dsa_key").unwrap(),
            },
            ConfigRule {
                asset_type: "SSH Server Config",
                algorithm: "Classical SSH Host Key (RSA/ECDSA/Ed25519)",
                risk_level: "HIGH (Quantum-Vulnerable SSH Host Key)",
                regex: Regex::new(r"(?i)HostKey\s+.*ssh_host_(rsa|ecdsa|ed25519)_key").unwrap(),
            },
            ConfigRule {
                asset_type: "SSH Server Config",
                algorithm: "Classical SSH Key Exchange (DH/ECDH)",
                risk_level: "HIGH (Quantum-Vulnerable SSH KEX - Enable Hybrid PQC)",
                regex: Regex::new(r"(?i)KexAlgorithms\s+.*(diffie-hellman|ecdh-sha2)").unwrap(),
            },
            // Dockerfile
            ConfigRule {
                asset_type: "Dockerfile Base Image",
                algorithm: "Outdated OS/Runtime (Legacy OpenSSL without PQC)",
                risk_level: "HIGH (Upgrade Base Image for OpenSSL 3.5+ / PQC)",
                regex: Regex::new(r"(?i)^FROM\s+(ubuntu:(16|18|20)\.04|debian:(buster|bullseye)|alpine:3\.(1[0-8])|node:(12|14|16)|python:3\.(7|8|9))\b").unwrap(),
            },
            ConfigRule {
                asset_type: "Dockerfile Build Command",
                algorithm: "Hardcoded RSA/ECDSA Key Generation",
                risk_level: "HIGH (Quantum-Vulnerable Key Generation in Container)",
                regex: Regex::new(r"(?i)(openssl\s+genrsa|ssh-keygen\s+.*-t\s+(rsa|dsa|ecdsa))").unwrap(),
            },
        ]
    })
}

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

/// Scans Nginx, SSH, and Docker configs for weak or quantum-vulnerable crypto settings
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
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        for rule in rules {
            if rule.regex.is_match(trimmed) {
                findings.push(CryptoFinding {
                    file_path: path_str.clone(),
                    asset_type: rule.asset_type.to_string(),
                    algorithm: rule.algorithm.to_string(),
                    risk_level: rule.risk_level.to_string(),
                    details: format!("Line {}: {}", line_idx + 1, trimmed),
                });
            }
        }
    }

    findings
}