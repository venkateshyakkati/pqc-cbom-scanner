use std::fs;
use std::path::Path;
use x509_parser::pem::Pem;

/// Represents a single cryptographic finding discovered on disk
#[derive(Debug)]
pub struct CryptoFinding {
    pub file_path: String,
    pub asset_type: String,
    pub algorithm: String,
    pub risk_level: String,
    pub details: String,
}

/// Checks if a file extension looks like a certificate or key file
pub fn is_cert_or_key_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_lowercase().as_str(),
            "pem" | "crt" | "cer" | "key" | "pub"
        ),
        None => false,
    }
}

/// Maps common cryptographic OIDs (Object Identifiers) to readable names and PQC risk
fn classify_oid(oid: &str) -> (&'static str, &'static str) {
    match oid {
        "1.2.840.113549.1.1.1" => ("RSA", "HIGH (Quantum-Vulnerable)"),
        "1.2.840.10045.2.1" => ("ECC (ECDSA/ECDH)", "HIGH (Quantum-Vulnerable)"),
        "1.3.101.112" => ("Ed25519", "HIGH (Quantum-Vulnerable)"),
        "1.3.101.110" => ("X25519", "HIGH (Quantum-Vulnerable)"),
        "1.2.840.10040.4.1" => ("DSA", "CRITICAL (Deprecated & Quantum-Vulnerable)"),
        _ => ("Unknown/Other OID", "INFO (Manual Review)"),
    }
}

/// Scans a single PEM-encoded certificate or key file
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();

    // Read the raw bytes of the file
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return findings,
    };

    // Iterate over every PEM block in the file (e.g., -----BEGIN CERTIFICATE-----)
    for pem_result in Pem::iter_from_buffer(&bytes) {
        let pem = match pem_result {
            Ok(p) => p,
            Err(_) => continue,
        };

        let path_str = path.display().to_string();

        match pem.label.as_str() {
            "CERTIFICATE" => {
                if let Ok(cert) = pem.parse_x509() {
                    let pub_key_oid = cert.public_key().algorithm.algorithm.to_id_string();
                    let (algo_name, risk) = classify_oid(&pub_key_oid);

                    findings.push(CryptoFinding {
                        file_path: path_str,
                        asset_type: "X.509 Certificate".to_string(),
                        algorithm: format!("{} (OID: {})", algo_name, pub_key_oid),
                        risk_level: risk.to_string(),
                        details: format!("Subject: {}", cert.subject()),
                    });
                }
            }
            "RSA PRIVATE KEY" | "RSA PUBLIC KEY" => {
                findings.push(CryptoFinding {
                    file_path: path_str,
                    asset_type: "PEM Key".to_string(),
                    algorithm: "RSA".to_string(),
                    risk_level: "HIGH (Quantum-Vulnerable)".to_string(),
                    details: format!("PEM Header: {}", pem.label),
                });
            }
            "EC PRIVATE KEY" => {
                findings.push(CryptoFinding {
                    file_path: path_str,
                    asset_type: "PEM Key".to_string(),
                    algorithm: "ECC".to_string(),
                    risk_level: "HIGH (Quantum-Vulnerable)".to_string(),
                    details: format!("PEM Header: {}", pem.label),
                });
            }
            "PRIVATE KEY" | "PUBLIC KEY" => {
                findings.push(CryptoFinding {
                    file_path: path_str,
                    asset_type: "PEM Key (PKCS#8)".to_string(),
                    algorithm: "Asymmetric Key (Inspect Key Type)".to_string(),
                    risk_level: "HIGH (Review for RSA/ECC)".to_string(),
                    details: format!("PEM Header: {}", pem.label),
                });
            }
            _ => {}
        }
    }

    findings
}