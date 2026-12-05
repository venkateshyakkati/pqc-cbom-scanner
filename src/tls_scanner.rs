use crate::cert_scanner::CryptoFinding;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use x509_parser::parse_x509_certificate;

/// Connects to a live TLS endpoint (e.g. "cloudflare.com:443") and inspects
/// its TLS version, post-quantum key exchange, and leaf certificate.
pub fn scan_endpoint(target: &str) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();

    // Split "host:port" (default to port 443 if not provided)
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().unwrap_or(443)),
        None => (target, 443),
    };

    // Build a rustls client using aws-lc-rs (supports X25519MLKEM768 by default)
    let root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = match ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(builder) => builder
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        Err(e) => {
            eprintln!("  [TLS ERROR] Failed to configure TLS client: {}", e);
            return findings;
        }
    };

    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(name) => name,
        Err(_) => {
            eprintln!("  [TLS ERROR] Invalid hostname: {}", host);
            return findings;
        }
    };

    let mut conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("  [TLS ERROR] Connection setup failed: {}", e);
            return findings;
        }
    };

    // Resolve DNS and connect with a 5-second timeout so dead hosts don't hang batch scans
    let timeout = Duration::from_secs(5);
    let addr = match (host, port).to_socket_addrs().ok().and_then(|mut addrs| addrs.next()) {
        Some(a) => a,
        None => {
            eprintln!("  [TLS ERROR] Could not resolve {}:{}", host, port);
            return findings;
        }
    };

    let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("  [TLS ERROR] Could not connect to {}:{}: {}", host, port, e);
            return findings;
        }
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    // Complete the TLS handshake
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            eprintln!("  [TLS ERROR] Handshake failed with {}:{}: {}", host, port, e);
            return findings;
        }
    }

    // 1. Check negotiated TLS version, cipher suite, and Post-Quantum Key Exchange
    let tls_version = conn
        .protocol_version()
        .map(|v| format!("{:?}", v))
        .unwrap_or_else(|| "Unknown".to_string());

    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "Unknown".to_string());

    let kx_group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "Unknown".to_string());

    let is_pqc_kx = kx_group.to_uppercase().contains("MLKEM");

    let kx_risk = if is_pqc_kx {
        "SAFE (Post-Quantum Hybrid Key Exchange Active)"
    } else if tls_version.contains("TLSv1_3") {
        "HIGH (TLS 1.3 Classical Key Exchange - No ML-KEM)"
    } else {
        "HIGH (Legacy TLS - Upgrade to TLS 1.3 + Hybrid ML-KEM)"
    };

    findings.push(CryptoFinding {
        file_path: format!("tls://{}:{}", host, port),
        asset_type: "Live TLS Key Exchange".to_string(),
        algorithm: format!("{} / {} / {}", tls_version, kx_group, cipher),
        risk_level: kx_risk.to_string(),
        details: format!("Negotiated handshake with {}:{}", host, port),
    });

    // 2. Inspect the server's leaf X.509 certificate
    if let Some(certs) = conn.peer_certificates() {
        if let Some(leaf_der) = certs.first() {
            if let Ok((_, cert)) = parse_x509_certificate(leaf_der.as_ref()) {
                let oid = cert.public_key().algorithm.algorithm.to_id_string();
                let (algo_name, risk) = match oid.as_str() {
                    "1.2.840.113549.1.1.1" => ("RSA", "HIGH (Quantum-Vulnerable)"),
                    "1.2.840.10045.2.1" => ("ECC (ECDSA)", "HIGH (Quantum-Vulnerable)"),
                    "1.3.101.112" => ("Ed25519", "HIGH (Quantum-Vulnerable)"),
                    _ => ("Other OID", "INFO (Manual Review)"),
                };

                findings.push(CryptoFinding {
                    file_path: format!("tls://{}:{}", host, port),
                    asset_type: "Live Server Certificate".to_string(),
                    algorithm: format!("{} (OID: {})", algo_name, oid),
                    risk_level: risk.to_string(),
                    details: format!("Subject: {} | Issuer: {}", cert.subject(), cert.issuer()),
                });
            }
        }
    }

    findings
}