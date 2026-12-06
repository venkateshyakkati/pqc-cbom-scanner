use crate::cert_scanner::analyze_x509_der;
use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::fs;
use std::net::{Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use x509_parser::pem::Pem;

/// Parses "host:port", "[ipv6]:port", or bare "host" (defaults to 443 only when no port is given).
/// Explicitly rejects malformed or out-of-range ports instead of silently falling back to 443.
fn parse_target(target: &str) -> Result<(&str, u16), String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Target endpoint cannot be empty".to_string());
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port_str)) = rest.split_once("]:") {
            if host.is_empty() {
                return Err(format!("Missing IPv6 host in target '{}'", trimmed));
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{}' in target '{}'", port_str, trimmed))?;
            if port == 0 {
                return Err(format!("Port 0 is not valid in target '{}'", trimmed));
            }
            return Ok((host, port));
        }
        if let Some(host) = rest.strip_suffix(']') {
            if host.is_empty() {
                return Err(format!("Missing IPv6 host in target '{}'", trimmed));
            }
            return Ok((host, 443));
        }
        return Err(format!(
            "Malformed bracketed IPv6 target '{}' (expected [ipv6]:port)",
            trimmed
        ));
    }

    let colon_count = trimmed.matches(':').count();
    if colon_count == 1
        && let Some((host, port_str)) = trimmed.rsplit_once(':')
    {
        if host.is_empty() {
            return Err(format!("Missing hostname in target '{}'", trimmed));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| format!("Invalid port '{}' in target '{}'", port_str, trimmed))?;
        if port == 0 {
            return Err(format!("Port 0 is not valid in target '{}'", trimmed));
        }
        return Ok((host, port));
    }

    if colon_count > 1 {
        if trimmed.parse::<Ipv6Addr>().is_ok() {
            return Ok((trimmed, 443));
        }
        return Err(format!(
            "Invalid target '{}' (wrap IPv6 addresses in brackets, e.g. [::1]:443)",
            trimmed
        ));
    }

    Ok((trimmed, 443))
}

fn build_root_store(ca_bundle: Option<&Path>) -> Result<RootCertStore, String> {
    let mut root_store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    if let Some(bundle_path) = ca_bundle {
        let bytes = fs::read(bundle_path).map_err(|e| {
            format!(
                "Could not read custom CA bundle '{}': {}",
                bundle_path.display(),
                e
            )
        })?;

        let mut added = 0usize;
        for pem_res in Pem::iter_from_buffer(&bytes) {
            match pem_res {
                Ok(pem) if pem.label.eq_ignore_ascii_case("CERTIFICATE") => {
                    let cert_der = CertificateDer::from(pem.contents);
                    root_store.add(cert_der).map_err(|e| {
                        format!(
                            "Failed to add certificate from CA bundle '{}': {}",
                            bundle_path.display(),
                            e
                        )
                    })?;
                    added += 1;
                }
                Ok(_) => {}
                Err(e) => {
                    return Err(format!(
                        "Malformed PEM block in CA bundle '{}': {}",
                        bundle_path.display(),
                        e
                    ));
                }
            }
        }

        if added == 0 {
            return Err(format!(
                "No valid PEM CERTIFICATE blocks found in CA bundle '{}'",
                bundle_path.display()
            ));
        }
    }

    Ok(root_store)
}

/// Probes a live TLS endpoint using default WebPKI root certificates
pub fn scan_endpoint(target: &str) -> Vec<CryptoFinding> {
    scan_endpoint_with_ca(target, None)
}

/// Connects to every resolved IP for a live TLS endpoint (e.g. "cloudflare.com:443"),
/// optionally trusting an additional enterprise PEM CA bundle.
pub fn scan_endpoint_with_ca(target: &str, ca_bundle: Option<&Path>) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();

    let (host, port) = match parse_target(target) {
        Ok(parsed) => parsed,
        Err(reason) => {
            findings.push(make_scan_error(
                format!("tls://{}", target.trim()),
                "Live TLS Probe",
                "Invalid Target Specification",
                "live-tls-probe",
                reason,
            ));
            return findings;
        }
    };

    let endpoint = format!("tls://{}:{}", host, port);

    let root_store = match build_root_store(ca_bundle) {
        Ok(store) => store,
        Err(reason) => {
            findings.push(make_scan_error(
                endpoint,
                "Live TLS Probe",
                "CA Bundle Load Failed",
                "live-tls-probe",
                reason,
            ));
            return findings;
        }
    };

    // Build a rustls client using aws-lc-rs (prefers X25519MLKEM768 by default)
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config =
        match ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions() {
            Ok(builder) => Arc::new(
                builder
                    .with_root_certificates(root_store)
                    .with_no_client_auth(),
            ),
            Err(e) => {
                findings.push(make_scan_error(
                    endpoint,
                    "Live TLS Probe",
                    "TLS Client Setup Failed",
                    "live-tls-probe",
                    format!("Failed to configure TLS client: {}", e),
                ));
                return findings;
            }
        };

    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(name) => name,
        Err(_) => {
            findings.push(make_scan_error(
                endpoint,
                "Live TLS Probe",
                "Invalid Target Hostname",
                "live-tls-probe",
                format!(
                    "Could not parse '{}' as a valid DNS name or IP address",
                    host
                ),
            ));
            return findings;
        }
    };

    // Resolve all DNS records (IPv4 and IPv6) and deduplicate while preserving order
    let timeout = Duration::from_secs(5);
    let resolved: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(iter) => {
            let mut unique = Vec::new();
            for addr in iter {
                if !unique.contains(&addr) {
                    unique.push(addr);
                }
            }
            unique
        }
        Err(e) => {
            findings.push(make_scan_error(
                endpoint,
                "Live TLS Probe",
                "DNS Resolution Failed",
                "live-tls-probe",
                format!("Could not resolve {}:{}: {}", host, port, e),
            ));
            return findings;
        }
    };

    if resolved.is_empty() {
        findings.push(make_scan_error(
            endpoint,
            "Live TLS Probe",
            "DNS Resolution Failed",
            "live-tls-probe",
            format!("No IP addresses returned for {}:{}", host, port),
        ));
        return findings;
    }

    // Probe every resolved IP address so mixed/inconsistent backend rollouts are never missed
    for addr in resolved {
        let peer_endpoint = format!("{} [{}]", endpoint, addr.ip());

        let mut conn = match ClientConnection::new(Arc::clone(&config), server_name.clone()) {
            Ok(c) => c,
            Err(e) => {
                findings.push(make_scan_error(
                    peer_endpoint,
                    "Live TLS Probe",
                    "TLS Connection Setup Failed",
                    "live-tls-probe",
                    format!("ClientConnection error: {}", e),
                ));
                continue;
            }
        };

        let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => s,
            Err(e) => {
                findings.push(make_scan_error(
                    peer_endpoint,
                    "Live TLS Probe",
                    "TCP Connection Failed",
                    "live-tls-probe",
                    format!("Could not connect to {}: {}", addr, e),
                ));
                continue;
            }
        };
        let _ = sock.set_read_timeout(Some(timeout));
        let _ = sock.set_write_timeout(Some(timeout));

        let mut handshake_failed = false;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                let err_text = e.to_string();
                let err_lower = err_text.to_lowercase();
                let stage = if err_lower.contains("certificate")
                    || err_lower.contains("unknownissuer")
                    || err_lower.contains("expired")
                    || err_lower.contains("notvalidforname")
                {
                    "Certificate Validation Failed"
                } else {
                    "TLS Handshake Failed"
                };
                findings.push(make_scan_error(
                    peer_endpoint.clone(),
                    "Live TLS Probe",
                    stage,
                    "live-tls-probe",
                    format!("Handshake failed with {}: {}", addr, err_text),
                ));
                handshake_failed = true;
                break;
            }
        }
        if handshake_failed {
            continue;
        }

        // 1. Inspect negotiated TLS version, cipher suite, and key exchange group
        let raw_version = conn
            .protocol_version()
            .map(|v| format!("{:?}", v))
            .unwrap_or_else(|| "Unknown".to_string());

        let clean_version = match raw_version.as_str() {
            "TLSv1_3" => "1.3".to_string(),
            "TLSv1_2" => "1.2".to_string(),
            other => other.to_string(),
        };

        let cipher = conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "Unknown".to_string());

        let kx_group_opt = conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()));

        match kx_group_opt {
            None => {
                findings.push(make_scan_error(
                    peer_endpoint.clone(),
                    "Live TLS Key Exchange",
                    "Unknown Key Exchange Group",
                    "live-tls-probe",
                    format!(
                        "Handshake succeeded with {} (TLS {} / {}), but negotiated key exchange group could not be determined",
                        addr, clean_version, cipher
                    ),
                ));
            }
            Some(kx_group) => {
                let kx_upper = kx_group.to_uppercase();
                let is_pqc_kx = kx_upper.contains("MLKEM");

                let (kx_risk, kx_primitive, kx_nist_level) = if is_pqc_kx {
                    let level = if kx_upper.contains("1024") {
                        Some(5)
                    } else if kx_upper.contains("768") {
                        Some(3)
                    } else if kx_upper.contains("512") {
                        Some(1)
                    } else {
                        None
                    };
                    (
                        "OBSERVED (Hybrid PQC Key Exchange Negotiated)",
                        "kem",
                        level,
                    )
                } else if raw_version == "TLSv1_3" {
                    (
                        "HIGH (Classical TLS 1.3 Key Exchange Negotiated — No ML-KEM)",
                        "key-agree",
                        Some(0),
                    )
                } else {
                    (
                        "HIGH (Classical TLS 1.2 Negotiated — Upgrade to TLS 1.3 + Hybrid ML-KEM)",
                        "key-agree",
                        Some(0),
                    )
                };

                findings.push(CryptoFinding {
                    asset_id: format!("tls:{}:{}:{}:{}", host, port, clean_version, kx_group),
                    file_path: peer_endpoint.clone(),
                    asset_type: "Live TLS Key Exchange".to_string(),
                    cbom_kind: CbomAssetKind::Protocol,
                    algorithm: format!("TLS {} / {} / {}", clean_version, kx_group, cipher),
                    package_version: None,
                    primitive: Some(kx_primitive.to_string()),
                    oid: None,
                    signature_algorithm: None,
                    key_size_bits: None,
                    key_material_type: None,
                    protocol_type: Some("tls".to_string()),
                    protocol_version: Some(clean_version),
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: kx_nist_level,
                    risk_level: kx_risk.to_string(),
                    confidence: Confidence::High,
                    state: AssetState::Observed,
                    detection_method: "live-tls-probe".to_string(),
                    details: format!(
                        "Peer {} | Client-negotiated handshake (reflects client preference; does not enumerate all server-supported groups)",
                        addr
                    ),
                });
            }
        }

        // 2. Inspect the entire presented certificate chain (leaf + intermediates)
        if let Some(certs) = conn.peer_certificates() {
            for (idx, cert_der) in certs.iter().enumerate() {
                let role = if idx == 0 {
                    "Live Server Certificate (Leaf)".to_string()
                } else {
                    format!("Live Certificate Chain (#{})", idx)
                };
                match analyze_x509_der(
                    cert_der.as_ref(),
                    peer_endpoint.clone(),
                    &role,
                    AssetState::Observed,
                    "live-tls-cert-chain",
                ) {
                    Ok(f) => findings.push(f),
                    Err(err) => findings.push(make_scan_error(
                        peer_endpoint.clone(),
                        &role,
                        "Certificate Parse Failed",
                        "live-tls-cert-chain",
                        err,
                    )),
                }
            }
        }
    }

    findings
}
