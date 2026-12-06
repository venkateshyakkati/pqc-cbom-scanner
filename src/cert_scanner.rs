use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error};
use chrono::DateTime;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use x509_parser::parse_x509_certificate;
use x509_parser::pem::Pem;

/// Checks if a file extension looks like a certificate or key file
pub fn is_cert_or_key_file(path: &Path) -> bool {
    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => matches!(
            ext.to_lowercase().as_str(),
            "pem" | "crt" | "cer" | "der" | "key" | "pub"
        ),
        None => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlgoCategory {
    BrokenClassical,
    ClassicalQuantumVulnerable,
    PostQuantum,
    Unknown,
}

struct OidInfo {
    name: &'static str,
    primitive: &'static str,
    category: AlgoCategory,
    nist_quantum_level: Option<u8>,
    confidence: Confidence,
}

/// Maps classical and NIST PQC public-key OIDs to accurate algorithm metadata
fn classify_key_oid(oid: &str) -> OidInfo {
    match oid {
        "1.2.840.113549.1.1.1" => OidInfo {
            name: "RSA",
            primitive: "signature",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.2.840.10045.2.1" => OidInfo {
            name: "ECC (ECDSA/ECDH)",
            primitive: "signature",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.3.101.112" => OidInfo {
            name: "Ed25519",
            primitive: "signature",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.3.101.113" => OidInfo {
            name: "Ed448",
            primitive: "signature",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.3.101.110" => OidInfo {
            name: "X25519",
            primitive: "key-agree",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.3.101.111" => OidInfo {
            name: "X448",
            primitive: "key-agree",
            category: AlgoCategory::ClassicalQuantumVulnerable,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        "1.2.840.10040.4.1" => OidInfo {
            name: "DSA",
            primitive: "signature",
            category: AlgoCategory::BrokenClassical,
            nist_quantum_level: Some(0),
            confidence: Confidence::High,
        },
        // NIST FIPS 203 (ML-KEM)
        "2.16.840.1.101.3.4.4.1" => OidInfo {
            name: "ML-KEM-512",
            primitive: "kem",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(1),
            confidence: Confidence::High,
        },
        "2.16.840.1.101.3.4.4.2" => OidInfo {
            name: "ML-KEM-768",
            primitive: "kem",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(3),
            confidence: Confidence::High,
        },
        "2.16.840.1.101.3.4.4.3" => OidInfo {
            name: "ML-KEM-1024",
            primitive: "kem",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(5),
            confidence: Confidence::High,
        },
        // NIST FIPS 204 (ML-DSA)
        "2.16.840.1.101.3.4.3.17" => OidInfo {
            name: "ML-DSA-44",
            primitive: "signature",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(2),
            confidence: Confidence::High,
        },
        "2.16.840.1.101.3.4.3.18" => OidInfo {
            name: "ML-DSA-65",
            primitive: "signature",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(3),
            confidence: Confidence::High,
        },
        "2.16.840.1.101.3.4.3.19" => OidInfo {
            name: "ML-DSA-87",
            primitive: "signature",
            category: AlgoCategory::PostQuantum,
            nist_quantum_level: Some(5),
            confidence: Confidence::High,
        },
        // NIST FIPS 205 (SLH-DSA parameter sets 20..=31)
        o if o.starts_with("2.16.840.1.101.3.4.3.") => {
            let suffix = o
                .rsplit('.')
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0);
            if (20..=31).contains(&suffix) {
                OidInfo {
                    name: "SLH-DSA",
                    primitive: "signature",
                    category: AlgoCategory::PostQuantum,
                    nist_quantum_level: None,
                    confidence: Confidence::High,
                }
            } else {
                OidInfo {
                    name: "Unknown Algorithm",
                    primitive: "unknown",
                    category: AlgoCategory::Unknown,
                    nist_quantum_level: None,
                    confidence: Confidence::Low,
                }
            }
        }
        _ => OidInfo {
            name: "Unknown Algorithm",
            primitive: "unknown",
            category: AlgoCategory::Unknown,
            nist_quantum_level: None,
            confidence: Confidence::Low,
        },
    }
}

/// Independently classifies X.509 certificate signature algorithm OIDs
fn classify_sig_oid(oid: &str) -> (&'static str, AlgoCategory) {
    match oid {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", AlgoCategory::BrokenClassical),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", AlgoCategory::BrokenClassical),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", AlgoCategory::BrokenClassical),
        "1.2.840.10040.4.3" => ("dsa-with-sha1", AlgoCategory::BrokenClassical),
        "2.16.840.1.101.3.4.3.2" => ("dsa-with-sha256", AlgoCategory::BrokenClassical),
        "1.2.840.113549.1.1.11" => (
            "sha256WithRSAEncryption",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.2.840.113549.1.1.12" => (
            "sha384WithRSAEncryption",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.2.840.113549.1.1.13" => (
            "sha512WithRSAEncryption",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", AlgoCategory::ClassicalQuantumVulnerable),
        "1.2.840.10045.4.3.2" => (
            "ecdsa-with-SHA256",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.2.840.10045.4.3.3" => (
            "ecdsa-with-SHA384",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.2.840.10045.4.3.4" => (
            "ecdsa-with-SHA512",
            AlgoCategory::ClassicalQuantumVulnerable,
        ),
        "1.3.101.112" => ("Ed25519", AlgoCategory::ClassicalQuantumVulnerable),
        "1.3.101.113" => ("Ed448", AlgoCategory::ClassicalQuantumVulnerable),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", AlgoCategory::PostQuantum),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", AlgoCategory::PostQuantum),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", AlgoCategory::PostQuantum),
        o if o.starts_with("2.16.840.1.101.3.4.3.") => {
            let suffix = o
                .rsplit('.')
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(0);
            if (20..=31).contains(&suffix) {
                ("SLH-DSA", AlgoCategory::PostQuantum)
            } else {
                ("Unknown Signature OID", AlgoCategory::Unknown)
            }
        }
        _ => ("Unknown Signature OID", AlgoCategory::Unknown),
    }
}

fn risk_for_key_only(info: &OidInfo) -> &'static str {
    match info.category {
        AlgoCategory::BrokenClassical => "CRITICAL (Deprecated & Quantum-Vulnerable Key)",
        AlgoCategory::ClassicalQuantumVulnerable => "HIGH (Quantum-Vulnerable Key)",
        AlgoCategory::PostQuantum => "PQC-READY (Post-Quantum Key Material)",
        AlgoCategory::Unknown => "INFO (Unknown Key OID — Manual Review)",
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (used for certificate fingerprints and asset IDs)
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in &h {
        out.push_str(&format!("{:08x}", word));
    }
    out
}

/// Minimal panic-free DER TLV reader: returns (tag, value_slice, remaining_slice)
fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else if len_byte == 0x80 {
        return None;
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };

    let end = header_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

/// Decodes a DER-encoded ASN.1 OBJECT IDENTIFIER value into dotted-decimal form
fn decode_der_oid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut idx = 0usize;
    let mut first_val: u64 = 0;
    loop {
        if idx >= bytes.len() {
            return None;
        }
        let b = bytes[idx];
        idx += 1;
        first_val = first_val.checked_shl(7)? | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            break;
        }
    }

    let (arc0, arc1) = if first_val < 40 {
        (0u64, first_val)
    } else if first_val < 80 {
        (1u64, first_val - 40)
    } else {
        (2u64, first_val - 80)
    };

    let mut parts = vec![arc0.to_string(), arc1.to_string()];
    let mut cur: u64 = 0;
    let mut in_progress = false;
    while idx < bytes.len() {
        let b = bytes[idx];
        idx += 1;
        cur = cur.checked_shl(7)? | u64::from(b & 0x7f);
        in_progress = true;
        if b & 0x80 == 0 {
            parts.push(cur.to_string());
            cur = 0;
            in_progress = false;
        }
    }
    if in_progress {
        return None;
    }
    Some(parts.join("."))
}

/// Extracts RSA modulus bit length from a PKCS#1 RSAPublicKey DER sequence
fn extract_rsa_modulus_bits(pub_key_der: &[u8]) -> Option<usize> {
    let (seq_tag, seq_body, _) = read_der_tlv(pub_key_der)?;
    if seq_tag != 0x30 {
        return None;
    }
    let (int_tag, int_bytes, _) = read_der_tlv(seq_body)?;
    if int_tag != 0x02 || int_bytes.is_empty() {
        return None;
    }
    let pos = int_bytes.iter().position(|&b| b != 0)?;
    let stripped = &int_bytes[pos..];
    let bits = (stripped.len() - 1) * 8 + (8 - stripped[0].leading_zeros() as usize);
    Some(bits)
}

/// Determines classical public-key bit size from OID and subject public key bytes
fn infer_key_size_bits(oid: &str, key_bytes: &[u8]) -> Option<usize> {
    match oid {
        "1.2.840.113549.1.1.1" => extract_rsa_modulus_bits(key_bytes),
        "1.2.840.10045.2.1" => match (key_bytes.first(), key_bytes.len()) {
            (Some(0x04), 65) | (Some(0x02 | 0x03), 33) => Some(256),
            (Some(0x04), 97) | (Some(0x02 | 0x03), 49) => Some(384),
            (Some(0x04), 133) | (Some(0x02 | 0x03), 67) => Some(521),
            _ => None,
        },
        "1.3.101.112" | "1.3.101.110" => Some(256),
        "1.3.101.113" | "1.3.101.111" => Some(448),
        _ => None,
    }
}

/// Extracts the inner AlgorithmIdentifier OID from a PKCS#8 PrivateKeyInfo DER buffer
fn extract_pkcs8_oid(der: &[u8]) -> Option<String> {
    let (tag, seq_body, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (ver_tag, _, rest) = read_der_tlv(seq_body)?;
    if ver_tag != 0x02 {
        return None;
    }
    let (alg_tag, alg_body, _) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_bytes, _) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    decode_der_oid(oid_bytes)
}

/// Extracts the inner AlgorithmIdentifier OID from a SubjectPublicKeyInfo (SPKI) DER buffer
fn extract_spki_oid(der: &[u8]) -> Option<String> {
    let (tag, seq_body, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (alg_tag, alg_body, _) = read_der_tlv(seq_body)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_bytes, _) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    decode_der_oid(oid_bytes)
}

/// Parses OpenSSH public key lines without logging raw key material
fn try_parse_openssh_pub(path_str: &str, bytes: &[u8]) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return findings;
    };

    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(key_type) = trimmed.split_whitespace().next() else {
            continue;
        };

        let parsed = match key_type {
            "ssh-rsa" => Some(("RSA (OpenSSH)", "HIGH (Quantum-Vulnerable Key)", Some(0))),
            "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => Some((
                "Ed25519 (OpenSSH)",
                "HIGH (Quantum-Vulnerable Key)",
                Some(0),
            )),
            "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ecdsa-sha2-nistp256@openssh.com" => {
                Some(("ECDSA (OpenSSH)", "HIGH (Quantum-Vulnerable Key)", Some(0)))
            }
            "ssh-dss" => Some((
                "DSA (OpenSSH)",
                "CRITICAL (Deprecated & Quantum-Vulnerable Key)",
                Some(0),
            )),
            _ => None,
        };

        if let Some((algo_name, risk, q_level)) = parsed {
            let fp = sha256_hex(trimmed.as_bytes());
            findings.push(CryptoFinding {
                asset_id: format!("key:openssh:sha256:{}", fp),
                file_path: path_str.to_string(),
                asset_type: "OpenSSH Public Key".to_string(),
                cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                algorithm: algo_name.to_string(),
                package_version: None,
                primitive: Some("signature".to_string()),
                oid: None,
                signature_algorithm: None,
                key_size_bits: None,
                key_material_type: Some("public-key".to_string()),
                protocol_type: None,
                protocol_version: None,
                cert_subject: None,
                cert_issuer: None,
                cert_serial: None,
                cert_not_before: None,
                cert_not_after: None,
                cert_fingerprint_sha256: None,
                nist_quantum_level: q_level,
                risk_level: risk.to_string(),
                confidence: Confidence::High,
                state: AssetState::Configured,
                detection_method: "openssh-pubkey-parser".to_string(),
                details: format!(
                    "Line {} | Key type: {} (key material omitted)",
                    line_idx + 1,
                    key_type
                ),
            });
        }
    }

    findings
}

/// Shared X.509 DER analyzer used by both file-based and live TLS certificate inspection
pub fn analyze_x509_der(
    der_bytes: &[u8],
    location: String,
    asset_type: &str,
    state: AssetState,
    detection_method: &str,
) -> Result<CryptoFinding, String> {
    let (_, cert) = parse_x509_certificate(der_bytes)
        .map_err(|e| format!("Failed to parse X.509 DER certificate: {:?}", e))?;

    let pub_key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let key_info = classify_key_oid(&pub_key_oid);

    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_name, sig_cat) = classify_sig_oid(&sig_oid);

    let key_bits = infer_key_size_bits(
        &pub_key_oid,
        cert.public_key().subject_public_key.data.as_ref(),
    );
    let fingerprint = sha256_hex(der_bytes);
    let serial = cert.raw_serial_as_string();
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();

    let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0)
        .map(|dt| dt.to_rfc3339());
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .map(|dt| dt.to_rfc3339());

    // Never mark a certificate PQC-ready unless BOTH public key and signature are post-quantum
    let (risk_level, nist_level, confidence) = match (key_info.category, sig_cat) {
        (AlgoCategory::BrokenClassical, _) | (_, AlgoCategory::BrokenClassical) => (
            "CRITICAL (Broken Classical Certificate Algorithm)",
            Some(0),
            Confidence::High,
        ),
        (AlgoCategory::PostQuantum, AlgoCategory::ClassicalQuantumVulnerable) => (
            "HIGH (PQC Public Key Signed by Classical CA)",
            Some(0),
            Confidence::High,
        ),
        (AlgoCategory::ClassicalQuantumVulnerable, AlgoCategory::PostQuantum) => (
            "HIGH (Classical Public Key in Certificate)",
            Some(0),
            Confidence::High,
        ),
        (AlgoCategory::ClassicalQuantumVulnerable, AlgoCategory::ClassicalQuantumVulnerable) => {
            if matches!(key_bits, Some(bits) if pub_key_oid == "1.2.840.113549.1.1.1" && bits < 2048)
            {
                (
                    "CRITICAL (Weak RSA Key < 2048-bit & Quantum-Vulnerable)",
                    Some(0),
                    Confidence::High,
                )
            } else {
                (
                    "HIGH (Quantum-Vulnerable Classical Certificate)",
                    Some(0),
                    Confidence::High,
                )
            }
        }
        (AlgoCategory::PostQuantum, AlgoCategory::PostQuantum) => (
            "PQC-READY (Post-Quantum Certificate — Key & Signature)",
            key_info.nist_quantum_level,
            Confidence::High,
        ),
        _ => (
            "INFO (Unrecognised Certificate Key or Signature OID — Manual Review)",
            None,
            Confidence::Low,
        ),
    };

    let algo_display = match key_bits {
        Some(bits) => format!("{}-{} (OID: {})", key_info.name, bits, pub_key_oid),
        None => format!("{} (OID: {})", key_info.name, pub_key_oid),
    };
    let sig_display = format!("{} (OID: {})", sig_name, sig_oid);
    let expiry_display = not_after.as_deref().unwrap_or("unknown");

    Ok(CryptoFinding {
        asset_id: format!("x509:sha256:{}", fingerprint),
        file_path: location,
        asset_type: asset_type.to_string(),
        cbom_kind: CbomAssetKind::Certificate,
        algorithm: algo_display,
        package_version: None,
        primitive: Some(key_info.primitive.to_string()),
        oid: Some(pub_key_oid),
        signature_algorithm: Some(sig_display.clone()),
        key_size_bits: key_bits,
        key_material_type: None,
        protocol_type: None,
        protocol_version: None,
        cert_subject: Some(subject.clone()),
        cert_issuer: Some(issuer.clone()),
        cert_serial: Some(serial.clone()),
        cert_not_before: not_before,
        cert_not_after: not_after.clone(),
        cert_fingerprint_sha256: Some(fingerprint.clone()),
        nist_quantum_level: nist_level,
        risk_level: risk_level.to_string(),
        confidence,
        state,
        detection_method: detection_method.to_string(),
        details: format!(
            "Sig: {} | Expires: {} | Serial: {} | SHA256: {} | Subject: {}",
            sig_display,
            expiry_display,
            serial,
            &fingerprint[..16],
            subject
        ),
    })
}

/// Scans a PEM, binary DER, or OpenSSH certificate/key file without ever exposing secret key material
pub fn scan_file(path: &Path) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    let path_str = path.display().to_string();

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            let stage = if e.kind() == ErrorKind::PermissionDenied {
                "Permission Denied"
            } else {
                "File Read Failed"
            };
            findings.push(make_scan_error(
                path_str,
                "Certificate / Key File",
                stage,
                "cert-file-reader",
                format!("Could not read file: {}", e),
            ));
            return findings;
        }
    };

    let mut found_pem_block = false;
    let mut pem_parse_errors = 0usize;

    for pem_result in Pem::iter_from_buffer(&bytes) {
        let pem = match pem_result {
            Ok(p) => p,
            Err(_) => {
                pem_parse_errors += 1;
                continue;
            }
        };
        found_pem_block = true;

        match pem.label.as_str() {
            "CERTIFICATE" => match analyze_x509_der(
                &pem.contents,
                path_str.clone(),
                "X.509 Certificate",
                AssetState::Configured,
                "x509-pem-parser",
            ) {
                Ok(f) => findings.push(f),
                Err(err) => findings.push(make_scan_error(
                    path_str.clone(),
                    "X.509 Certificate",
                    "Certificate Parse Failed",
                    "x509-pem-parser",
                    err,
                )),
            },
            "RSA PRIVATE KEY" | "RSA PUBLIC KEY" => {
                let is_private = pem.label.contains("PRIVATE");
                let key_bits = if !is_private {
                    extract_rsa_modulus_bits(&pem.contents)
                } else {
                    None
                };
                let fp = sha256_hex(&pem.contents);
                findings.push(CryptoFinding {
                    asset_id: format!("key:sha256:{}", fp),
                    file_path: path_str.clone(),
                    asset_type: if is_private {
                        "PEM Private Key (PKCS#1)".to_string()
                    } else {
                        "PEM Public Key (PKCS#1)".to_string()
                    },
                    cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                    algorithm: "RSA".to_string(),
                    package_version: None,
                    primitive: Some("signature".to_string()),
                    oid: Some("1.2.840.113549.1.1.1".to_string()),
                    signature_algorithm: None,
                    key_size_bits: key_bits,
                    key_material_type: Some(
                        if is_private {
                            "private-key"
                        } else {
                            "public-key"
                        }
                        .to_string(),
                    ),
                    protocol_type: None,
                    protocol_version: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: Some(0),
                    risk_level: "HIGH (Quantum-Vulnerable Key)".to_string(),
                    confidence: Confidence::High,
                    state: AssetState::Configured,
                    detection_method: "pem-header-parser".to_string(),
                    details: format!("PEM Header: {} (key material never logged)", pem.label),
                });
            }
            "EC PRIVATE KEY" => {
                let fp = sha256_hex(&pem.contents);
                findings.push(CryptoFinding {
                    asset_id: format!("key:sha256:{}", fp),
                    file_path: path_str.clone(),
                    asset_type: "PEM Private Key (SEC1)".to_string(),
                    cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                    algorithm: "ECC".to_string(),
                    package_version: None,
                    primitive: Some("signature".to_string()),
                    oid: Some("1.2.840.10045.2.1".to_string()),
                    signature_algorithm: None,
                    key_size_bits: None,
                    key_material_type: Some("private-key".to_string()),
                    protocol_type: None,
                    protocol_version: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: Some(0),
                    risk_level: "HIGH (Quantum-Vulnerable Key)".to_string(),
                    confidence: Confidence::High,
                    state: AssetState::Configured,
                    detection_method: "pem-header-parser".to_string(),
                    details: "PEM Header: EC PRIVATE KEY (key material never logged)".to_string(),
                });
            }
            "PRIVATE KEY" => {
                let fp = sha256_hex(&pem.contents);
                if let Some(oid) = extract_pkcs8_oid(&pem.contents) {
                    let info = classify_key_oid(&oid);
                    findings.push(CryptoFinding {
                        asset_id: format!("key:sha256:{}", fp),
                        file_path: path_str.clone(),
                        asset_type: "PEM Private Key (PKCS#8)".to_string(),
                        cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                        algorithm: format!("{} (OID: {})", info.name, oid),
                        package_version: None,
                        primitive: Some(info.primitive.to_string()),
                        oid: Some(oid),
                        signature_algorithm: None,
                        key_size_bits: None,
                        key_material_type: Some("private-key".to_string()),
                        protocol_type: None,
                        protocol_version: None,
                        cert_subject: None,
                        cert_issuer: None,
                        cert_serial: None,
                        cert_not_before: None,
                        cert_not_after: None,
                        cert_fingerprint_sha256: None,
                        nist_quantum_level: info.nist_quantum_level,
                        risk_level: risk_for_key_only(&info).to_string(),
                        confidence: info.confidence,
                        state: AssetState::Configured,
                        detection_method: "pkcs8-asn1-parser".to_string(),
                        details:
                            "Parsed inner PKCS#8 AlgorithmIdentifier (key material never logged)"
                                .to_string(),
                    });
                } else {
                    findings.push(CryptoFinding {
                        asset_id: format!("key:sha256:{}", fp),
                        file_path: path_str.clone(),
                        asset_type: "PEM Private Key (PKCS#8)".to_string(),
                        cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                        algorithm: "Unknown Algorithm".to_string(),
                        package_version: None,
                        primitive: Some("unknown".to_string()),
                        oid: None,
                        signature_algorithm: None,
                        key_size_bits: None,
                        key_material_type: Some("private-key".to_string()),
                        protocol_type: None,
                        protocol_version: None,
                        cert_subject: None,
                        cert_issuer: None,
                        cert_serial: None,
                        cert_not_before: None,
                        cert_not_after: None,
                        cert_fingerprint_sha256: None,
                        nist_quantum_level: None,
                        risk_level: "INFO (Unknown PKCS#8 Key Algorithm — Manual Review)"
                            .to_string(),
                        confidence: Confidence::Low,
                        state: AssetState::Configured,
                        detection_method: "pkcs8-asn1-parser".to_string(),
                        details: "Could not parse inner PKCS#8 AlgorithmIdentifier OID".to_string(),
                    });
                }
            }
            "ENCRYPTED PRIVATE KEY" => {
                let fp = sha256_hex(&pem.contents);
                findings.push(CryptoFinding {
                    asset_id: format!("key:sha256:{}", fp),
                    file_path: path_str.clone(),
                    asset_type: "Encrypted Private Key (PKCS#8)".to_string(),
                    cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                    algorithm: "Unknown Algorithm (Encrypted PKCS#8)".to_string(),
                    package_version: None,
                    primitive: Some("unknown".to_string()),
                    oid: None,
                    signature_algorithm: None,
                    key_size_bits: None,
                    key_material_type: Some("private-key".to_string()),
                    protocol_type: None,
                    protocol_version: None,
                    cert_subject: None,
                    cert_issuer: None,
                    cert_serial: None,
                    cert_not_before: None,
                    cert_not_after: None,
                    cert_fingerprint_sha256: None,
                    nist_quantum_level: None,
                    risk_level: "INFO (Encrypted Key — Manual Review Required)".to_string(),
                    confidence: Confidence::Low,
                    state: AssetState::Configured,
                    detection_method: "pem-header-parser".to_string(),
                    details: "Encrypted PKCS#8 container; algorithm cannot be confirmed without decryption"
                        .to_string(),
                });
            }
            "PUBLIC KEY" => {
                let fp = sha256_hex(&pem.contents);
                if let Some(oid) = extract_spki_oid(&pem.contents) {
                    let info = classify_key_oid(&oid);
                    findings.push(CryptoFinding {
                        asset_id: format!("key:sha256:{}", fp),
                        file_path: path_str.clone(),
                        asset_type: "PEM Public Key (SPKI)".to_string(),
                        cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                        algorithm: format!("{} (OID: {})", info.name, oid),
                        package_version: None,
                        primitive: Some(info.primitive.to_string()),
                        oid: Some(oid),
                        signature_algorithm: None,
                        key_size_bits: None,
                        key_material_type: Some("public-key".to_string()),
                        protocol_type: None,
                        protocol_version: None,
                        cert_subject: None,
                        cert_issuer: None,
                        cert_serial: None,
                        cert_not_before: None,
                        cert_not_after: None,
                        cert_fingerprint_sha256: None,
                        nist_quantum_level: info.nist_quantum_level,
                        risk_level: risk_for_key_only(&info).to_string(),
                        confidence: info.confidence,
                        state: AssetState::Configured,
                        detection_method: "spki-asn1-parser".to_string(),
                        details: "Parsed inner SPKI AlgorithmIdentifier OID".to_string(),
                    });
                } else {
                    findings.push(CryptoFinding {
                        asset_id: format!("key:sha256:{}", fp),
                        file_path: path_str.clone(),
                        asset_type: "PEM Public Key (SPKI)".to_string(),
                        cbom_kind: CbomAssetKind::RelatedCryptoMaterial,
                        algorithm: "Unknown Algorithm".to_string(),
                        package_version: None,
                        primitive: Some("unknown".to_string()),
                        oid: None,
                        signature_algorithm: None,
                        key_size_bits: None,
                        key_material_type: Some("public-key".to_string()),
                        protocol_type: None,
                        protocol_version: None,
                        cert_subject: None,
                        cert_issuer: None,
                        cert_serial: None,
                        cert_not_before: None,
                        cert_not_after: None,
                        cert_fingerprint_sha256: None,
                        nist_quantum_level: None,
                        risk_level: "INFO (Unknown SPKI Key Algorithm — Manual Review)".to_string(),
                        confidence: Confidence::Low,
                        state: AssetState::Configured,
                        detection_method: "spki-asn1-parser".to_string(),
                        details: "Could not parse inner SPKI AlgorithmIdentifier OID".to_string(),
                    });
                }
            }
            _ => {}
        }
    }

    // Fallback: binary DER X.509 certificate, OpenSSH public key, or explicit parse error
    if !found_pem_block {
        if let Ok(f) = analyze_x509_der(
            &bytes,
            path_str.clone(),
            "X.509 Certificate (DER)",
            AssetState::Configured,
            "x509-der-parser",
        ) {
            findings.push(f);
            return findings;
        }

        let ssh_findings = try_parse_openssh_pub(&path_str, &bytes);
        if !ssh_findings.is_empty() {
            findings.extend(ssh_findings);
            return findings;
        }

        findings.push(make_scan_error(
            path_str,
            "Certificate / Key File",
            "Certificate/Key Parse Failed",
            "cert-file-parser",
            format!(
                "File had a certificate/key extension but no valid PEM, DER X.509, or OpenSSH public key could be parsed (PEM errors: {})",
                pem_parse_errors
            ),
        ));
    } else if pem_parse_errors > 0 {
        findings.push(make_scan_error(
            path_str,
            "Certificate / Key File",
            "Partial PEM Parse Failure",
            "x509-pem-parser",
            format!(
                "{} malformed PEM block(s) could not be parsed in this file",
                pem_parse_errors
            ),
        ));
    }

    findings
}
