use base64::{Engine as _, engine::general_purpose::STANDARD};
use pqc_cbom_scanner::models::{
    AssetState, CbomAssetKind, Confidence, CryptoFinding, make_scan_error,
};
use pqc_cbom_scanner::{
    cbom, cert_scanner, code_scanner, config_scanner, dep_scanner, report, tls_scanner,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn make_temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ciphastra_{}_{}", prefix, Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_sha256_nist_vector() {
    assert_eq!(
        cert_scanner::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_code_scanner_redacts_secrets_and_skips_non_security_hashes() {
    let dir = make_temp_dir("code");
    let file = dir.join("auth.py");
    fs::write(
        &file,
        r#"
import hashlib
# Safe non-security cache hash should be ignored
cache = hashlib.md5(b"key", usedforsecurity=False).hexdigest()
# Line with an embedded secret must NOT leak the secret into findings
token = jwt.encode(payload, "SUPER-SECRET-JWT-KEY-999", algorithm="RS256")
"#,
    )
    .unwrap();

    let findings = code_scanner::scan_file(&file);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].algorithm, "RSA (JWT/Signature)");
    assert_eq!(findings[0].primitive.as_deref(), Some("signature"));
    assert!(
        !findings[0].details.contains("SUPER-SECRET-JWT-KEY-999"),
        "Secret leaked into finding details: {}",
        findings[0].details
    );

    let cbom_path = dir.join("cbom.json");
    let html_path = dir.join("report.html");
    cbom::write_cbom(&findings, &cbom_path).unwrap();
    report::write_html_report(&findings, &dir, 1, &html_path).unwrap();

    let cbom_text = fs::read_to_string(&cbom_path).unwrap();
    let html_text = fs::read_to_string(&html_path).unwrap();
    assert!(!cbom_text.contains("SUPER-SECRET-JWT-KEY-999"));
    assert!(!html_text.contains("SUPER-SECRET-JWT-KEY-999"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_nginx_tls12_and_cipher_exclusions_have_zero_false_positives() {
    let dir = make_temp_dir("nginx_good");
    let file = dir.join("nginx.conf");
    fs::write(
        &file,
        r#"
server {
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES:!DES:!EXPORT;
}
"#,
    )
    .unwrap();

    let findings = config_scanner::scan_file(&file);
    assert!(
        findings.is_empty(),
        "Expected 0 findings on hardened Nginx config, got: {:?}",
        findings
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_nginx_detects_enabled_weak_ciphers_and_legacy_tls() {
    let dir = make_temp_dir("nginx_bad");
    let file = dir.join("nginx.conf");
    fs::write(
        &file,
        r#"
server {
    ssl_protocols TLSv1.1 TLSv1.2;
    ssl_ciphers HIGH:!aNULL:RC4-SHA:DES-CBC3-SHA;
}
"#,
    )
    .unwrap();

    let findings = config_scanner::scan_file(&file);
    assert_eq!(findings.len(), 2);
    assert!(
        findings
            .iter()
            .any(|f| f.risk_level.contains("CRITICAL") && f.algorithm.contains("Legacy SSL/TLS"))
    );
    assert!(findings.iter().any(|f| {
        f.risk_level.contains("CRITICAL")
            && f.details.contains("RC4-SHA")
            && f.details.contains("DES-CBC3-SHA")
    }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_dep_scanner_extracts_exact_names_and_versions() {
    let dir = make_temp_dir("deps");

    let pkg_json = dir.join("package.json");
    fs::write(
        &pkg_json,
        r#"{ "dependencies": { "jsonwebtoken": "^9.0.2", "md5": "^2.3.0" } }"#,
    )
    .unwrap();

    let req_txt = dir.join("requirements.txt");
    fs::write(&req_txt, "pycrypto==2.6.1\ncryptography>=43.0.0\n").unwrap();

    let go_mod = dir.join("go.mod");
    fs::write(
        &go_mod,
        "require (\n\tgithub.com/dgrijalva/jwt-go v3.2.0+incompatible\n\tgolang.org/x/crypto v0.28.0\n)\n",
    )
    .unwrap();

    let node_findings = dep_scanner::scan_file(&pkg_json);
    assert_eq!(node_findings.len(), 2);
    let jwt = node_findings
        .iter()
        .find(|f| f.algorithm == "jsonwebtoken")
        .expect("exact package name jsonwebtoken");
    assert_eq!(jwt.package_version.as_deref(), Some("^9.0.2"));
    assert!(jwt.risk_level.starts_with("INFO"));

    let md5 = node_findings
        .iter()
        .find(|f| f.algorithm == "md5")
        .expect("exact package name md5");
    assert!(md5.risk_level.starts_with("HIGH"));

    let py_findings = dep_scanner::scan_file(&req_txt);
    assert_eq!(py_findings.len(), 2);
    assert!(
        py_findings
            .iter()
            .any(|f| f.algorithm == "pycrypto" && f.package_version.as_deref() == Some("==2.6.1"))
    );
    assert!(
        py_findings
            .iter()
            .any(|f| f.algorithm == "cryptography" && f.risk_level.starts_with("INFO"))
    );

    let go_findings = dep_scanner::scan_file(&go_mod);
    assert_eq!(go_findings.len(), 2);
    assert!(go_findings.iter().any(|f| {
        f.algorithm == "golang.org/x/crypto" && f.package_version.as_deref() == Some("v0.28.0")
    }));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cert_scanner_pkcs8_spki_pqc_encrypted_openssh_and_corrupt() {
    let dir = make_temp_dir("certs");

    // 1. Real RFC 8410 Ed25519 PKCS#8 PrivateKeyInfo DER -> PEM
    let mut ed25519_pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    ed25519_pkcs8.extend_from_slice(&[0u8; 32]);
    let ed_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(&ed25519_pkcs8)
    );
    let ed_file = dir.join("ed25519.key");
    fs::write(&ed_file, ed_pem).unwrap();

    let ed_findings = cert_scanner::scan_file(&ed_file);
    assert_eq!(ed_findings.len(), 1);
    assert!(ed_findings[0].algorithm.contains("Ed25519"));
    assert_eq!(ed_findings[0].oid.as_deref(), Some("1.3.101.112"));
    assert_eq!(ed_findings[0].confidence, Confidence::High);

    // 2. ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18) SPKI Public Key
    let mldsa65_spki = vec![
        0x30, 0x14, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        0x03, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04,
    ];
    let pqc_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        STANDARD.encode(&mldsa65_spki)
    );
    let pqc_file = dir.join("mldsa65.pem");
    fs::write(&pqc_file, pqc_pem).unwrap();

    let pqc_findings = cert_scanner::scan_file(&pqc_file);
    assert_eq!(pqc_findings.len(), 1);
    assert!(pqc_findings[0].algorithm.contains("ML-DSA-65"));
    assert_eq!(pqc_findings[0].nist_quantum_level, Some(3));
    assert!(pqc_findings[0].risk_level.starts_with("PQC-READY"));

    // 3. Encrypted PKCS#8 container -> INFO + Low confidence
    let enc_file = dir.join("encrypted.key");
    fs::write(
        &enc_file,
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )
    .unwrap();
    let enc_findings = cert_scanner::scan_file(&enc_file);
    assert_eq!(enc_findings.len(), 1);
    assert_eq!(enc_findings[0].confidence, Confidence::Low);
    assert!(enc_findings[0].risk_level.starts_with("INFO"));

    // 4. OpenSSH public key
    let ssh_file = dir.join("id_ed25519.pub");
    fs::write(
        &ssh_file,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey user@host\n",
    )
    .unwrap();
    let ssh_findings = cert_scanner::scan_file(&ssh_file);
    assert_eq!(ssh_findings.len(), 1);
    assert!(ssh_findings[0].algorithm.contains("Ed25519"));
    assert!(!ssh_findings[0].details.contains("AAAAC3NzaC1lZDI1NTE5"));

    // 5. Corrupt .pem file must return INCONCLUSIVE, never empty
    let bad_file = dir.join("corrupt.pem");
    fs::write(&bad_file, "this is not a certificate or key").unwrap();
    let bad_findings = cert_scanner::scan_file(&bad_file);
    assert_eq!(bad_findings.len(), 1);
    assert_eq!(bad_findings[0].state, AssetState::Inconclusive);
    assert_eq!(bad_findings[0].cbom_kind, CbomAssetKind::ScanError);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cbom_1_6_schema_structure_and_report_transparency() {
    let dir = make_temp_dir("cbom");
    let cbom_path = dir.join("cbom.json");
    let report_path = dir.join("pqc-report.html");

    let findings = vec![
        CryptoFinding {
            asset_id: "dep:node.js:jsonwebtoken@^9.0.2".to_string(),
            file_path: "package.json".to_string(),
            asset_type: "Node.js Dependency".to_string(),
            cbom_kind: CbomAssetKind::Library,
            algorithm: "jsonwebtoken".to_string(),
            package_version: Some("^9.0.2".to_string()),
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
            risk_level: "INFO (Crypto-Capable Dependency — Inspect Algorithm Usage)".to_string(),
            confidence: Confidence::Medium,
            state: AssetState::Discovered,
            detection_method: "dependency-manifest-parser".to_string(),
            details: "Line 3 | Package: jsonwebtoken | Version: ^9.0.2".to_string(),
        },
        make_scan_error(
            "tls://unreachable.invalid:443".to_string(),
            "Live TLS Probe",
            "DNS Resolution Failed",
            "live-tls-probe",
            "Could not resolve host".to_string(),
        ),
    ];

    cbom::write_cbom(&findings, &cbom_path).unwrap();
    report::write_html_report(&findings, &dir, 1, &report_path).unwrap();

    let json: Value = serde_json::from_str(&fs::read_to_string(&cbom_path).unwrap()).unwrap();
    assert_eq!(json["bomFormat"], "CycloneDX");
    assert_eq!(json["specVersion"], "1.6");

    // Library component emitted properly with version and without cryptoProperties
    let components = json["components"].as_array().unwrap();
    assert_eq!(components.len(), 1);
    assert_eq!(components[0]["type"], "library");
    assert_eq!(components[0]["name"], "jsonwebtoken");
    assert_eq!(components[0]["version"], "^9.0.2");
    assert!(components[0].get("cryptoProperties").is_none());

    // ScanError stored in metadata.properties, never as a fake cryptographic component
    let meta_props = json["metadata"]["properties"].as_array().unwrap();
    assert_eq!(meta_props.len(), 1);
    assert_eq!(meta_props[0]["name"], "ciphastra:scanIssue");

    // Report uses transparent metrics and contains no arbitrary /100 score
    let html = fs::read_to_string(&report_path).unwrap();
    assert!(html.contains("Unique Confirmed"));
    assert!(html.contains("Inconclusive Items"));
    assert!(!html.contains("/100"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cbom_deduplicates_components_by_asset_id() {
    let dir = make_temp_dir("cbom_dedup");
    let cbom_path = dir.join("cbom.json");

    let make_tls_finding = |ip: &str| CryptoFinding {
        asset_id: "tls:example.com:443:1.3:X25519MLKEM768".to_string(),
        file_path: format!("tls://example.com:443 [{}]", ip),
        asset_type: "Live TLS Key Exchange".to_string(),
        cbom_kind: CbomAssetKind::Protocol,
        algorithm: "TLS 1.3 / X25519MLKEM768 / TLS13_AES_256_GCM_SHA384".to_string(),
        package_version: None,
        primitive: Some("kem".to_string()),
        oid: None,
        signature_algorithm: None,
        key_size_bits: None,
        key_material_type: None,
        protocol_type: Some("tls".to_string()),
        protocol_version: Some("1.3".to_string()),
        cert_subject: None,
        cert_issuer: None,
        cert_serial: None,
        cert_not_before: None,
        cert_not_after: None,
        cert_fingerprint_sha256: None,
        nist_quantum_level: Some(3),
        risk_level: "OBSERVED (Hybrid PQC Key Exchange Negotiated)".to_string(),
        confidence: Confidence::High,
        state: AssetState::Observed,
        detection_method: "live-tls-probe".to_string(),
        details: format!("Peer {}:443", ip),
    };

    let findings = vec![
        make_tls_finding("104.18.18.98"),
        make_tls_finding("104.18.19.98"),
    ];
    cbom::write_cbom(&findings, &cbom_path).unwrap();

    let json: Value = serde_json::from_str(&fs::read_to_string(&cbom_path).unwrap()).unwrap();
    let components = json["components"].as_array().unwrap();
    assert_eq!(
        components.len(),
        1,
        "Duplicate asset_id must merge into 1 component"
    );
    let occurrences = components[0]["evidence"]["occurrences"].as_array().unwrap();
    assert_eq!(
        occurrences.len(),
        2,
        "Both peer IP locations must be preserved"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_rust_source_and_cargo_manifests_are_scanned() {
    let dir = make_temp_dir("rust_scan");

    let rs_file = dir.join("crypto_util.rs");
    fs::write(
        &rs_file,
        r#"
fn demo() {
    let _ = md5::compute(b"legacy");
    let _ = rsa::RsaPrivateKey::new(&mut rng, 2048);
    let _ = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]);
}
"#,
    )
    .unwrap();

    let rs_findings = code_scanner::scan_file(&rs_file);
    assert_eq!(rs_findings.len(), 3);
    assert!(rs_findings.iter().any(|f| f.algorithm == "MD5"));
    assert!(rs_findings.iter().any(|f| f.algorithm == "RSA"));
    assert!(rs_findings.iter().any(|f| f.algorithm.contains("Ed25519")));

    let cargo_toml = dir.join("Cargo.toml");
    fs::write(
        &cargo_toml,
        r#"
[package]
name = "md5"
version = "0.1.0"

[dependencies]
md-5 = "0.10.6"
rustls = { version = "0.23.48", default-features = false }
ml-kem = "0.2.1"
"#,
    )
    .unwrap();

    let toml_findings = dep_scanner::scan_file(&cargo_toml);
    assert_eq!(toml_findings.len(), 3);
    assert!(
        toml_findings
            .iter()
            .any(|f| f.algorithm == "md-5" && f.risk_level.starts_with("HIGH"))
    );
    assert!(
        toml_findings
            .iter()
            .any(|f| f.algorithm == "rustls" && f.package_version.as_deref() == Some("0.23.48"))
    );
    assert!(
        toml_findings
            .iter()
            .any(|f| f.algorithm == "ml-kem" && f.risk_level.contains("PQC-Capable"))
    );

    let cargo_lock = dir.join("Cargo.lock");
    fs::write(
        &cargo_lock,
        r#"
[[package]]
name = "aws-lc-rs"
version = "1.13.0"
"#,
    )
    .unwrap();

    let lock_findings = dep_scanner::scan_file(&cargo_lock);
    assert_eq!(lock_findings.len(), 1);
    assert_eq!(lock_findings[0].algorithm, "aws-lc-rs");
    assert_eq!(lock_findings[0].package_version.as_deref(), Some("1.13.0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tls_scanner_rejects_malformed_ports_and_missing_ca_bundle() {
    let bad_port = tls_scanner::scan_endpoint("example.com:notaport");
    assert_eq!(bad_port.len(), 1);
    assert_eq!(bad_port[0].state, AssetState::Inconclusive);
    assert!(
        bad_port[0]
            .risk_level
            .contains("Invalid Target Specification")
    );

    let zero_port = tls_scanner::scan_endpoint("example.com:0");
    assert_eq!(zero_port.len(), 1);
    assert_eq!(zero_port[0].state, AssetState::Inconclusive);

    let missing_ca = tls_scanner::scan_endpoint_with_ca(
        "example.com:443",
        Some(PathBuf::from("nonexistent-ca-bundle-12345.pem").as_path()),
    );
    assert_eq!(missing_ca.len(), 1);
    assert_eq!(missing_ca[0].state, AssetState::Inconclusive);
    assert!(missing_ca[0].risk_level.contains("CA Bundle Load Failed"));
}

#[test]
fn test_rc4_stream_cipher_and_x25519_key_agree_classification() {
    let dir = make_temp_dir("primitives");
    let rs_file = dir.join("kex.rs");
    fs::write(
        &rs_file,
        r#"
fn init() {
    let _ = ring::agreement::X25519;
}
"#,
    )
    .unwrap();

    let py_file = dir.join("legacy.py");
    fs::write(&py_file, "cipher = ARC4.new(key)\n").unwrap();

    let rs_findings = code_scanner::scan_file(&rs_file);
    assert_eq!(rs_findings.len(), 1);
    assert_eq!(rs_findings[0].primitive.as_deref(), Some("key-agree"));
    assert_eq!(rs_findings[0].algorithm, "ECDH / X25519");

    let py_findings = code_scanner::scan_file(&py_file);
    assert_eq!(py_findings.len(), 1);
    assert_eq!(py_findings[0].primitive.as_deref(), Some("stream-cipher"));
    assert_eq!(py_findings[0].algorithm, "RC4");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cbom_dedup_upgrades_state_and_confidence() {
    let dir = make_temp_dir("cbom_upgrade");
    let cbom_path = dir.join("cbom.json");

    let low_discovered = CryptoFinding {
        asset_id: "shared:cert:abc".to_string(),
        file_path: "config/cert.pem".to_string(),
        asset_type: "Certificate".to_string(),
        cbom_kind: CbomAssetKind::Certificate,
        algorithm: "ECC-256".to_string(),
        package_version: None,
        primitive: Some("signature".to_string()),
        oid: None,
        signature_algorithm: None,
        key_size_bits: Some(256),
        key_material_type: None,
        protocol_type: None,
        protocol_version: None,
        cert_subject: Some("CN=example.com".to_string()),
        cert_issuer: None,
        cert_serial: None,
        cert_not_before: None,
        cert_not_after: None,
        cert_fingerprint_sha256: None,
        nist_quantum_level: Some(0),
        risk_level: "HIGH (Quantum-Vulnerable Classical Certificate)".to_string(),
        confidence: Confidence::Low,
        state: AssetState::Discovered,
        detection_method: "static-check".to_string(),
        details: "Initial discovery".to_string(),
    };

    let mut high_observed = low_discovered.clone();
    high_observed.file_path = "tls://example.com:443 [1.2.3.4]".to_string();
    high_observed.state = AssetState::Observed;
    high_observed.confidence = Confidence::High;

    cbom::write_cbom(&[low_discovered, high_observed], &cbom_path).unwrap();
    let json: Value = serde_json::from_str(&fs::read_to_string(&cbom_path).unwrap()).unwrap();
    let props = json["components"][0]["properties"].as_array().unwrap();

    assert!(
        props
            .iter()
            .any(|p| p["name"] == "ciphastra:state" && p["value"] == "Observed")
    );
    assert!(
        props
            .iter()
            .any(|p| p["name"] == "ciphastra:confidence" && p["value"] == "HIGH")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_report_separates_unverified_code_and_acknowledges_pqc_tls() {
    let dir = make_temp_dir("report_tailored");
    let report_path = dir.join("report.html");

    let findings = vec![CryptoFinding {
        asset_id: "tls:rtih.co.in:443:1.3:X25519MLKEM768".to_string(),
        file_path: "tls://rtih.co.in:443 [147.79.69.183]".to_string(),
        asset_type: "Live TLS Key Exchange".to_string(),
        cbom_kind: CbomAssetKind::Protocol,
        algorithm: "TLS 1.3 / X25519MLKEM768 / TLS13_AES_256_GCM_SHA384".to_string(),
        package_version: None,
        primitive: Some("kem".to_string()),
        oid: None,
        signature_algorithm: None,
        key_size_bits: None,
        key_material_type: None,
        protocol_type: Some("tls".to_string()),
        protocol_version: Some("1.3".to_string()),
        cert_subject: None,
        cert_issuer: None,
        cert_serial: None,
        cert_not_before: None,
        cert_not_after: None,
        cert_fingerprint_sha256: None,
        nist_quantum_level: Some(3),
        risk_level: "OBSERVED (Hybrid PQC Key Exchange Negotiated)".to_string(),
        confidence: Confidence::High,
        state: AssetState::Observed,
        detection_method: "live-tls-probe".to_string(),
        details: "Peer 147.79.69.183:443".to_string(),
    }];

    report::write_html_report(
        &findings,
        Path::new("Live TLS Endpoints Only"),
        0,
        &report_path,
    )
    .unwrap();

    let html = fs::read_to_string(&report_path).unwrap();
    assert!(html.contains("Hybrid PQC Observed"));
    assert!(html.contains("1 handshake(s) observed"));
    assert!(html.contains("Key Exchange (Verified)"));
    assert!(!html.contains("Action Required"));

    let _ = fs::remove_dir_all(&dir);
}
