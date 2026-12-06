use serde::Serialize;
use std::fmt;

/// How reliable the detection mechanism is
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::High => "HIGH",
            Confidence::Medium => "MEDIUM",
            Confidence::Low => "LOW",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Lifecycle / verification state of the cryptographic asset
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AssetState {
    Observed,
    Configured,
    Discovered,
    Inconclusive,
}

impl AssetState {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssetState::Observed => "Observed",
            AssetState::Configured => "Configured",
            AssetState::Discovered => "Discovered",
            AssetState::Inconclusive => "Inconclusive",
        }
    }
}

impl fmt::Display for AssetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Maps each finding cleanly to its CycloneDX 1.6 component/asset model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CbomAssetKind {
    Algorithm,
    Certificate,
    Protocol,
    RelatedCryptoMaterial,
    Library,
    ScanError,
}

/// Unified cryptographic finding produced by every scanner module
#[derive(Debug, Clone, Serialize)]
pub struct CryptoFinding {
    pub asset_id: String,
    pub file_path: String,
    pub asset_type: String,
    pub cbom_kind: CbomAssetKind,
    pub algorithm: String,
    pub package_version: Option<String>,
    pub primitive: Option<String>,
    pub oid: Option<String>,
    pub signature_algorithm: Option<String>,
    pub key_size_bits: Option<usize>,
    pub key_material_type: Option<String>,
    pub protocol_type: Option<String>,
    pub protocol_version: Option<String>,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_serial: Option<String>,
    pub cert_not_before: Option<String>,
    pub cert_not_after: Option<String>,
    pub cert_fingerprint_sha256: Option<String>,
    pub nist_quantum_level: Option<u8>,
    pub risk_level: String,
    pub confidence: Confidence,
    pub state: AssetState,
    pub detection_method: String,
    pub details: String,
}

/// Builds a structured INCONCLUSIVE scan-error finding so failures never look like clean scans
pub fn make_scan_error(
    location: String,
    asset_type: &str,
    stage: &str,
    detection_method: &str,
    detail: String,
) -> CryptoFinding {
    CryptoFinding {
        asset_id: format!("error:{}:{}", detection_method, location),
        file_path: location,
        asset_type: asset_type.to_string(),
        cbom_kind: CbomAssetKind::ScanError,
        algorithm: "Unverified Target".to_string(),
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
        risk_level: format!("INCONCLUSIVE ({})", stage),
        confidence: Confidence::High,
        state: AssetState::Inconclusive,
        detection_method: detection_method.to_string(),
        details: detail,
    }
}
