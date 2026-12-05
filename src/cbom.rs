use crate::cert_scanner::CryptoFinding;
use chrono::Utc;
use serde::Serialize;
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CbomDocument {
    bom_format: String,
    spec_version: String,
    serial_number: String,
    version: u32,
    metadata: Metadata,
    components: Vec<Component>,
}

#[derive(Serialize)]
struct Metadata {
    timestamp: String,
    tools: ToolsWrapper,
}

#[derive(Serialize)]
struct ToolsWrapper {
    components: Vec<ToolComponent>,
}

#[derive(Serialize)]
struct ToolComponent {
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    version: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Component {
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    description: String,
    evidence: Evidence,
    crypto_properties: CryptoProperties,
}

#[derive(Serialize)]
struct Evidence {
    occurrences: Vec<Occurrence>,
}

#[derive(Serialize)]
struct Occurrence {
    location: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CryptoProperties {
    asset_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    algorithm_properties: Option<AlgorithmProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlgorithmProperties {
    primitive: String,
    nist_quantum_security_level: u8,
}

/// Converts our scanned findings into a CycloneDX 1.6 CBOM JSON file
pub fn write_cbom(findings: &[CryptoFinding], output_path: &Path) -> Result<(), String> {
    let mut components = Vec::new();

    for (index, finding) in findings.iter().enumerate() {
        let is_cert = finding.asset_type.contains("Certificate");
        let is_vulnerable = finding.risk_level.contains("HIGH") || finding.risk_level.contains("CRITICAL");

        components.push(Component {
            bom_ref: format!("crypto-asset-{}", index + 1),
            component_type: "cryptographic-asset".to_string(),
            name: finding.algorithm.clone(),
            description: format!("{} | {} | {}", finding.asset_type, finding.risk_level, finding.details),
            evidence: Evidence {
                occurrences: vec![Occurrence {
                    location: finding.file_path.clone(),
                }],
            },
            crypto_properties: CryptoProperties {
                asset_type: if is_cert { "certificate".to_string() } else { "related-crypto-material".to_string() },
                algorithm_properties: Some(AlgorithmProperties {
                    primitive: "pke".to_string(),
                    // 0 means broken by quantum computers (NIST standard)
                    nist_quantum_security_level: if is_vulnerable { 0 } else { 1 },
                }),
            },
        });
    }

    let doc = CbomDocument {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.6".to_string(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: Metadata {
            timestamp: Utc::now().to_rfc3339(),
            tools: ToolsWrapper {
                components: vec![ToolComponent {
                    component_type: "application".to_string(),
                    name: "pqc-cbom-scanner".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }],
            },
        },
        components,
    };

    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("Failed to serialize CBOM JSON: {}", e))?;

    fs::write(output_path, json)
        .map_err(|e| format!("Failed to write file {}: {}", output_path.display(), e))?;

    Ok(())
}