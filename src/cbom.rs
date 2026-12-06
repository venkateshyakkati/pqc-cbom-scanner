use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding};
use chrono::Utc;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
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
struct Property {
    name: String,
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Component {
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    description: String,
    evidence: Evidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    crypto_properties: Option<CryptoProperties>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    properties: Vec<Property>,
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
    oid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    algorithm_properties: Option<AlgorithmProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_properties: Option<CertificateProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_properties: Option<ProtocolProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related_crypto_material_properties: Option<RelatedCryptoMaterialProperties>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AlgorithmProperties {
    primitive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    nist_quantum_security_level: Option<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_valid_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_valid_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_extension: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolProperties {
    #[serde(rename = "type")]
    protocol_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RelatedCryptoMaterialProperties {
    #[serde(rename = "type")]
    material_type: String,
}

struct TrackedComponent {
    component: Component,
    state: AssetState,
    confidence: Confidence,
}

fn state_rank(state: AssetState) -> u8 {
    match state {
        AssetState::Observed => 3,
        AssetState::Configured => 2,
        AssetState::Discovered => 1,
        AssetState::Inconclusive => 0,
    }
}

fn confidence_rank(confidence: Confidence) -> u8 {
    match confidence {
        Confidence::High => 3,
        Confidence::Medium => 2,
        Confidence::Low => 1,
    }
}

fn infer_file_extension(location: &str) -> Option<String> {
    if location.starts_with("tls://") {
        return None;
    }
    Path::new(location)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
}

/// Converts scanned findings into a deduplicated, schema-aligned CycloneDX 1.6 CBOM JSON file
pub fn write_cbom(findings: &[CryptoFinding], output_path: &Path) -> Result<(), String> {
    let mut tracked: Vec<TrackedComponent> = Vec::new();
    let mut asset_index: HashMap<String, usize> = HashMap::new();
    let mut metadata_properties: Vec<Property> = Vec::new();
    let mut seen_issues: HashSet<String> = HashSet::new();
    let mut asset_counter = 0usize;

    for finding in findings {
        if finding.cbom_kind == CbomAssetKind::ScanError {
            let issue_value = format!(
                "{} | {} | {}",
                finding.file_path, finding.risk_level, finding.details
            );
            if seen_issues.insert(issue_value.clone()) {
                metadata_properties.push(Property {
                    name: "ciphastra:scanIssue".to_string(),
                    value: issue_value,
                });
            }
            continue;
        }

        // Deduplicate by asset_id, merging locations and retaining strongest state & confidence
        if let Some(&idx) = asset_index.get(&finding.asset_id) {
            let entry = &mut tracked[idx];
            if !entry
                .component
                .evidence
                .occurrences
                .iter()
                .any(|o| o.location == finding.file_path)
            {
                entry.component.evidence.occurrences.push(Occurrence {
                    location: finding.file_path.clone(),
                });
            }
            if state_rank(finding.state) > state_rank(entry.state) {
                entry.state = finding.state;
                if let Some(prop) = entry
                    .component
                    .properties
                    .iter_mut()
                    .find(|p| p.name == "ciphastra:state")
                {
                    prop.value = finding.state.as_str().to_string();
                }
            }
            if confidence_rank(finding.confidence) > confidence_rank(entry.confidence) {
                entry.confidence = finding.confidence;
                if let Some(prop) = entry
                    .component
                    .properties
                    .iter_mut()
                    .find(|p| p.name == "ciphastra:confidence")
                {
                    prop.value = finding.confidence.as_str().to_string();
                }
            }
            continue;
        }

        asset_counter += 1;

        let mut props = vec![
            Property {
                name: "ciphastra:assetId".to_string(),
                value: finding.asset_id.clone(),
            },
            Property {
                name: "ciphastra:riskLevel".to_string(),
                value: finding.risk_level.clone(),
            },
            Property {
                name: "ciphastra:confidence".to_string(),
                value: finding.confidence.as_str().to_string(),
            },
            Property {
                name: "ciphastra:state".to_string(),
                value: finding.state.as_str().to_string(),
            },
            Property {
                name: "ciphastra:detectionMethod".to_string(),
                value: finding.detection_method.clone(),
            },
        ];

        if let Some(ref sig) = finding.signature_algorithm {
            props.push(Property {
                name: "ciphastra:signatureAlgorithm".to_string(),
                value: sig.clone(),
            });
        }
        if let Some(bits) = finding.key_size_bits {
            props.push(Property {
                name: "ciphastra:keySizeBits".to_string(),
                value: bits.to_string(),
            });
        }
        if let Some(ref serial) = finding.cert_serial {
            props.push(Property {
                name: "ciphastra:serialNumber".to_string(),
                value: serial.clone(),
            });
        }
        if let Some(ref fp) = finding.cert_fingerprint_sha256 {
            props.push(Property {
                name: "ciphastra:sha256Fingerprint".to_string(),
                value: fp.clone(),
            });
        }

        if finding.cbom_kind != CbomAssetKind::Algorithm {
            if let Some(ref prim) = finding.primitive {
                props.push(Property {
                    name: "ciphastra:primitive".to_string(),
                    value: prim.clone(),
                });
            }
            if let Some(level) = finding.nist_quantum_level {
                props.push(Property {
                    name: "ciphastra:nistQuantumSecurityLevel".to_string(),
                    value: level.to_string(),
                });
            }
        }

        let (component_type, crypto_properties) = match finding.cbom_kind {
            CbomAssetKind::Library => ("library".to_string(), None),
            CbomAssetKind::Algorithm => (
                "cryptographic-asset".to_string(),
                Some(CryptoProperties {
                    asset_type: "algorithm".to_string(),
                    oid: finding.oid.clone(),
                    algorithm_properties: Some(AlgorithmProperties {
                        primitive: finding
                            .primitive
                            .clone()
                            .unwrap_or_else(|| "unknown".to_string()),
                        nist_quantum_security_level: finding.nist_quantum_level,
                    }),
                    certificate_properties: None,
                    protocol_properties: None,
                    related_crypto_material_properties: None,
                }),
            ),
            CbomAssetKind::Certificate => (
                "cryptographic-asset".to_string(),
                Some(CryptoProperties {
                    asset_type: "certificate".to_string(),
                    oid: finding.oid.clone(),
                    algorithm_properties: None,
                    certificate_properties: Some(CertificateProperties {
                        subject_name: finding.cert_subject.clone(),
                        issuer_name: finding.cert_issuer.clone(),
                        not_valid_before: finding.cert_not_before.clone(),
                        not_valid_after: finding.cert_not_after.clone(),
                        certificate_format: Some("X.509".to_string()),
                        certificate_extension: infer_file_extension(&finding.file_path),
                    }),
                    protocol_properties: None,
                    related_crypto_material_properties: None,
                }),
            ),
            CbomAssetKind::Protocol => (
                "cryptographic-asset".to_string(),
                Some(CryptoProperties {
                    asset_type: "protocol".to_string(),
                    oid: finding.oid.clone(),
                    algorithm_properties: None,
                    certificate_properties: None,
                    protocol_properties: Some(ProtocolProperties {
                        protocol_type: finding
                            .protocol_type
                            .clone()
                            .unwrap_or_else(|| "other".to_string()),
                        version: finding.protocol_version.clone(),
                    }),
                    related_crypto_material_properties: None,
                }),
            ),
            CbomAssetKind::RelatedCryptoMaterial => (
                "cryptographic-asset".to_string(),
                Some(CryptoProperties {
                    asset_type: "related-crypto-material".to_string(),
                    oid: finding.oid.clone(),
                    algorithm_properties: None,
                    certificate_properties: None,
                    protocol_properties: None,
                    related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                        material_type: finding
                            .key_material_type
                            .clone()
                            .unwrap_or_else(|| "unknown".to_string()),
                    }),
                }),
            ),
            CbomAssetKind::ScanError => unreachable!(),
        };

        let bom_ref_prefix = match finding.cbom_kind {
            CbomAssetKind::Library => "library",
            CbomAssetKind::Certificate => "crypto-cert",
            CbomAssetKind::Protocol => "crypto-protocol",
            CbomAssetKind::RelatedCryptoMaterial => "crypto-material",
            _ => "crypto-algo",
        };

        let idx = tracked.len();
        asset_index.insert(finding.asset_id.clone(), idx);

        tracked.push(TrackedComponent {
            component: Component {
                bom_ref: format!("{}-{}", bom_ref_prefix, asset_counter),
                component_type,
                name: finding.algorithm.clone(),
                version: finding.package_version.clone(),
                description: format!("{} | {}", finding.asset_type, finding.details),
                evidence: Evidence {
                    occurrences: vec![Occurrence {
                        location: finding.file_path.clone(),
                    }],
                },
                crypto_properties,
                properties: props,
            },
            state: finding.state,
            confidence: finding.confidence,
        });
    }

    let components = tracked.into_iter().map(|t| t.component).collect();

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
            properties: metadata_properties,
        },
        components,
    };

    let json = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("Failed to serialize CBOM JSON: {}", e))?;

    fs::write(output_path, json)
        .map_err(|e| format!("Failed to write file {}: {}", output_path.display(), e))?;

    Ok(())
}
