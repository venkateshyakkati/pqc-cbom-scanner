use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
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

fn extract_tls_endpoint(location: &str) -> Option<&str> {
    if location.starts_with("tls://") {
        let base = location.split(" [").next().unwrap_or(location);
        base.strip_prefix("tls://")
    } else {
        None
    }
}

fn extract_tls_peer_ip(location: &str) -> Option<&str> {
    if location.starts_with("tls://")
        && let Some((_, rest)) = location.split_once(" [")
    {
        return rest.strip_suffix(']');
    }
    None
}

struct GroupedAsset<'a> {
    representative: &'a CryptoFinding,
    best_state: AssetState,
    best_confidence: Confidence,
    locations: Vec<String>,
    observation_count: usize,
}

fn urgency_label(f: &CryptoFinding, effective_state: AssetState) -> &'static str {
    if effective_state == AssetState::Inconclusive || f.cbom_kind == CbomAssetKind::ScanError {
        return "Urgency: Re-Test Required";
    }
    let is_confirmed = matches!(
        effective_state,
        AssetState::Observed | AssetState::Configured
    );

    if f.risk_level.contains("CRITICAL") {
        if is_confirmed {
            "Urgency: Immediate (Classical Risk)"
        } else {
            "Urgency: Verify Usage (Unverified)"
        }
    } else if f.risk_level.contains("Hybrid PQC") || f.risk_level.starts_with("PQC-READY") {
        "Readiness: PQC Active / Ready"
    } else if f.risk_level.contains("HIGH") {
        if !is_confirmed {
            "Urgency: Review & Verify Usage"
        } else if f.cbom_kind == CbomAssetKind::Protocol {
            "Urgency: Short-Term PQC Rollout"
        } else {
            "Urgency: Medium-Term PQC Migration"
        }
    } else if f.risk_level.contains("PQC-Capable") {
        "Readiness: PQC-Capable (Verify Config)"
    } else {
        "Urgency: Inspect Usage"
    }
}

fn explain_asset_plain_english(f: &CryptoFinding) -> String {
    if f.state == AssetState::Inconclusive || f.cbom_kind == CbomAssetKind::ScanError {
        return "This target or file could not be fully verified during the scan. Re-test or supply a private CA bundle (--ca-bundle) before treating coverage as complete.".to_string();
    }

    match f.cbom_kind {
        CbomAssetKind::Protocol => {
            if f.risk_level.contains("Hybrid PQC") {
                "Active hybrid post-quantum TLS key exchange (combining classical X25519 with NIST FIPS 203 ML-KEM). Protects encrypted traffic against Harvest-Now-Decrypt-Later (HNDL) quantum interception.".to_string()
            } else if f.risk_level.contains("CRITICAL") {
                "Deprecated SSL/TLS protocol or weak cipher configuration that is insecure even against classical attackers. Disable immediately.".to_string()
            } else if f.protocol_type.as_deref() == Some("tls") {
                "Classical TLS key exchange negotiated without post-quantum ML-KEM. Safe against classical attacks today, but recorded traffic remains exposed to future quantum decryption (HNDL).".to_string()
            } else {
                "Configured classical network protocol or key exchange parameter. Plan migration toward post-quantum hybrid algorithms.".to_string()
            }
        }
        CbomAssetKind::Certificate => {
            let role_note = if f.asset_type.contains("Leaf") {
                "Website/server leaf certificate proving this domain's identity to connecting clients."
            } else if f.asset_type.contains("Chain") {
                "Upstream Certificate Authority (intermediate or root CA) in the trust chain; its algorithm lifecycle is managed by the issuing CA."
            } else {
                "Local X.509 certificate file found on disk."
            };

            let posture_note = if f.risk_level.contains("CRITICAL") {
                " Uses broken classical cryptography or weak key length; replace immediately."
            } else if f.risk_level.starts_with("PQC-READY") {
                " Uses NIST post-quantum algorithms for both public key and CA signature."
            } else if f.risk_level.contains("Transitional") {
                " Contains a post-quantum public key, but is still signed by a classical CA signature."
            } else {
                " Uses classical RSA/ECC identity cryptography — standard today, and a medium-term migration item as browsers and CAs adopt FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)."
            };

            format!("{}{}", role_note, posture_note)
        }
        CbomAssetKind::RelatedCryptoMaterial => {
            if f.risk_level.starts_with("PQC-READY") {
                "Post-quantum cryptographic key material aligned with NIST FIPS 203/204/205."
                    .to_string()
            } else if f.risk_level.starts_with("INFO") {
                "Encrypted or opaque key container; underlying algorithm could not be inspected without decryption.".to_string()
            } else {
                "Classical private or public key file stored on disk. Track ownership and plan rotation to post-quantum key formats.".to_string()
            }
        }
        CbomAssetKind::Library => {
            if f.risk_level.contains("CRITICAL") {
                "Deprecated or unmaintained cryptographic dependency with known security risks. Replace with a maintained library.".to_string()
            } else if f.risk_level.contains("PQC-Capable") {
                "Declared library that supports NIST post-quantum algorithms; verify which parameter sets are actually active.".to_string()
            } else if f.risk_level.contains("HIGH") {
                "Declared library implementing a legacy/broken classical algorithm. Confirm whether it is used for security purposes or non-security tasks (such as checksums).".to_string()
            } else {
                "General-purpose cryptographic library declared in a manifest. Inspect application code to confirm which algorithms are invoked at runtime.".to_string()
            }
        }
        CbomAssetKind::Algorithm => {
            if f.state == AssetState::Discovered {
                "Static source-code match (regex-based, LOW confidence). Verify whether this code runs in production security paths rather than tests or non-security utilities.".to_string()
            } else if f.risk_level.contains("CRITICAL") {
                "Confirmed broken classical algorithm in active configuration. Remediate immediately.".to_string()
            } else {
                "Classical public-key or symmetric algorithm detected in configuration. Review against NIST IR 8547 deprecation timelines.".to_string()
            }
        }
        CbomAssetKind::ScanError => unreachable!(),
    }
}

fn render_subject_and_target(f: &CryptoFinding, locations: &[String], obs_count: usize) -> String {
    let mut lines: Vec<String> = Vec::new();

    if let Some(ref subject) = f.cert_subject {
        lines.push(format!(
            "<div><strong>Subject:</strong> <span class=\"mono\">{}</span></div>",
            escape_html(subject)
        ));
    }
    if let Some(ref issuer) = f.cert_issuer {
        lines.push(format!(
            "<div class=\"sub-line\"><strong>Issued by:</strong> <span class=\"mono\">{}</span></div>",
            escape_html(issuer)
        ));
    }

    let mut endpoints: Vec<String> = Vec::new();
    let mut peers: Vec<String> = Vec::new();
    for loc in locations {
        if let Some(ep) = extract_tls_endpoint(loc) {
            let ep_s = ep.to_string();
            if !endpoints.contains(&ep_s) {
                endpoints.push(ep_s);
            }
            if let Some(ip) = extract_tls_peer_ip(loc) {
                let ip_s = ip.to_string();
                if !peers.contains(&ip_s) {
                    peers.push(ip_s);
                }
            }
        } else if !endpoints.contains(loc) {
            endpoints.push(loc.clone());
        }
    }

    if !endpoints.is_empty() {
        let label = if locations.iter().any(|l| l.starts_with("tls://")) {
            "Endpoint(s)"
        } else {
            "Location(s)"
        };
        let preview = if endpoints.len() <= 3 {
            endpoints.join(", ")
        } else {
            format!(
                "{} (+{} more)",
                endpoints[..2].join(", "),
                endpoints.len() - 2
            )
        };
        lines.push(format!(
            "<div class=\"sub-line\"><strong>{}:</strong> <span class=\"mono\">{}</span></div>",
            label,
            escape_html(&preview)
        ));
    }

    if !peers.is_empty() {
        lines.push(format!(
            "<div class=\"sub-line\"><strong>Observed across:</strong> {} peer IP(s) ({} observation(s))</div>",
            peers.len(),
            obs_count
        ));
    } else if obs_count > 1 {
        lines.push(format!(
            "<div class=\"sub-line\"><strong>Occurrences:</strong> {} observation(s)</div>",
            obs_count
        ));
    }

    lines.push(format!(
        "<div class=\"sub-line\"><strong>Role:</strong> {}</div>",
        escape_html(&f.asset_type)
    ));

    lines.join("")
}

fn render_crypto_metadata(f: &CryptoFinding) -> String {
    let mut lines: Vec<String> = Vec::new();

    let display_algo = match &f.package_version {
        Some(v) => format!("{} ({})", f.algorithm, v),
        None => f.algorithm.clone(),
    };
    lines.push(format!(
        "<div><strong>{}</strong></div>",
        escape_html(&display_algo)
    ));

    if let Some(ref sig) = f.signature_algorithm {
        lines.push(format!(
            "<div class=\"sub-line\"><strong>CA Signature:</strong> <span class=\"mono\">{}</span></div>",
            escape_html(sig)
        ));
    }
    if let Some(ref exp) = f.cert_not_after {
        lines.push(format!(
            "<div class=\"sub-line\"><strong>Expires:</strong> <span class=\"mono\">{}</span></div>",
            escape_html(exp)
        ));
    }
    if let Some(ref fp) = f.cert_fingerprint_sha256 {
        let short_fp = &fp[..fp.len().min(16)];
        lines.push(format!(
            "<div class=\"sub-line\"><strong>SHA-256:</strong> <span class=\"mono\">{}...</span></div>",
            escape_html(short_fp)
        ));
    }
    if f.cbom_kind == CbomAssetKind::Algorithm || f.cbom_kind == CbomAssetKind::Library {
        lines.push(format!(
            "<div class=\"sub-line mono\">{}</div>",
            escape_html(&f.details)
        ));
    }

    lines.join("")
}

fn risk_badge_class(risk_level: &str) -> &'static str {
    if risk_level.contains("CRITICAL") {
        "badge-critical"
    } else if risk_level.contains("HIGH") {
        "badge-high"
    } else if risk_level.contains("Hybrid PQC") || risk_level.starts_with("PQC-READY") {
        "badge-pqc"
    } else if risk_level.contains("INCONCLUSIVE") {
        "badge-inconclusive"
    } else {
        "badge-info"
    }
}

/// Generates a self-contained, print-to-PDF ready HTML report with plain-English explanations,
/// colour/urgency legend, and transparent inventory metrics.
pub fn write_html_report(
    findings: &[CryptoFinding],
    target_path: &Path,
    files_scanned: usize,
    output_path: &Path,
) -> Result<(), String> {
    let mut unique_confirmed_ids = HashSet::new();
    let mut unique_confirmed_classical_pk_ids = HashSet::new();
    let mut unique_confirmed_cert_or_key_ids = HashSet::new();
    let mut unique_pqc_tls_ids = HashSet::new();
    let mut unique_classical_tls_ids = HashSet::new();
    let mut probed_tls_endpoints: Vec<String> = Vec::new();
    let mut probed_tls_ips: HashSet<String> = HashSet::new();

    let mut pqc_tls_handshakes = 0usize;
    let mut potential_review = 0usize;
    let mut inconclusive_count = 0usize;
    let mut confirmed_critical = 0usize;
    let mut potential_critical = 0usize;
    let mut info_dep_count = 0usize;

    let mut grouped_assets: Vec<GroupedAsset<'_>> = Vec::new();
    let mut group_index: HashMap<&str, usize> = HashMap::new();

    for f in findings {
        if let Some(ep) = extract_tls_endpoint(&f.file_path) {
            let ep_s = ep.to_string();
            if !probed_tls_endpoints.contains(&ep_s) {
                probed_tls_endpoints.push(ep_s);
            }
        }
        if let Some(ip) = extract_tls_peer_ip(&f.file_path) {
            probed_tls_ips.insert(ip.to_string());
        }

        if let Some(&idx) = group_index.get(f.asset_id.as_str()) {
            let entry = &mut grouped_assets[idx];
            entry.observation_count += 1;
            if !entry.locations.contains(&f.file_path) {
                entry.locations.push(f.file_path.clone());
            }
            if state_rank(f.state) > state_rank(entry.best_state) {
                entry.best_state = f.state;
            }
            if confidence_rank(f.confidence) > confidence_rank(entry.best_confidence) {
                entry.best_confidence = f.confidence;
            }
        } else {
            let idx = grouped_assets.len();
            group_index.insert(f.asset_id.as_str(), idx);
            grouped_assets.push(GroupedAsset {
                representative: f,
                best_state: f.state,
                best_confidence: f.confidence,
                locations: vec![f.file_path.clone()],
                observation_count: 1,
            });
        }

        if f.state == AssetState::Inconclusive || f.cbom_kind == CbomAssetKind::ScanError {
            inconclusive_count += 1;
            continue;
        }

        let is_confirmed = matches!(f.state, AssetState::Observed | AssetState::Configured);

        if is_confirmed && !f.risk_level.starts_with("INFO") {
            unique_confirmed_ids.insert(f.asset_id.as_str());
        } else {
            potential_review += 1;
        }

        if f.cbom_kind == CbomAssetKind::Library && f.risk_level.starts_with("INFO") {
            info_dep_count += 1;
        }

        if f.risk_level.contains("CRITICAL") {
            if is_confirmed {
                confirmed_critical += 1;
            } else {
                potential_critical += 1;
            }
        }

        if f.cbom_kind == CbomAssetKind::Protocol && f.protocol_type.as_deref() == Some("tls") {
            if f.risk_level.contains("Hybrid PQC") {
                unique_pqc_tls_ids.insert(f.asset_id.as_str());
                pqc_tls_handshakes += 1;
            } else if is_confirmed {
                unique_classical_tls_ids.insert(f.asset_id.as_str());
            }
        }

        let is_classical_pk = f.nist_quantum_level == Some(0)
            && matches!(
                f.primitive.as_deref(),
                Some("signature") | Some("key-agree") | Some("pke")
            );
        if is_confirmed && is_classical_pk {
            unique_confirmed_classical_pk_ids.insert(f.asset_id.as_str());
            if matches!(
                f.cbom_kind,
                CbomAssetKind::Certificate | CbomAssetKind::RelatedCryptoMaterial
            ) {
                unique_confirmed_cert_or_key_ids.insert(f.asset_id.as_str());
            }
        }
    }

    let confirmed_assets = unique_confirmed_ids.len();
    let classical_pk_exposure = unique_confirmed_classical_pk_ids.len();
    let pqc_enabled_endpoints = unique_pqc_tls_ids.len();
    let classical_tls_endpoints = unique_classical_tls_ids.len();
    let classical_cert_or_key_assets = unique_confirmed_cert_or_key_ids.len();

    let (status_color, status_title, status_sub, exec_summary) = if confirmed_critical > 0 {
        (
            "#dc2626",
            "Action Required",
            "Confirmed broken classical crypto detected",
            format!(
                "This assessment identified {} confirmed critical classical weakness(es) (such as legacy SSL/TLS &lt; 1.2, weak ciphers, or &lt; 2048-bit RSA). These present classical security risks today and should be remediated before post-quantum migration.",
                confirmed_critical
            ),
        )
    } else if classical_pk_exposure > 0 && pqc_enabled_endpoints > 0 && classical_tls_endpoints == 0
    {
        (
            "#d97706",
            "Partial PQC Adoption",
            "Hybrid PQC KEX active; classical PKI remains",
            format!(
                "All {} live TLS handshake(s) across {} unique endpoint(s) successfully negotiated hybrid post-quantum key exchange (<code>X25519MLKEM768</code>), protecting session confidentiality against Harvest-Now-Decrypt-Later threats. However, {} unique certificate/key asset(s) still authenticate using classical ECC/RSA — this is industry-normal today (not an immediate vulnerability) and represents a medium-term migration item as CAs adopt NIST FIPS 204/205.",
                pqc_tls_handshakes, pqc_enabled_endpoints, classical_cert_or_key_assets
            ),
        )
    } else if classical_pk_exposure > 0 {
        (
            "#d97706",
            "Migration Planning",
            "Confirmed classical public-key exposure",
            format!(
                "This scan confirmed {} unique classical public-key asset(s) (RSA/ECC/DH) within scope and no confirmed broken classical algorithms. These systems remain secure against classical attacks today, but should be scheduled for TLS 1.3 hybrid key exchange and post-quantum certificate readiness under NIST IR 8547.",
                classical_pk_exposure
            ),
        )
    } else if potential_critical > 0 {
        (
            "#d97706",
            "Verification Required",
            "Unverified critical code or dependency signals",
            format!(
                "No confirmed runtime or configuration weaknesses were observed, but {} static source-code or dependency reference(s) matched legacy/broken algorithms. Manually verify whether these references run in active security paths.",
                potential_critical
            ),
        )
    } else if inconclusive_count > 0 {
        (
            "#64748b",
            "Incomplete Coverage",
            "Inconclusive items need re-test",
            format!(
                "{} target(s) or file(s) could not be read, resolved, or validated during this run. Re-run with network access or a custom CA bundle (<code>--ca-bundle</code>) before treating this inventory as complete.",
                inconclusive_count
            ),
        )
    } else if pqc_enabled_endpoints > 0 {
        (
            "#16a34a",
            "Hybrid PQC Observed",
            "No classical exposure in scanned scope",
            format!(
                "Hybrid post-quantum key exchange (<code>X25519MLKEM768</code>) was observed across {} handshake(s) with no classical public-key exposure or broken cryptography detected in the scanned scope.",
                pqc_tls_handshakes
            ),
        )
    } else {
        (
            "#16a34a",
            "No Exposure Found",
            "Within scanned scope",
            "No cryptographic assets, classical exposures, or scan errors were detected within the scanned scope.".to_string(),
        )
    };

    let pqc_card_sub = if pqc_tls_handshakes > 0 {
        format!("{} handshake(s) observed", pqc_tls_handshakes)
    } else {
        "ML-KEM KEX observed".to_string()
    };

    let review_card_sub = if potential_critical > 0 {
        format!("Includes {} unverified critical", potential_critical)
    } else {
        "Code refs &amp; libraries".to_string()
    };

    let tls_targets_line = if probed_tls_endpoints.is_empty() {
        String::new()
    } else {
        format!(
            "<br><strong>Live TLS Endpoints Probed ({}):</strong> <span class=\"mono\">{}</span> ({} unique IP(s) tested)",
            probed_tls_endpoints.len(),
            escape_html(&probed_tls_endpoints.join(", ")),
            probed_tls_ips.len()
        )
    };

    // Build context-aware recommendations driven strictly by actual scan observations
    let mut rec_items: Vec<String> = Vec::new();
    if confirmed_critical > 0 {
        rec_items.push(format!(
            "<li><strong>Immediate (Confirmed Broken Classical):</strong> Remediate the {} confirmed <code>CRITICAL</code> finding(s) (legacy SSL/TLS &lt; 1.2, weak ciphers, or &lt; 2048-bit RSA).</li>",
            confirmed_critical
        ));
    }
    if potential_critical > 0 {
        rec_items.push(format!(
            "<li><strong>Triage (Unverified Code / Dependency Signals):</strong> Manually review {} <code>Discovered</code> critical reference(s) to confirm whether they represent active cryptographic execution or non-security/test code.</li>",
            potential_critical
        ));
    }
    if classical_tls_endpoints > 0 && pqc_tls_handshakes > 0 {
        rec_items.push(format!(
            "<li><strong>Short-Term (Complete Hybrid TLS Rollout):</strong> Hybrid <code>X25519MLKEM768</code> was observed on {} endpoint(s) ({} handshake(s)), while {} endpoint(s) still negotiated classical key exchange. Align remaining backends to TLS 1.3 + hybrid ML-KEM.</li>",
            pqc_enabled_endpoints, pqc_tls_handshakes, classical_tls_endpoints
        ));
    } else if classical_tls_endpoints > 0 {
        rec_items.push(format!(
            "<li><strong>Short-Term (Key Exchange):</strong> Enable TLS 1.3 with hybrid <code>X25519MLKEM768</code> (FIPS 203 / RFC 10024) across the {} classical TLS endpoint(s) observed.</li>",
            classical_tls_endpoints
        ));
    } else if pqc_tls_handshakes > 0 {
        rec_items.push(format!(
            "<li><strong>Key Exchange (Verified):</strong> Hybrid post-quantum key exchange (<code>X25519MLKEM768</code>) was negotiated across all {} observed TLS connection(s) ({} unique endpoint(s)). Maintain parity when provisioning new edges or load balancers.</li>",
            pqc_tls_handshakes, pqc_enabled_endpoints
        ));
    }
    if classical_cert_or_key_assets > 0 {
        rec_items.push(format!(
            "<li><strong>Medium-Term (Signatures &amp; Trust Chains):</strong> {} unique confirmed classical certificate/key asset(s) rely on RSA/ECDSA/Ed25519. Plan crypto-agility and upstream CA readiness for <code>ML-DSA</code> (FIPS 204) or <code>SLH-DSA</code> (FIPS 205).</li>",
            classical_cert_or_key_assets
        ));
    }
    if inconclusive_count > 0 {
        rec_items.push(format!(
            "<li><strong>Coverage Gap:</strong> Re-test the {} <code>INCONCLUSIVE</code> item(s) (unreachable peers, unreadable files, or private CAs via <code>--ca-bundle</code>) before treating this inventory as complete.</li>",
            inconclusive_count
        ));
    }
    if info_dep_count > 0 {
        rec_items.push(format!(
            "<li><strong>Dependency Inspection:</strong> Audit actual algorithm invocations across the {} discovered crypto-capable library reference(s).</li>",
            info_dep_count
        ));
    }
    if rec_items.is_empty() {
        rec_items.push(
            "<li><strong>Baseline Clean:</strong> No cryptographic migration actions were triggered within the scanned scope. Re-scan when certificates, dependencies, or TLS configurations change.</li>"
                .to_string(),
        );
    }
    let recommendations_html = rec_items.join("\n      ");

    // 1. Primary Deduplicated Asset Table (human-readable, with explicit urgency sub-label per row)
    let mut grouped_rows_html = String::new();
    if grouped_assets.is_empty() {
        grouped_rows_html.push_str(
            r#"<tr><td colspan="5" style="text-align:center; padding:24px; color:#16a34a; font-weight:600;">No cryptographic assets or scan issues detected within the scanned scope.</td></tr>"#,
        );
    } else {
        for g in &grouped_assets {
            let f = g.representative;
            let badge_class = risk_badge_class(&f.risk_level);
            let urgency = urgency_label(f, g.best_state);
            let conf_class = match g.best_confidence {
                Confidence::High => "conf-high",
                Confidence::Medium => "conf-medium",
                Confidence::Low => "conf-low",
            };
            let state_class = match g.best_state {
                AssetState::Observed => "state-observed",
                AssetState::Configured => "state-configured",
                AssetState::Discovered => "state-discovered",
                AssetState::Inconclusive => "state-inconclusive",
            };

            let target_html = render_subject_and_target(f, &g.locations, g.observation_count);
            let crypto_html = render_crypto_metadata(f);
            let meaning = explain_asset_plain_english(f);

            grouped_rows_html.push_str(&format!(
                r#"<tr>
                    <td>
                      <span class="badge {}">{}</span>
                      <div class="urgency-tag">{}</div>
                    </td>
                    <td>
                      <div class="pill-stack">
                        <span class="pill {}">{}</span>
                        <span class="pill {}">Conf: {}</span>
                      </div>
                    </td>
                    <td>{}</td>
                    <td>{}</td>
                    <td class="meaning">{}</td>
                </tr>"#,
                badge_class,
                escape_html(&f.risk_level),
                escape_html(urgency),
                state_class,
                g.best_state.as_str(),
                conf_class,
                g.best_confidence.as_str(),
                target_html,
                crypto_html,
                escape_html(&meaning),
            ));
        }
    }

    // 2. Full Raw Per-Occurrence Technical Log (for audit drill-down across every IP/file)
    let mut raw_rows_html = String::new();
    if findings.is_empty() {
        raw_rows_html.push_str(
            r#"<tr><td colspan="6" style="text-align:center; padding:20px; color:#64748b;">No individual observations recorded.</td></tr>"#,
        );
    } else {
        for f in findings {
            let badge_class = risk_badge_class(&f.risk_level);
            let conf_class = match f.confidence {
                Confidence::High => "conf-high",
                Confidence::Medium => "conf-medium",
                Confidence::Low => "conf-low",
            };
            let state_class = match f.state {
                AssetState::Observed => "state-observed",
                AssetState::Configured => "state-configured",
                AssetState::Discovered => "state-discovered",
                AssetState::Inconclusive => "state-inconclusive",
            };
            let display_algo = match &f.package_version {
                Some(v) => format!("{} ({})", f.algorithm, v),
                None => f.algorithm.clone(),
            };

            raw_rows_html.push_str(&format!(
                r#"<tr>
                    <td><span class="badge {}">{}</span></td>
                    <td>
                      <div class="pill-stack">
                        <span class="pill {}">{}</span>
                        <span class="pill {}">Conf: {}</span>
                      </div>
                    </td>
                    <td><strong>{}</strong></td>
                    <td>{}</td>
                    <td class="mono">{}</td>
                    <td class="mono">{}</td>
                </tr>"#,
                badge_class,
                escape_html(&f.risk_level),
                state_class,
                f.state.as_str(),
                conf_class,
                f.confidence.as_str(),
                escape_html(&display_algo),
                escape_html(&f.asset_type),
                escape_html(&f.file_path),
                escape_html(&f.details),
            ));
        }
    }

    let timestamp = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Cryptographic Asset &amp; PQC Readiness Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1e293b; background: #f8fafc; margin: 0; padding: 32px; }}
  .container {{ max-width: 1220px; margin: 0 auto; background: #ffffff; padding: 40px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 24px; }}
  .header h1 {{ margin: 0 0 8px 0; font-size: 25px; color: #0f172a; }}
  .meta {{ font-size: 13px; color: #475569; line-height: 1.65; }}
  .status-box {{ text-align: right; padding: 14px 20px; border-radius: 10px; border: 2px solid {status_color}; min-width: 235px; background: #ffffff; }}
  .status-title {{ font-size: 18px; font-weight: 800; color: {status_color}; line-height: 1.2; }}
  .status-sub {{ font-size: 12px; font-weight: 600; color: #475569; margin-top: 4px; }}
  .exec-box {{ background: #f8fafc; border-left: 4px solid {status_color}; border-radius: 6px; padding: 16px 20px; margin-bottom: 24px; font-size: 14px; line-height: 1.65; color: #1e293b; }}
  .exec-box strong {{ color: #0f172a; }}
  .cards {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }}
  .card-title {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 700; letter-spacing: 0.3px; }}
  .card-val {{ font-size: 26px; font-weight: 800; margin-top: 6px; color: #0f172a; }}
  .card-sub {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  .legend-box {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; margin-bottom: 28px; break-inside: avoid; }}
  .legend-title {{ font-size: 13px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.4px; color: #0f172a; margin: 0 0 12px 0; }}
  .legend-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; }}
  .legend-item {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px; font-size: 11.5px; line-height: 1.45; color: #475569; }}
  .legend-urgency {{ font-weight: 700; color: #0f172a; margin: 6px 0 3px 0; font-size: 11.5px; }}
  .legend-pills {{ display: flex; flex-wrap: wrap; gap: 14px; margin-top: 14px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #475569; align-items: center; }}
  .legend-pill-group {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }}
  h2 {{ font-size: 18px; color: #0f172a; margin: 30px 0 10px 0; }}
  .section-intro {{ font-size: 13px; color: #64748b; margin: 0 0 14px 0; line-height: 1.5; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; background: #f1f5f9; padding: 10px 12px; border-bottom: 2px solid #cbd5e1; color: #334155; }}
  td {{ padding: 11px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  .sub-line {{ font-size: 12px; color: #475569; margin-top: 4px; line-height: 1.45; }}
  .urgency-tag {{ font-size: 11px; font-weight: 700; color: #475569; margin-top: 6px; }}
  .meaning {{ font-size: 12.5px; color: #334155; line-height: 1.55; max-width: 310px; }}
  .mono {{ font-family: Consolas, Menlo, monospace; font-size: 11.5px; color: #334155; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; white-space: normal; line-height: 1.35; }}
  .badge-critical {{ background: #fee2e2; color: #b91c1c; }}
  .badge-high {{ background: #ffedd5; color: #c2410c; }}
  .badge-pqc {{ background: #dcfce7; color: #15803d; }}
  .badge-inconclusive {{ background: #fef3c7; color: #92400e; }}
  .badge-info {{ background: #e0f2fe; color: #0369a1; }}
  .pill-stack {{ display: flex; flex-direction: column; gap: 4px; align-items: flex-start; }}
  .pill {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; white-space: nowrap; }}
  .conf-high {{ background: #dcfce7; color: #166534; }}
  .conf-medium {{ background: #fef3c7; color: #92400e; }}
  .conf-low {{ background: #f1f5f9; color: #475569; }}
  .state-observed {{ background: #dbeafe; color: #1e40af; }}
  .state-configured {{ background: #ede9fe; color: #5b21b6; }}
  .state-discovered {{ background: #f1f5f9; color: #334155; }}
  .state-inconclusive {{ background: #fef3c7; color: #92400e; }}
  .checklist {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 18px 24px; font-size: 14px; line-height: 1.7; }}
  .glossary-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; margin-top: 12px; }}
  .glossary-card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; font-size: 12.5px; line-height: 1.6; break-inside: avoid; }}
  .glossary-card h3 {{ margin: 0 0 8px 0; font-size: 14px; color: #0f172a; }}
  .glossary-card ul {{ margin: 0; padding-left: 18px; }}
  .glossary-card li {{ margin-bottom: 5px; }}
  details.raw-log {{ margin-top: 26px; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 18px; background: #f8fafc; }}
  details.raw-log summary {{ cursor: pointer; font-weight: 700; font-size: 14px; color: #0f172a; }}
  details.raw-log table {{ margin-top: 14px; background: #ffffff; }}
  .footer {{ margin-top: 32px; font-size: 12px; color: #94a3b8; text-align: center; }}
  @media print {{
    body {{ background: #ffffff; padding: 0; }}
    .container {{ box-shadow: none; padding: 0; max-width: 100%; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>Cryptographic Asset &amp; PQC Readiness Report</h1>
      <div class="meta">
        <strong>Scan Scope:</strong> {target}{tls_targets_line}<br>
        <strong>Generated:</strong> {timestamp} &nbsp;|&nbsp; <strong>Files Checked:</strong> {files_scanned} &nbsp;|&nbsp; <strong>Unique Assets:</strong> {unique_asset_count} &nbsp;|&nbsp; <strong>Total Observations:</strong> {total_findings}<br>
        <strong>Standards Referenced:</strong> NIST IR 8547, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), RFC 10024 &amp; CycloneDX 1.6 CBOM
      </div>
    </div>
    <div class="status-box">
      <div class="status-title">{status_title}</div>
      <div class="status-sub">{status_sub}</div>
    </div>
  </div>

  <div class="exec-box">
    <strong>Executive Summary:</strong> {exec_summary}
  </div>

  <div class="cards">
    <div class="card">
      <div class="card-title">Unique Confirmed</div>
      <div class="card-val">{confirmed_assets}</div>
      <div class="card-sub">Observed / configured assets</div>
    </div>
    <div class="card">
      <div class="card-title">Classical Public-Key</div>
      <div class="card-val" style="color:#ea580c;">{classical_pk_exposure}</div>
      <div class="card-sub">Confirmed RSA / ECC / DH</div>
    </div>
    <div class="card">
      <div class="card-title">Hybrid PQC TLS</div>
      <div class="card-val" style="color:#16a34a;">{pqc_enabled_endpoints}</div>
      <div class="card-sub">{pqc_card_sub}</div>
    </div>
    <div class="card">
      <div class="card-title">Potential / Review</div>
      <div class="card-val" style="color:#0284c7;">{potential_review}</div>
      <div class="card-sub">{review_card_sub}</div>
    </div>
    <div class="card">
      <div class="card-title">Inconclusive Items</div>
      <div class="card-val" style="color:#b45309;">{inconclusive_count}</div>
      <div class="card-sub">Scan / probe failures</div>
    </div>
  </div>

  <div class="legend-box">
    <div class="legend-title">Colour Code, Readiness &amp; Urgency Guide</div>
    <div class="legend-grid">
      <div class="legend-item">
        <span class="badge badge-critical">CRITICAL (Red)</span>
        <div class="legend-urgency">Urgency: Immediate Fix</div>
        Broken classical crypto (MD5, SHA-1, RC4, DES, SSL/TLS &lt; 1.2, RSA &lt; 2048-bit) or abandoned vulnerable libraries. Insecure today.
      </div>
      <div class="legend-item">
        <span class="badge badge-high">HIGH (Orange)</span>
        <div class="legend-urgency">Urgency: Planned Migration</div>
        Quantum-vulnerable classical public-key crypto (RSA &ge; 2048, ECC, Ed25519, classical TLS KEX). Secure today; plan NIST PQC transition.
      </div>
      <div class="legend-item">
        <span class="badge badge-pqc">PQC-READY / OBSERVED (Green)</span>
        <div class="legend-urgency">Readiness: PQC Active</div>
        NIST-aligned post-quantum or hybrid PQC protection verified (e.g., X25519MLKEM768, ML-DSA, SLH-DSA). No immediate migration needed.
      </div>
      <div class="legend-item">
        <span class="badge badge-inconclusive">INCONCLUSIVE (Amber)</span>
        <div class="legend-urgency">Urgency: Re-Test Target</div>
        File parse, DNS lookup, TCP probe, or CA validation failed. Coverage is incomplete until re-tested.
      </div>
      <div class="legend-item">
        <span class="badge badge-info">INFO (Blue)</span>
        <div class="legend-urgency">Urgency: Manual Inspection</div>
        Crypto-capable library or encrypted key container. Audit actual runtime usage before classifying risk.
      </div>
    </div>
    <div class="legend-pills">
      <div class="legend-pill-group">
        <strong>Evidence State:</strong>
        <span class="pill state-observed">Observed</span> Live network handshake
        <span class="pill state-configured">Configured</span> Active cert / key / config file
        <span class="pill state-discovered">Discovered</span> Static code or manifest ref
        <span class="pill state-inconclusive">Inconclusive</span> Could not verify
      </div>
      <div class="legend-pill-group">
        <strong>Detection Confidence:</strong>
        <span class="pill conf-high">Conf: HIGH</span> Cryptographic / protocol parse
        <span class="pill conf-medium">Conf: MEDIUM</span> Manifest / config parser
        <span class="pill conf-low">Conf: LOW</span> Static regex or encrypted key
      </div>
    </div>
  </div>

  <h2>1. Deduplicated Cryptographic Asset Inventory</h2>
  <p class="section-intro">Identical assets observed across multiple server IPs or files are grouped into a single row below so you can see each asset's urgency level, what it protects, who issued it, and what it means for post-quantum readiness.</p>
  <table>
    <thead>
      <tr>
        <th style="width:18%;">Assessment &amp; Urgency</th>
        <th style="width:11%;">Evidence</th>
        <th style="width:25%;">Target, Subject &amp; Role</th>
        <th style="width:23%;">Cryptographic Details</th>
        <th style="width:23%;">What This Means</th>
      </tr>
    </thead>
    <tbody>
      {grouped_rows_html}
    </tbody>
  </table>

  <h2>2. Tailored NIST PQC Migration Recommendations</h2>
  <div class="checklist">
    <ul>
      {recommendations_html}
    </ul>
  </div>

  <h2>3. How to Read This Report &amp; Key Terms</h2>
  <div class="glossary-grid">
    <div class="glossary-card">
      <h3>Key Exchange vs. Certificate Identity</h3>
      <ul>
        <li><strong>TLS Key Exchange (e.g., <code>X25519MLKEM768</code>):</strong> Establishes the session encryption key protecting traffic confidentiality. Hybrid PQC (NIST FIPS 203) defends against <em>Harvest Now, Decrypt Later</em> attacks today.</li>
        <li><strong>Certificate Authentication (ECC / RSA &rarr; ML-DSA / SLH-DSA):</strong> Proves a server's identity during the handshake. Classical certificates remain standard across the public web today and are a planned medium-term migration under FIPS 204/205.</li>
      </ul>
    </div>
    <div class="glossary-card">
      <h3>Certificate Roles &amp; Subject Fields</h3>
      <ul>
        <li><strong>Leaf Certificate:</strong> The server's own certificate issued directly to the domain (e.g., <code>CN=example.com</code>).</li>
        <li><strong>Certificate Chain (#1, #2, #3):</strong> Intermediate and Root Certificate Authorities (CAs) that vouch for the leaf certificate.</li>
        <li><strong>Subject / Issuer:</strong> Distinguished Name fields identifying the owner and signer (<code>CN</code> = Common Name, <code>O</code> = Organization, <code>C</code> = Country).</li>
      </ul>
    </div>
    <div class="glossary-card">
      <h3>Technical Identifiers</h3>
      <ul>
        <li><strong>OID (Object Identifier):</strong> Standardized numeric ID (e.g., <code>1.2.840.10045.2.1</code> for ECC) uniquely naming a cryptographic algorithm in X.509/ASN.1.</li>
        <li><strong>CA Signature:</strong> The algorithm the Certificate Authority used to sign a certificate (distinct from the certificate's own public key).</li>
        <li><strong>SHA-256 Fingerprint:</strong> Unique cryptographic hash identifying an exact certificate instance across load-balanced IPs.</li>
      </ul>
    </div>
    <div class="glossary-card">
      <h3>Evidence States, Confidence &amp; Limitations</h3>
      <ul>
        <li><strong>Observed / Configured:</strong> Directly verified over a live TLS handshake or parsed from an active certificate, key, or config file.</li>
        <li><strong>Discovered / Inconclusive:</strong> Static code or dependency reference requiring manual review (<code>Discovered</code>), or a target/file that failed to read or verify (<code>Inconclusive</code>).</li>
        <li><strong>TLS Probe Scope:</strong> Live probes report the group negotiated with this client (<code>aws-lc-rs</code>, preferring <code>X25519MLKEM768</code>) and do not enumerate every group a server may accept.</li>
      </ul>
    </div>
  </div>

  <details class="raw-log">
    <summary>4. Full Per-Occurrence Technical Evidence Log ({total_findings} individual observation(s) — click to expand)</summary>
    <table>
      <thead>
        <tr>
          <th>Assessment</th>
          <th>Evidence</th>
          <th>Algorithm / Asset</th>
          <th>Asset Type</th>
          <th>Location / Peer IP</th>
          <th>Sanitized Details</th>
        </tr>
      </thead>
      <tbody>
        {raw_rows_html}
      </tbody>
    </table>
  </details>

  <div class="footer">Generated offline by pqc-cbom-scanner (Apache-2.0) &bull; Exported alongside CycloneDX 1.6 CBOM &bull; Press Ctrl+P to Save as PDF</div>
</div>
</body>
</html>"#,
        status_color = status_color,
        status_title = status_title,
        status_sub = status_sub,
        exec_summary = exec_summary,
        target = escape_html(&target_path.display().to_string()),
        tls_targets_line = tls_targets_line,
        timestamp = timestamp,
        files_scanned = files_scanned,
        unique_asset_count = grouped_assets.len(),
        total_findings = findings.len(),
        confirmed_assets = confirmed_assets,
        classical_pk_exposure = classical_pk_exposure,
        pqc_enabled_endpoints = pqc_enabled_endpoints,
        pqc_card_sub = pqc_card_sub,
        potential_review = potential_review,
        review_card_sub = review_card_sub,
        inconclusive_count = inconclusive_count,
        grouped_rows_html = grouped_rows_html,
        recommendations_html = recommendations_html,
        raw_rows_html = raw_rows_html,
    );

    fs::write(output_path, html).map_err(|e| {
        format!(
            "Failed to write HTML report {}: {}",
            output_path.display(),
            e
        )
    })?;

    Ok(())
}
