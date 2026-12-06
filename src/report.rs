use crate::models::{AssetState, CbomAssetKind, Confidence, CryptoFinding};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::Utc;
use std::collections::HashSet;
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

fn build_logo_html(logo_path: Option<&Path>) -> String {
    let path = match logo_path {
        Some(p) => p,
        None => return String::new(),
    };

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "  [LOGO WARNING] Could not read logo file {}: {}",
                path.display(),
                e
            );
            return String::new();
        }
    };

    let mime_type = match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) => match ext.to_lowercase().as_str() {
            "svg" => "image/svg+xml",
            "jpg" | "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            _ => "image/png",
        },
        None => "image/png",
    };

    let encoded = STANDARD.encode(&bytes);
    format!(
        r#"<img src="data:{};base64,{}" alt="Company Logo" class="brand-logo" />"#,
        mime_type, encoded
    )
}

/// Generates a self-contained, print-to-PDF ready HTML executive report with transparent inventory metrics
pub fn write_html_report(
    findings: &[CryptoFinding],
    target_path: &Path,
    files_scanned: usize,
    output_path: &Path,
    company_name: Option<&str>,
    logo_path: Option<&Path>,
) -> Result<(), String> {
    let mut unique_confirmed_ids = HashSet::new();
    let mut unique_classical_pk_ids = HashSet::new();
    let mut unique_pqc_tls_ids = HashSet::new();
    let mut potential_review = 0usize;
    let mut inconclusive_count = 0usize;
    let mut broken_critical = 0usize;

    for f in findings {
        if f.state == AssetState::Inconclusive || f.cbom_kind == CbomAssetKind::ScanError {
            inconclusive_count += 1;
            continue;
        }

        if matches!(f.state, AssetState::Observed | AssetState::Configured)
            && !f.risk_level.starts_with("INFO")
        {
            unique_confirmed_ids.insert(f.asset_id.as_str());
        } else {
            potential_review += 1;
        }

        if f.risk_level.contains("CRITICAL") {
            broken_critical += 1;
        }

        if f.risk_level.contains("Hybrid PQC") && f.cbom_kind == CbomAssetKind::Protocol {
            unique_pqc_tls_ids.insert(f.asset_id.as_str());
        }

        let is_classical_pk = f.nist_quantum_level == Some(0)
            && matches!(
                f.primitive.as_deref(),
                Some("signature") | Some("key-agree") | Some("pke")
            );
        if is_classical_pk {
            unique_classical_pk_ids.insert(f.asset_id.as_str());
        }
    }

    let confirmed_assets = unique_confirmed_ids.len();
    let classical_pk_exposure = unique_classical_pk_ids.len();
    let pqc_enabled_endpoints = unique_pqc_tls_ids.len();

    let (status_color, status_title, status_sub) = if broken_critical > 0 {
        (
            "#dc2626",
            "Action Required",
            "Broken classical crypto detected",
        )
    } else if classical_pk_exposure > 0 {
        (
            "#d97706",
            "Migration Planning",
            "Classical public-key exposure found",
        )
    } else if inconclusive_count > 0 {
        (
            "#64748b",
            "Incomplete Coverage",
            "Inconclusive items need re-test",
        )
    } else {
        ("#16a34a", "No Exposure Found", "Within scanned scope")
    };

    let logo_html = build_logo_html(logo_path);

    let (brand_badge, footer_brand) = match company_name {
        Some(name) if !name.trim().is_empty() => {
            let safe_name = escape_html(name.trim());
            (
                format!(
                    r#"<div class="brand-badge">Prepared by {}</div>"#,
                    safe_name
                ),
                format!("Prepared by {}", safe_name),
            )
        }
        _ => (
            String::new(),
            "Generated offline by CiphAstra (pqc-cbom-scanner)".to_string(),
        ),
    };

    let mut rows_html = String::new();
    if findings.is_empty() {
        rows_html.push_str(
            r#"<tr><td colspan="6" style="text-align:center; padding:24px; color:#16a34a; font-weight:600;">No cryptographic assets or scan issues detected within the scanned scope.</td></tr>"#,
        );
    } else {
        for f in findings {
            let badge_class = if f.risk_level.contains("CRITICAL") {
                "badge-critical"
            } else if f.risk_level.contains("HIGH") {
                "badge-high"
            } else if f.risk_level.contains("Hybrid PQC") || f.risk_level.starts_with("PQC-READY") {
                "badge-pqc"
            } else if f.risk_level.contains("INCONCLUSIVE") {
                "badge-inconclusive"
            } else {
                "badge-info"
            };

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

            rows_html.push_str(&format!(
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
  .container {{ max-width: 1180px; margin: 0 auto; background: #ffffff; padding: 40px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 28px; }}
  .brand-logo {{ max-height: 48px; max-width: 220px; object-fit: contain; display: block; margin-bottom: 12px; }}
  .brand-badge {{ display: inline-block; background: #0f172a; color: #ffffff; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; text-transform: uppercase; padding: 4px 10px; border-radius: 4px; margin-bottom: 10px; }}
  .header h1 {{ margin: 0 0 6px 0; font-size: 25px; color: #0f172a; }}
  .meta {{ font-size: 13px; color: #64748b; line-height: 1.6; }}
  .status-box {{ text-align: right; padding: 14px 20px; border-radius: 10px; border: 2px solid {status_color}; min-width: 210px; }}
  .status-title {{ font-size: 18px; font-weight: 800; color: {status_color}; line-height: 1.2; }}
  .status-sub {{ font-size: 12px; font-weight: 600; color: #475569; margin-top: 4px; }}
  .cards {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 32px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }}
  .card-title {{ font-size: 11px; color: #64748b; text-transform: uppercase; font-weight: 700; letter-spacing: 0.3px; }}
  .card-val {{ font-size: 26px; font-weight: 800; margin-top: 6px; color: #0f172a; }}
  .card-sub {{ font-size: 11px; color: #64748b; margin-top: 2px; }}
  h2 {{ font-size: 18px; color: #0f172a; margin: 28px 0 12px 0; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; background: #f1f5f9; padding: 10px 12px; border-bottom: 2px solid #cbd5e1; color: #334155; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  .mono {{ font-family: Consolas, Menlo, monospace; font-size: 12px; color: #334155; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; white-space: nowrap; }}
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
      {logo_html}
      {brand_badge}
      <h1>Cryptographic Asset &amp; PQC Readiness Report</h1>
      <div class="meta">
        <strong>Target Scanned:</strong> {target}<br>
        <strong>Generated:</strong> {timestamp} &nbsp;|&nbsp; <strong>Files Checked:</strong> {files_scanned} &nbsp;|&nbsp; <strong>Total Findings:</strong> {total_findings}<br>
        <strong>References:</strong> NIST IR 8547, FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) &amp; CycloneDX 1.6
      </div>
    </div>
    <div class="status-box">
      <div class="status-title">{status_title}</div>
      <div class="status-sub">{status_sub}</div>
    </div>
  </div>

  <div class="cards">
    <div class="card">
      <div class="card-title">Unique Confirmed</div>
      <div class="card-val">{confirmed_assets}</div>
      <div class="card-sub">Deduplicated assets</div>
    </div>
    <div class="card">
      <div class="card-title">Classical Public-Key</div>
      <div class="card-val" style="color:#ea580c;">{classical_pk_exposure}</div>
      <div class="card-sub">Unique RSA / ECC / DH</div>
    </div>
    <div class="card">
      <div class="card-title">Hybrid PQC TLS</div>
      <div class="card-val" style="color:#16a34a;">{pqc_enabled_endpoints}</div>
      <div class="card-sub">ML-KEM KEX observed</div>
    </div>
    <div class="card">
      <div class="card-title">Potential / Review</div>
      <div class="card-val" style="color:#0284c7;">{potential_review}</div>
      <div class="card-sub">Code refs &amp; libraries</div>
    </div>
    <div class="card">
      <div class="card-title">Inconclusive Items</div>
      <div class="card-val" style="color:#b45309;">{inconclusive_count}</div>
      <div class="card-sub">Scan / probe failures</div>
    </div>
  </div>

  <h2>Cryptographic Asset Inventory &amp; Sanitized Evidence</h2>
  <table>
    <thead>
      <tr>
        <th>Assessment</th>
        <th>Evidence</th>
        <th>Algorithm / Asset</th>
        <th>Asset Type</th>
        <th>Location</th>
        <th>Sanitized Details</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>

  <h2>Recommended NIST PQC Migration Actions</h2>
  <div class="checklist">
    <ul>
      <li><strong>Immediate (Broken Classical):</strong> Replace confirmed <code>MD5</code>, <code>SHA-1</code>, weak RSA (&lt; 2048-bit), legacy TLS (&lt; 1.2), and unmaintained cryptographic libraries.</li>
      <li><strong>Short-Term (Key Exchange):</strong> Enable TLS 1.3 with hybrid <code>X25519MLKEM768</code> (FIPS 203 / RFC 10024) across all resolved server IPs.</li>
      <li><strong>Medium-Term (Signatures &amp; Chains):</strong> Plan migration of both leaf certificates and upstream CA chains from classical RSA/ECDSA/Ed25519 toward <code>ML-DSA</code> (FIPS 204) or <code>SLH-DSA</code> (FIPS 205).</li>
      <li><strong>Verification:</strong> Re-test any <code>INCONCLUSIVE</code> targets/files and manually inspect <code>INFO</code> crypto-capable libraries before treating the inventory as complete.</li>
    </ul>
  </div>

  <div class="footer">{footer_brand} &bull; Press Ctrl+P to Save as PDF</div>
</div>
</body>
</html>"#,
        status_color = status_color,
        status_title = status_title,
        status_sub = status_sub,
        logo_html = logo_html,
        brand_badge = brand_badge,
        target = escape_html(&target_path.display().to_string()),
        timestamp = timestamp,
        files_scanned = files_scanned,
        total_findings = findings.len(),
        confirmed_assets = confirmed_assets,
        classical_pk_exposure = classical_pk_exposure,
        pqc_enabled_endpoints = pqc_enabled_endpoints,
        potential_review = potential_review,
        inconclusive_count = inconclusive_count,
        rows_html = rows_html,
        footer_brand = footer_brand,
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
