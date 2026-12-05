use crate::cert_scanner::CryptoFinding;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use std::fs;
use std::path::Path;

/// Escapes special HTML characters so code snippets or company names don't break the HTML
fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Reads a local image file and returns a self-contained Base64 <img> tag
fn build_logo_html(logo_path: Option<&Path>) -> String {
    let path = match logo_path {
        Some(p) => p,
        None => return String::new(),
    };

    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("  [LOGO WARNING] Could not read logo file {}: {}", path.display(), e);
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

/// Generates a self-contained, print-to-PDF ready HTML executive report
pub fn write_html_report(
    findings: &[CryptoFinding],
    target_path: &Path,
    files_scanned: usize,
    output_path: &Path,
    company_name: Option<&str>,
    logo_path: Option<&Path>,
) -> Result<(), String> {
    let mut critical_count = 0;
    let mut high_count = 0;
    let mut other_count = 0;

    for f in findings {
        if f.risk_level.contains("CRITICAL") {
            critical_count += 1;
        } else if f.risk_level.contains("HIGH") {
            high_count += 1;
        } else {
            other_count += 1;
        }
    }

    // Simple readiness score: start at 100, deduct 20 per Critical and 10 per High
    let penalty = (critical_count * 20) + (high_count * 10);
    let score = 100usize.saturating_sub(penalty);

    let (score_color, score_label) = match score {
        80..=100 => ("#16a34a", "Good Posture"),
        50..=79 => ("#d97706", "Needs Remediation"),
        _ => ("#dc2626", "High Quantum Risk"),
    };

    // White-label branding logic
    let logo_html = build_logo_html(logo_path);

    let (brand_badge, footer_brand) = match company_name {
        Some(name) if !name.trim().is_empty() => {
            let safe_name = escape_html(name.trim());
            (
                format!(r#"<div class="brand-badge">Prepared by {}</div>"#, safe_name),
                format!("Prepared by {}", safe_name),
            )
        }
        _ => (
            String::new(),
            "Generated offline by pqc-cbom-scanner".to_string(),
        ),
    };

    // Build table rows for each finding
    let mut rows_html = String::new();
    if findings.is_empty() {
        rows_html.push_str(
            r#"<tr><td colspan="5" style="text-align:center; padding:24px; color:#16a34a; font-weight:600;">No quantum-vulnerable cryptographic assets detected.</td></tr>"#,
        );
    } else {
        for f in findings {
            let badge_class = if f.risk_level.contains("CRITICAL") {
                "badge-critical"
            } else if f.risk_level.contains("HIGH") {
                "badge-high"
            } else {
                "badge-info"
            };

            rows_html.push_str(&format!(
                r#"<tr>
                    <td><span class="badge {}">{}</span></td>
                    <td><strong>{}</strong></td>
                    <td>{}</td>
                    <td class="mono">{}</td>
                    <td class="mono">{}</td>
                </tr>"#,
                badge_class,
                escape_html(&f.risk_level),
                escape_html(&f.algorithm),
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
<title>PQC Readiness Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1e293b; background: #f8fafc; margin: 0; padding: 32px; }}
  .container {{ max-width: 1050px; margin: 0 auto; background: #ffffff; padding: 40px; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 28px; }}
  .brand-logo {{ max-height: 48px; max-width: 220px; object-fit: contain; display: block; margin-bottom: 12px; }}
  .brand-badge {{ display: inline-block; background: #0f172a; color: #ffffff; font-size: 11px; font-weight: 700; letter-spacing: 0.5px; text-transform: uppercase; padding: 4px 10px; border-radius: 4px; margin-bottom: 10px; }}
  .header h1 {{ margin: 0 0 6px 0; font-size: 26px; color: #0f172a; }}
  .meta {{ font-size: 13px; color: #64748b; line-height: 1.6; }}
  .score-box {{ text-align: center; padding: 14px 24px; border-radius: 10px; border: 2px solid {score_color}; min-width: 150px; }}
  .score-num {{ font-size: 36px; font-weight: 800; color: {score_color}; line-height: 1; }}
  .score-label {{ font-size: 12px; font-weight: 600; color: {score_color}; margin-top: 4px; text-transform: uppercase; }}
  .cards {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 32px; }}
  .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; }}
  .card-title {{ font-size: 12px; color: #64748b; text-transform: uppercase; font-weight: 600; }}
  .card-val {{ font-size: 28px; font-weight: 700; margin-top: 6px; color: #0f172a; }}
  h2 {{ font-size: 18px; color: #0f172a; margin: 28px 0 12px 0; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; background: #f1f5f9; padding: 10px 12px; border-bottom: 2px solid #cbd5e1; color: #334155; }}
  td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  .mono {{ font-family: Consolas, Menlo, monospace; font-size: 12px; color: #334155; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; white-space: nowrap; }}
  .badge-critical {{ background: #fee2e2; color: #b91c1c; }}
  .badge-high {{ background: #ffedd5; color: #c2410c; }}
  .badge-info {{ background: #e0f2fe; color: #0369a1; }}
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
      <h1>Post-Quantum Cryptography (PQC) Readiness Report</h1>
      <div class="meta">
        <strong>Target Scanned:</strong> {target}<br>
        <strong>Generated:</strong> {timestamp} &nbsp;|&nbsp; <strong>Files Checked:</strong> {files_scanned}<br>
        <strong>Standard:</strong> NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) &amp; CycloneDX 1.6
      </div>
    </div>
    <div class="score-box">
      <div class="score-num">{score}/100</div>
      <div class="score-label">{score_label}</div>
    </div>
  </div>

  <div class="cards">
    <div class="card"><div class="card-title">Total Findings</div><div class="card-val">{total}</div></div>
    <div class="card"><div class="card-title">Critical (Broken)</div><div class="card-val" style="color:#dc2626;">{critical_count}</div></div>
    <div class="card"><div class="card-title">High (Quantum-Vuln)</div><div class="card-val" style="color:#ea580c;">{high_count}</div></div>
    <div class="card"><div class="card-title">Info / Review</div><div class="card-val" style="color:#0284c7;">{other_count}</div></div>
  </div>

  <h2>Cryptographic Asset Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Risk Level</th>
        <th>Algorithm</th>
        <th>Asset Type</th>
        <th>Location</th>
        <th>Details</th>
      </tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>

  <h2>Recommended NIST PQC Migration Actions</h2>
  <div class="checklist">
    <ul>
      <li><strong>Immediate (Critical):</strong> Replace all <code>MD5</code> and <code>SHA-1</code> hashes with <code>SHA-256</code> or <code>SHA-384</code>.</li>
      <li><strong>Short-Term (Key Exchange):</strong> Upgrade external TLS endpoints and APIs from classical RSA/ECDH to hybrid <code>X25519MLKEM768</code> (FIPS 203).</li>
      <li><strong>Medium-Term (Signatures):</strong> Plan migration of RSA/ECDSA certificates and JWT signing keys to <code>ML-DSA</code> (FIPS 204) or <code>SLH-DSA</code> (FIPS 205).</li>
    </ul>
  </div>

  <div class="footer">{footer_brand} &bull; Press Ctrl+P to Save as PDF</div>
</div>
</body>
</html>"#,
        score_color = score_color,
        logo_html = logo_html,
        brand_badge = brand_badge,
        target = escape_html(&target_path.display().to_string()),
        timestamp = timestamp,
        files_scanned = files_scanned,
        score = score,
        score_label = score_label,
        total = findings.len(),
        critical_count = critical_count,
        high_count = high_count,
        other_count = other_count,
        rows_html = rows_html,
        footer_brand = footer_brand,
    );

    fs::write(output_path, html)
        .map_err(|e| format!("Failed to write HTML report {}: {}", output_path.display(), e))?;

    Ok(())
}