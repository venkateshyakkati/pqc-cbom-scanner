# PQC-CBOM Scanner

An offline-first, zero-dependency **Post-Quantum Cryptography (PQC) Readiness & Cryptographic Bill of Materials (CBOM)** scanner built in Rust.

Designed for air-gapped environments, security auditors, and DevSecOps teams preparing for NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and FIPS 205 (`SLH-DSA`) transitions.

## Key Features
- **100% Offline & Air-Gap Safe:** Single compiled binary with zero cloud uploads or external runtime dependencies.
- **Multi-Language Source Scanning:** Detects hardcoded classical/broken crypto (`MD5`, `SHA-1`, `RSA`, `ECC`, `ECDSA`, `Ed25519`) across Python, JS/TS, Java, Go, C/C++, C#, PHP, and Ruby with exact line numbers.
- **Certificate & Key Inspection:** Parses `.pem`, `.crt`, `.cer`, `.key`, and `.pub` files for quantum-vulnerable X.509 public keys.
- **Active PQC TLS Probing:** Connects to live/staging HTTPS endpoints using `aws-lc-rs` to verify TLS 1.3 and active hybrid post-quantum key exchange (`X25519MLKEM768`).
- **Standardized Outputs:** Exports both a **CycloneDX 1.6 CBOM (`cbom.json`)** and a board-ready **Executive HTML/PDF Readiness Report (`pqc-report.html`)**.

## Quick Start

### Build from Source
```bash
cargo build --release
```

## Usage

### Windows (PowerShell)
Scan a local folder or repository:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project
```

Scan a local folder AND probe a live HTTPS endpoint for hybrid `X25519MLKEM768` support:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project --target api.example.com:443
```

Save outputs with custom file names and locations:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project --output C:\path\to\client_cbom.json --report C:\path\to\client_report.html
```

### Linux / macOS
Scan a local folder or repository:
```bash
./target/release/pqc-cbom-scanner --path /path/to/project
```

Scan a local folder AND probe a live HTTPS endpoint:
```bash
./target/release/pqc-cbom-scanner --path /path/to/project --target api.example.com:443
```

Save outputs with custom file names and locations:
```bash
./target/release/pqc-cbom-scanner --path ./my-app --output ./audit/cbom.json --report ./audit/report.html
```

## CLI Options
| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--path` | `-p` | `.` | Folder or repository to scan |
| `--target` | `-t` | *(none)* | Optional live TLS endpoint to probe (e.g., `cloudflare.com:443`) |
| `--output` | `-o` | `cbom.json` | Output path for the CycloneDX 1.6 CBOM JSON file |
| `--report` | `-r` | `pqc-report.html` | Output path for the Executive HTML/PDF Readiness Report |

## Outputs
1. **`cbom.json`**: Spec-compliant CycloneDX 1.6 Cryptographic Bill of Materials with `nistQuantumSecurityLevel` flags for GRC/compliance ingestion.
2. **`pqc-report.html`**: Self-contained executive summary with a Quantum Readiness Score (0–100), risk breakdown, and NIST migration checklist. Open in any browser and press `Ctrl+P` → **Save as PDF**.