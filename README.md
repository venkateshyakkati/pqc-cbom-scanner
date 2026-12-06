# PQC-CBOM Scanner

An offline-first, single-binary **Post-Quantum Cryptography (PQC) Discovery & Cryptographic Bill of Materials (CBOM)** scanner built in Rust.

Designed for air-gapped environments, security engineers, and DevSecOps teams inventorying classical cryptography and planning migrations toward **NIST IR 8547**, **FIPS 203 (`ML-KEM`)**, **FIPS 204 (`ML-DSA`)**, **FIPS 205 (`SLH-DSA`)**, and **RFC 10024** hybrid TLS key exchange.

> **Release Status (`v0.2.0-alpha`):** Early open-source release intended for technical evaluation, testing, and community feedback. Static source-code and dependency findings are initial discovery signals and should be verified alongside configuration and runtime evidence before making formal compliance assertions.

---

## Discovery Capabilities

| Scanner Layer | Supported Targets | What Is Inspected | Evidence State & Confidence |
| :--- | :--- | :--- | :--- |
| **Live TLS Probing** | Public or internal HTTPS/TLS endpoints (`host:port`, `[ipv6]:port`, batch `--targets-file`, optional `--ca-bundle`) | Probes **every resolved IPv4 and IPv6 address** using `rustls` + `aws-lc-rs`. Rejects malformed ports explicitly, supports custom enterprise PEM CA bundles, reports negotiated TLS version (`1.2` / `1.3`), cipher suite, hybrid PQC key exchange (`X25519MLKEM768`), and inspects the **entire peer certificate chain** (leaf + intermediates). | `Observed` / `HIGH` |
| **Certificates & Keys** | `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub` | Parses PEM & binary DER X.509 certificates (independent public-key & CA signature analysis, key bit size, serial number, ISO 8601 validity dates, SHA-256 fingerprint), PKCS#1/SEC1 keys, inner ASN.1 OIDs of PKCS#8 `PRIVATE KEY` and SPKI `PUBLIC KEY` blocks, encrypted PKCS#8 containers, OpenSSH `.pub` keys, and NIST FIPS 203/204/205 OIDs. Flags weak RSA (`< 2048`-bit) and transitional PQC keys signed by classical CAs. | `Configured` / `HIGH` (`LOW` for encrypted or unrecognised OIDs) |
| **Server & Container Configs** | `nginx.conf`, `sshd_config`, `Dockerfile`, `Dockerfile.*` | Detects legacy SSL/TLS protocols (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.0`, `TLSv1.1`) without false-positiving on `TLSv1.2`/`TLSv1.3`; parses Nginx `ssl_ciphers` semantically to ignore `!` and `-` exclusions; flags `ssl_dhparam`, classical/DSA SSH host keys and KEX, hardcoded container key generation, and older container base images (as lifecycle review). | `Configured` / `HIGH`–`LOW` |
| **Dependency Manifests** | `Cargo.toml`, `Cargo.lock`, `package.json`, `requirements.txt`, `pom.xml`, `go.mod` | Extracts exact package names and versions. Distinguishes broken/unmaintained libraries (`md5`, `md-5`, `sha1`, `sha-1`, `pycrypto`, `dgrijalva/jwt-go` → `CRITICAL`) from PQC-capable crates (`ml-kem`, `ml-dsa`, `slh-dsa`) and general crypto-capable libraries (`rustls`, `aws-lc-rs`, `ring`, `jsonwebtoken`, `cryptography`, Bouncy Castle, `golang.org/x/crypto` → `INFO` for usage inspection). | `Discovered` / `HIGH`–`MEDIUM` |
| **Source Code** | 15 languages (`.rs`, `.py`, `.js`, `.ts`, `.jsx`, `.tsx`, `.java`, `.go`, `.c`, `.cpp`, `.h`, `.hpp`, `.cs`, `.php`, `.rb`) | Initial regex pass detecting `MD5`, `SHA-1`, `DES`/`3DES`/`RC4`, `RSA` (including JWT `RS256`/`RS384`/`RS512`), and `ECC`/`ECDSA`/`Ed25519` APIs. Skips comments and Python `usedforsecurity=False` non-cryptographic hashes. | `Discovered` / `LOW` |

---

## Evidence Model & Scan Reliability

Rather than claiming zero false positives or computing an arbitrary readiness score, every finding carries explicit verification metadata:

- **Asset State:**
  - `Observed` — Directly negotiated or presented over a live network handshake.
  - `Configured` — Parsed from an active certificate, key file, or server/container configuration.
  - `Discovered` — Static reference in source code or a declared package manifest.
  - `Inconclusive` — The file, directory, certificate, or live endpoint could not be read, parsed, resolved, or verified.
- **Confidence Level:** `HIGH`, `MEDIUM`, or `LOW` based on the reliability of the underlying detection mechanism.
- **Failures Never Look Clean:** Permission errors, non-UTF8 files, malformed PEM/DER certificates, invalid TLS target ports, directory traversal errors, DNS/TCP timeouts, and TLS certificate validation failures are explicitly recorded as `INCONCLUSIVE` in terminal output, HTML reports, and `cbom.json` (`metadata.properties`).

---

## Security & Privacy Design

- **100% Offline Local Scanning:** Source code, configs, certificates, and keys are never uploaded anywhere. Outbound network connections occur **only** when you explicitly pass `--target` or `--targets-file`.
- **No Raw Key or Secret Leakage:** Private key material is never printed to stdout or written into reports/CBOMs. Source-code and Dockerfile findings export sanitized evidence (`Line N | Rule ID | Matched token`) rather than raw source lines, preventing hardcoded secrets or passphrases on the same line from leaking into shared reports.

---

## Quick Start

### Prerequisites
- Rust toolchain (`1.88+`, Edition 2024)
- CMake & a C/C++ compiler (required by `aws-lc-sys` on first build)

### Build from Source
```bash
cargo build --release
```

Compiled binary locations:
- **Windows:** `.\target\release\pqc-cbom-scanner.exe`
- **Linux / macOS:** `./target/release/pqc-cbom-scanner`

---

## Usage

### Windows (PowerShell)

Scan a local folder or repository offline:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project
```

Scan a local repository AND probe a live HTTPS endpoint for hybrid `X25519MLKEM768`:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project --target api.example.com:443
```

Probe an internal enterprise endpoint signed by a private corporate CA:
```powershell
.\target\release\pqc-cbom-scanner.exe --path C:\path\to\project --target internal.corp.local:443 --ca-bundle C:\certs\corp-root-ca.pem
```

Batch-probe multiple live endpoints with strict CI/CD gates:
```powershell
.\target\release\pqc-cbom-scanner.exe `
  --path C:\path\to\project `
  --targets-file targets.txt `
  --output C:\audits\client_cbom.json `
  --report C:\audits\client_report.html `
  --fail-on-high `
  --fail-on-inconclusive
```

### Linux / macOS

Scan a local repository offline:
```bash
./target/release/pqc-cbom-scanner --path /path/to/project
```

Scan a local repository AND probe a live HTTPS endpoint (IPv4/IPv6):
```bash
./target/release/pqc-cbom-scanner --path /path/to/project --target api.example.com:443
```

Batch-probe endpoints with a custom enterprise CA bundle and strict CI gates:
```bash
./target/release/pqc-cbom-scanner \
  --path ./my-app \
  --targets-file ./targets.txt \
  --ca-bundle ./corp-root-ca.pem \
  --output ./audit/cbom.json \
  --report ./audit/report.html \
  --fail-on-high \
  --fail-on-inconclusive
```

### Example `targets.txt`
```text
# Production endpoints (port defaults to 443 if omitted)
cloudflare.com:443
api.example.com:443
[2606:4700::6810:85e5]:443
```

---

## CLI Options

| Flag | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--path` | `-p` | `.` | Folder or repository to scan locally |
| `--target` | `-t` | *(none)* | Optional single live TLS endpoint to probe (e.g., `cloudflare.com:443`) |
| `--targets-file` | *(none)* | *(none)* | Optional text file with one live TLS endpoint per line |
| `--ca-bundle` | *(none)* | *(none)* | Optional custom PEM CA bundle for probing endpoints signed by private enterprise CAs |
| `--output` | `-o` | `cbom.json` | Output path for the CycloneDX 1.6 CBOM JSON file |
| `--report` | `-r` | `pqc-report.html` | Output path for the self-contained HTML report |
| `--fail-on-high` | *(none)* | `false` | Exit with code `1` if any `HIGH` or `CRITICAL` findings are detected |
| `--fail-on-inconclusive` | *(none)* | `false` | Exit with code `3` if any `INCONCLUSIVE` items or scan errors occur |
| `--help` | `-h` | — | Print help information |
| `--version` | `-V` | — | Print version information |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan completed and all outputs exported cleanly (and no enabled CI gates triggered) |
| `1` | `--fail-on-high` was enabled and at least one `HIGH` or `CRITICAL` finding was detected |
| `2` | Fatal I/O or export failure (e.g., `--targets-file` unreadable, or `cbom.json` / `pqc-report.html` could not be written) |
| `3` | `--fail-on-inconclusive` was enabled and at least one target/file returned an `INCONCLUSIVE` result |

---

## Outputs

### 1. CycloneDX 1.6 CBOM (`cbom.json`)
A schema-validated **CycloneDX 1.6** JSON document that:
- Separates `cryptographic-asset` (`algorithm`, `certificate`, `protocol`, `related-crypto-material`) from `library` components.
- Deduplicates identical assets by `ciphastra:assetId` and merges all unique locations (such as multi-IP TLS backends) into `evidence.occurrences`.
- Populates valid CycloneDX primitives (`signature`, `key-agree`, `kem`, `pke`, `hash`, `block-cipher`, `stream-cipher`, `unknown`), certificate validity dates (`notValidBefore` / `notValidAfter`), and `nistQuantumSecurityLevel` only when established.
- Attaches signature algorithms, key sizes, serial numbers, SHA-256 fingerprints, confidence, and asset states under component `properties`.
- Logs scan and probe errors under `metadata.properties` (`ciphastra:scanIssue`) rather than emitting fake cryptographic components.

**Validate generated output against the official CycloneDX 1.6 JSON Schema:**
```bash
pip install check-jsonschema
python -m check_jsonschema --schemafile "[https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json](https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json)" cbom.json
```

### 2. HTML Inventory Report (`pqc-report.html`)
A self-contained, zero-external-asset HTML report (open in any browser and press `Ctrl+P` → **Save as PDF**) featuring:
- Transparent deduplicated metrics: **Unique Confirmed**, **Classical Public-Key**, **Hybrid PQC TLS**, **Potential / Review**, and **Inconclusive Items**.
- Colour-coded risk, state, and confidence pills alongside sanitized evidence.
- Prioritised NIST PQC migration checklist.

---

## Using as a Rust Library

The scanner modules (`models`, `cert_scanner`, `code_scanner`, `config_scanner`, `dep_scanner`, `tls_scanner`, `cbom`, `report`) are exposed via `src/lib.rs` (`pqc_cbom_scanner`) so downstream security tools or enterprise platforms can import the core engine directly without duplicating discovery logic.

---

## Default Ignored Directories

During recursive filesystem scans, the following directories are skipped automatically (in addition to `.gitignore` rules):

`venv`, `.venv`, `env`, `node_modules`, `target`, `dist`, `build`, `__pycache__`, `.git`, `.next`, `vendor`

---

## Current Limitations (`v0.2.0-alpha`)

- **Static Code Detection:** Source-code inspection currently uses regex matching rather than AST or dataflow analysis; findings are marked `LOW` confidence and do not confirm runtime reachability.
- **TLS Key Exchange Scope:** Live TLS probing reports the key exchange negotiated with this client (`aws-lc-rs`, which prefers `X25519MLKEM768`); it does not enumerate every group the server supports.
- **Not Yet Included:** Java KeyStores (`.jks`), PKCS#12 archives (`.p12`/`.pfx`), container image layer inspection, CBOM historical diffing, and cross-scanner asset correlation.

---

## Development & Verification

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```

---

## Security & License

- Security policy & vulnerability disclosure: [SECURITY.md](SECURITY.md)
- License: [Apache License, Version 2.0](LICENSE)