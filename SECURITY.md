# Security Policy

## Security Design Principles

`pqc-cbom-scanner` is built for offline and air-gapped cryptographic discovery:

- **Zero Telemetry / Zero Uploads:** Source code, configurations, certificates, and keys are processed strictly locally. Network connections are made only when `--target` or `--targets-file` is explicitly supplied for live TLS handshakes.
- **No Raw Secret or Key Logging:** Private key material is never printed to stdout, written into `cbom.json`, or embedded in `pqc-report.html`. Source-code and configuration findings export sanitized rule/token evidence rather than full source lines.
- **Explicit Failure Reporting:** Read errors, malformed certificates, directory traversal errors, and failed TLS probes are recorded as `INCONCLUSIVE` so incomplete scans are never mistaken for clean scans.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x-alpha` | Yes (best-effort) |

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities (such as secret leakage, parser panics on untrusted input, or incorrect risk suppression).

Instead, report vulnerabilities via GitHub's private **Security Advisories** tab on this repository (or email `security@<your-domain>`). Include:
1. Affected version and OS.
2. Minimal reproduction steps or sanitized test fixture.
3. Expected vs. observed output.

We aim to acknowledge reports within 72 hours and publish a patched release once verified.