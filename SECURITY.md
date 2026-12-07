# Security Policy

## Local-First & Privacy Guarantee
- **Offline by Default:** LureLens processes all emails, messages, URLs, QR codes, and attachments locally on `127.0.0.1:8742`. No telemetry is transmitted externally.
- **PII Masking:** IBANs, payment card numbers, phone numbers, national identifiers, and email local parts are masked by default before storage in SQLite (`lurelens.db`) and exports.
- **SSRF Protection:** Optional DNS/TLS probes (off by default via strict offline mode) reject private, loopback, link-local, and reserved IP ranges.
- **Zero Execution:** Attachments, HTML pages, and QR payloads are inspected statically and never executed or opened in a live browser context.

## Reporting Vulnerabilities
If you discover a security flaw in LureLens (e.g., parser crash, XSS in report output, or SSRF bypass), please report it privately via GitHub Security Advisories or directly to the CaspCore maintainers with reproduction steps rather than opening a public exploit issue.
