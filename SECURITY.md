# Security Policy

- **Repository:** `isora-cloud-group/netprobe`
- **Security Operations:** `security@isora.com.co`
- **General Contact:** `contact@isora.com.co`
- **Revision:** `1.8.13`
- **Status:** Active

---

## 1. Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.8.x` | :white_check_mark: |
| `1.7.x` | :x: |
| `1.6.x` | :x: |
| `1.5.x` | :x: |
| `1.4.x` | :x: |
| `1.3.x` | :x: |
| `1.2.x` | :x: |
| `1.1.x` | :x: |
| `1.0.x` | :x: |

---

## 2. Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues. Send a detailed report to **`security@isora.com.co`** including:

- Affected version and OS environment.
- Steps to reproduce or proof of concept.
- Potential impact assessment.

---

## 3. Response Timeline

Voluntary, non-binding target response windows (no commercial SLA implied):

- **Initial acknowledgment:** within 3 business days.
- **Triage & assessment:** within 7 business days.
- **Fix & coordinated disclosure:** prioritized by severity.

---

## 4. Operational Security Guidelines

- `netprobe` runs completely unprivileged, uses `shell=False` on all subprocesses, avoids `eval`/`exec`, and emits zero telemetry.
- Use `python -m netprobe --audit` (read-only, zero disk writes) or `--decompile <dir>` to verify AST/bytecode parity and SHA-256 checksums before deploying in restricted environments.
- Official Windows releases (`Netprobe-Setup.msi` and `Netprobe-v1.8.x-win64-portable.zip`) use the unmodified PSF-signed Python Embeddable runtime and pass an automated VirusTotal API v3 zero-threat gate before publication.
- Treat `data/logs/outages.csv`, `data/logs/connections_history.jsonl`, and `data/config.json` as internal operational artifacts; avoid committing environment-specific hostlists to public repositories.
