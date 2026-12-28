# Netprobe Project Status & Roadmap

This document tracks the current release status and planned milestones for **Netprobe** (`Isora Cloud Group`).

---

## Current Status (`v2.0.3` — Stable)

- **Branch / Release:** Stable release in visual polish and documentation closure.
- **Core Capabilities:**
  - Encrypted client/server transit protocol (`HKDF-SHA256` + `AES-256-GCM`, ±30 s UTC anti-replay, bounded replay cache).
  - Multiplatform at-rest credential vault (Windows DPAPI, macOS/Linux `keyring`, Linux headless `AES-256-GCM` bound to `/etc/machine-id`).
  - Native Windows WiX MSI installer (`Netprobe-Setup.msi`) with unattended deployment (`AUTOINSTALL_CONFIG` local & UNC paths, `OVERWRITE_CONFIG`, `ADD_PATH`, `DESKTOPSHORTCUT`, full-purge upgrades preserving `data/` and `logs/`).
  - Unified full-screen Textual TUI with Braille latency charts, background daemon mode, and `EN`/`ES` i18n.

---

## `v2.1.0` (Minor — Planned)

- **Native GNU/Linux Packaging:** `.deb`, `.rpm`, and `.tar.gz` distributables with a `systemd` unit (`netprobe.service`).
- **Observability & Metrics:**
  - `GET /metrics` endpoint (Prometheus/Grafana) protected by hashed `metrics_tokens`, optional TLS, `allow_cidrs`, and an accompanying `grafana-dashboard.json` template.
  - `GET /healthz` readiness/liveness endpoint.
- **Monitoring & Alerting Enhancements:**
  - Per-target `interval_s` configuration.
  - Temporary snooze / maintenance window mode.
  - Background Webhook alerts.
- **Update Notifications & Winget:**
  - Opt-in update detection (`check_updates` / `--check-update`, informational notice only — never silent auto-updates).
  - Official package publication on **Winget**.

---

## `v2.2.0` / `v3.0.0` (Multi-User RBAC — Planned)

- **Segmented REST API:** Dedicated routes on the same HTTP port (`/`, `/api/status`, `/api/alarms`, `/api/targets`, `/api/config`).
- **Role-Based Access Control (RBAC):** `viewer`, `operator`, and `admin` roles with configurable per-profile `single_session`, `rate_limit`, and `allowed_cidrs`, plus strict isolation from `/metrics`.
- **Auditability & Hardening:** JSONL action audit log, global connection limits (`max_concurrent_connections`), and free code-signing certificate application via **SignPath Foundation**.
