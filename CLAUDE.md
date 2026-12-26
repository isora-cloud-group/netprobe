# CLAUDE.md — netprobe Guidelines & Architecture Directives

> **«The continuity multimeter for your internet.»**

---

## Repository Overview

`netprobe` (`Isora Cloud Group`) is a modular Python network continuity monitor (`cli -> tui -> core -> models`) providing parallel TCP/ICMP/DNS/Gateway probes, debounced outage detection, synthesized WAV audio alerts, a Rich App Shell TUI, CSV outage logging, and built-in AST/bytecode static auditing.

---

## Architectural Constraints (Strict Invariants)

1. **Strict Layer Separation:** Dependency flow must remain `cli -> tui -> core -> models`. Zero `rich` imports are permitted outside `netprobe/tui/`.
2. **Security Posture:** Never use `shell=True`, `eval`, or external telemetry. Validate all hosts and ports via `validate_host` / `validate_port`.
3. **Resilient Config & Logs:** `data/config.json` parsing must never crash on corrupt input; `data/logs/outages.csv` must preserve the 10-column schema (`timestamp,tz,interface,mode,target,protocol,host,port,event,duration_s`), automatic migration of legacy root files, and 5 MB rotation. UI changes must follow `docs/DESIGN_SYSTEM.md`.
4. **Package Auditability:** Every Python module in `netprobe/` must pass `verify_package_parity()` (`--audit`).
5. **Internationalization:** Source code, identifiers, filenames, config keys, CSV schemas, and repository documentation are strictly in English; UI strings support `en` and `es`.

---

## Validation Commands

```bash
pytest -v
python -m netprobe --audit
python -m netprobe --version
```

---

## Attribution & Legal

- **Umbrella Organization:** Isora Cloud Group (`https://isora.com.co`)
- **Architect & Designer:** Sandra Gabriela Puerto Torres (SGPT) (`https://sandrapuerto.com`)
- **AI Engineering:** Google Antigravity AI
- **Contact:** `contact@isora.com.co` | **Security:** `security@isora.com.co`
- **License:** Apache License, Version 2.0 (`© 2026 Sandra Gabriela Puerto Torres`)
