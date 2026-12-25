<div align="center">

# netprobe · Network Continuity Probe
### Modular Network Continuity Multimeter with Audio/Visual Alerts & SecOps Audit (`v1.2.0`)

[![Umbrella Organization](https://img.shields.io/badge/Umbrella%20Org-Isora%20Cloud%20Group-0ea5e9?style=for-the-badge&logo=cloud&logoColor=white)](https://isora.com.co)
[![Architect & Designer](https://img.shields.io/badge/Architect%20%26%20Designer-Sandra%20Gabriela%20Puerto%20Torres%20(SGPT)-f59e0b?style=for-the-badge&logo=shield&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![Implementation](https://img.shields.io/badge/Implementation-Google%20Antigravity%20AI-6366f1?style=for-the-badge&logo=google&logoColor=white)](#7-attribution--license)
[![Security](https://img.shields.io/badge/Security-Auditable%20--audit%20%7C%20--decompile-10b981?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge)](LICENSE)

> **«The continuity multimeter for your internet.»**
>
> 📖 **[User Manual & Step-by-Step Deployment](docs/USER_MANUAL.md)** · 🔒 **[Security Policy](SECURITY.md)** · 📝 **[Changelog](CHANGELOG.md)**

</div>

---

## 1. Overview

`netprobe` is a lightweight, modular Python terminal utility (packaged as standalone executables for **Windows 10/11** and **Ubuntu 22.04/24.04**) that continuously verifies outbound internet connectivity, OS/adapter DNS resolution, local gateway reachability, and user-defined TCP/ICMP endpoints. It emits **differentiated WAV audio signatures** (or full-screen visual flashes) on outage and recovery events and records ISP-ready CSV logs.

---

## 2. Architecture & Invariants

```mermaid
flowchart LR
    Targets["Reference Targets + Custom Sites + DNS + Gateway"] --> Pool["ThreadPoolExecutor (Parallel Probes)"]
    Pool --> SM["Debounce State Machine (3 Fail -> DOWN, 2 OK -> UP)"]
    SM --> Agg["Priority Aggregator (Internet > DNS > Site)"]
    Agg --> Audio["AudioEngine (Daemon WAV Queue)"]
    Agg --> TUI["Rich App Shell TUI (cli -> tui -> core -> models)"]
    SM --> Log["OutageLogger (outages.csv, 5 MB Rotation)"]
```

- **Strict layer decoupling:** `cli -> tui -> core -> models`. Zero `rich` imports exist outside `netprobe/tui/`.
- **False-alarm protection:** configurable debounce (`3` consecutive failures to go `DOWN`, `2` consecutive successes to recover) across multi-provider reference redundancy (`9.9.9.9`, `8.8.8.8`, `1.1.1.1`).
- **Simultaneous multi-interface probing:** native IPv4 adapter discovery and socket binding (`IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` on Linux) with per-adapter RFC 1035 DNS queries.
- **Unprivileged & auditable:** `shell=False` everywhere, zero `eval`, zero telemetry, and built-in `--audit` / `--decompile` verification.

---

## 3. Key Features & Controls

| Key / Flag | Action |
| :---: | :--- |
| `A` | Open 5-field **Add Host** form (`Host/IP`, `Port`, `Alias`, `TCP/ICMP`, `Mute on WAN outage`). |
| `E` | **Edit Host** (`[E]`) — modify any custom site with separated `Host/IP` and `Port`. |
| `R` | **Refs / DNS** (`[R]`) — customize WAN reference targets, DNS domain, and DNS server IP (`dns_server`). |
| `D` | Delete a custom site from monitoring and `config.json`. |
| `I` | Open vertical checkbox **Interface Selector** (`↑/↓`, `Space`, `A`, `W`, `0/D`). |
| `B` | Toggle alarm mode between **Continuity** and **Events**. |
| `M` / `V` | Mute audio (`M`) or toggle solid header **Visual Alert** (`V`). |
| `L` / `C` / `Q` | Switch language (`EN`/`ES`), view credits (`C`), or exit cleanly (`Q`). |

### Synthesized Audio Signatures (16-bit PCM WAV, 10 ms Fade)

| Event | Waveform & Pattern | Priority |
| :--- | :--- | :---: |
| `INTERNET_DOWN` / `CONTINUITY_PULSE` | Triangle wave: `880 Hz (120 ms)` → `80 ms` silence → `622 Hz (160 ms)` → `450 ms` silence | 1 (Highest) |
| `INTERNET_RECOVERED` | Pure sine wave: `523 Hz (100 ms)` → `60 ms` silence → `784 Hz (180 ms)` → `600 ms` silence | 1 (Highest) |
| `DNS_FAILURE` / `DNS_RECOVERED` | Dual mid-tone cues (`660 / 550 Hz`) | 2 |
| `SITE_DOWN` / `SITE_RECOVERED` | Sine wave: `440 Hz (90 ms)` → `50 ms` → `330 Hz (110 ms)` → `400 ms` (rotates with `CONTINUITY_PULSE` on simultaneous outages) | 3 |

---

## 4. Quick Start

```bash
pip install -r requirements.txt
python -m netprobe
```

```bash
python -m netprobe --once                  # Run one probe cycle and exit
python -m netprobe --list-interfaces       # List detected IPv4 network adapters
python -m netprobe --interfaces wan        # Probe all WAN-capable adapters simultaneously
python -m netprobe --lang en               # Override UI language (auto, en, es)
python -m netprobe --audit                 # Read-only AST/bytecode parity audit
python -m netprobe --decompile ./audit_out # Export package sources, .dis bytecode, and SHA-256 manifest
```

---

## 5. Configuration & Outage Log

- **`config.json`:** Auto-generated with safe defaults if missing; corrupt fields trigger non-fatal warnings and fall back safely.
- **`outages.csv`:** Operational session log (`timestamp,event,target,duration_s`) with `INTERRUPTED` recovery on abrupt shutdown and 5 MB rotation (`outages.csv.1`).

> [!NOTE]
> `outages.csv` is an operational troubleshooting log for ISP escalation and internal diagnostics; it does not constitute certified SLA proof.

---

## 6. Testing & Verification

```bash
pytest -v
python -m netprobe --audit
```

---

## 7. Attribution & License

- **Umbrella Organization:** [Isora Cloud Group](https://isora.com.co)
- **Architect & Designer:** [Sandra Gabriela Puerto Torres (SGPT)](https://sandrapuerto.com) · [LinkedIn](https://www.linkedin.com/in/sandra-puerto/) · [GitHub](https://github.com/sandra-puerto)
- **AI Engineering:** Google Antigravity AI
- **Contact:** `contact@isora.com.co` | **Security:** `security@isora.com.co`
- **License:** [Apache License, Version 2.0](LICENSE) (`© 2026 Sandra Gabriela Puerto Torres`)
