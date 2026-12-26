<div align="center">

# netprobe · Network Continuity Probe
### Modular Network Continuity Multimeter with Audio/Visual Alerts & SecOps Audit (`v1.4.0`)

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
    Agg --> TUI["Textual App Shell TUI (cli -> tui -> core -> models)"]
    SM --> Log["OutageLogger (logs/outages.csv, 5 MB Rotation)"]
```

- **Strict layer decoupling:** `cli -> tui -> core -> models`. Zero `rich` imports exist outside `netprobe/tui/`.
- **False-alarm protection:** configurable debounce (`3` consecutive failures to go `DOWN`, `2` consecutive successes to recover) across multi-provider reference redundancy (`9.9.9.9`, `8.8.8.8`, `1.1.1.1`).
- **Simultaneous multi-interface probing:** native IPv4 adapter discovery and socket binding (`IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` on Linux) with per-adapter RFC 1035 DNS queries.
- **Textual TUI + Mouse & Keyboard Support:** Interactive `NetprobeApp` (`netprobe/tui/textual_app.py` + `netprobe.tcss`) featuring a 3-breakpoint responsive layout (`>= 110`, `70–109`, `< 70` cols), scalable 2-line executive header, continuous Braille latency charts, native `Checkbox`/`SelectionList` modals, floating `self.notify` toasts (capped at 2), `ⓘ` contextual tooltips, `Home`/`End` navigation, mouse clicks, wheel scrolling, and column-header sorting in `[H]` while keeping 100% of keyboard shortcuts.
- **Isolated `.venv` Launchers:** `run.ps1`, `run.bat`, and `run.sh` automatically create `.venv/`, install `requirements.txt` when needed, and forward CLI flags without modifying global Python packages.
- **Core Reliability & Security Fixes:** Unlocked VPN OS-default probing outside `self._lock`, `_config_generation` stale-probe discard, real `timeout_s` + literal-IPv4 fast path in bound `check_tcp`, atomic `.tmp` + `os.replace` writes, and `AudioEngine.clear_active()`.

---

## 3. Key Features & Controls

| Key / Flag | Action |
| :---: | :--- |
| `A` | Open unified **Add Host** form (`Host/IP`, `Port`, `Alias`, `TCP/ICMP`, `Type: Service/Internet`, `Mute`, `Interfaces`). `[Space]` toggles/opens submenus, `[Enter]` always saves. |
| `E` | **Edit Host** — unified picker for all `Service`, `Internet`, and `DNS` targets. |
| `D` | **Delete Site** — remove a monitored `Service` or `Internet` target from monitoring and `config.json` (preserving at least one `Internet` reference). |
| `I` | Open vertical `SelectionList` **Interface Selector** (`↑/↓`, `Home`/`End`, `Space`, `A`, `W`, `0/D`, `N`/`Tab` per-NIC alarm). Allows combining `Default(OS)` with physical NICs. |
| `P` | Toggle **VPN Mode** (`Direct` vs `VPN` thresholds) with non-destructive OS-default confirmation when physical NICs are active. |
| `H` | Open live-updating **Event History** (renders latest 500 rows with real total count in title, local-timezone timestamps, `↑/↓`/`PgUp`/`PgDn`/`Home`/`End`, `[O]` Open in editor, `[C]` Archive & clear). |
| `B` | Toggle alarm mode between **Continuity** and **Events**. |
| `M` / `V` | Mute audio (`M`) or toggle solid header **Visual Alert** (`V`). |
| `L` / `C` / `X` / `Q` | Switch language (`EN`/`ES`), view credits (`C`), reset `config.json` (`X`), or exit cleanly (`Q`). |
| `?` / `F1` | Open the **Quick Help** modal (`F1` at any width, `?` on `>= 70` cols), or **Quick Menu** in compact sidecar mode (`< 70` cols). |

### Synthesized Audio Signatures (16-bit PCM WAV, 10 ms Fade)

| Event | Waveform & Pattern | Priority |
| :--- | :--- | :---: |
| `INTERNET_DOWN` / `CONTINUITY_PULSE` | Triangle wave: `880 Hz (120 ms)` → `80 ms` silence → `622 Hz (160 ms)` → `450 ms` silence | 1 (Highest) |
| `INTERNET_RECOVERED` | Pure sine wave: `523 Hz (100 ms)` → `60 ms` silence → `784 Hz (180 ms)` → `600 ms` silence | 1 (Highest) |
| `DNS_FAILURE` / `DNS_RECOVERED` | Dual mid-tone cues (`660 / 550 Hz`) | 2 |
| `SITE_DOWN` / `SITE_RECOVERED` | Sine wave: `440 Hz (90 ms)` → `50 ms` → `330 Hz (110 ms)` → `400 ms` (rotates with `CONTINUITY_PULSE` on simultaneous outages) | 3 |

---

## 4. Quick Start

Recommended (auto-creates an isolated `.venv` and installs dependencies without touching global Python packages):

```powershell
# Windows (PowerShell or double-click run.bat in CMD)
.\run.ps1
```

```bash
# Linux / macOS
./run.sh
```

Or run manually:

```bash
pip install -r requirements.txt
python -m netprobe
```

```bash
python -m netprobe --once                  # Run one probe cycle and exit
python -m netprobe --list-interfaces       # List detected IPv4 network adapters
python -m netprobe --interfaces wan        # Probe all WAN-capable adapters simultaneously
python -m netprobe --lang en               # Override UI language (auto, en, es)
python -m netprobe --reset                 # Reset config.json to factory defaults (keeps logs/)
python -m netprobe --audit                 # Read-only AST/bytecode parity audit
python -m netprobe --decompile ./audit_out # Export package sources, .dis bytecode, and SHA-256 manifest
```

---

## 5. Configuration & Outage Log

- **`config.json`:** Auto-generated with safe defaults if missing; corrupt fields trigger non-fatal warnings and fall back safely. Resettable via `[X]` or `--reset` without deleting logs.
- **`logs/outages.csv`:** Operational audit log (`timestamp,tz,interface,mode,target,protocol,host,port,event,duration_s`) recording every probe (TCP/ICMP/DNS) and state transition, with `INTERRUPTED` recovery, 5 MB rotation (`logs/outages.csv.1`), and safe archiving via `[C] Clear` in `[H] History` (`logs/outages_<start>_a_<end>.csv`).

> [!NOTE]
> `logs/outages.csv` is an operational troubleshooting log for ISP escalation and internal diagnostics; it does not constitute certified SLA proof.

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
