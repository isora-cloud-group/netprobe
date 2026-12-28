<div align="center">

# netprobe · Network Continuity Probe
### v2.0.1 · Modular Network Continuity Multimeter (Windows & Linux)

[![Umbrella Org](https://img.shields.io/badge/Umbrella%20Org-Isora%20Cloud%20Group-0ea5e9?style=for-the-badge&logo=cloud&logoColor=white)](https://isora.com.co)
[![Architect & Designer](https://img.shields.io/badge/Architect%20%26%20Designer-Sandra%20Puerto-f59e0b?style=for-the-badge&logo=shield&logoColor=white)](https://www.linkedin.com/in/sandra-puerto/)
[![Implementation](https://img.shields.io/badge/Implementation-Google%20Antigravity%20AI-6366f1?style=for-the-badge&logo=google&logoColor=white)](#7-attribution--license)
[![Security](https://img.shields.io/badge/Security-Auditable%20--audit%20%7C%20--decompile-10b981?style=for-the-badge)](SECURITY.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=for-the-badge)](LICENSE)

> **"The continuity multimeter for your internet."**
>
> **[User Manual](docs/USER_MANUAL.md)** · **[Deployment Guide](docs/DEPLOYMENT.md)** · **[Security Policy](SECURITY.md)** · **[Changelog](CHANGELOG.md)**

<br/>

![netprobe TUI demo](assets/netprobe-demo.gif)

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
    SM --> Log["OutageLogger (data/logs/outages.csv, 5 MB Rotation)"]
```

- **Strict layer decoupling:** `cli -> tui -> core -> models`. Zero `rich` imports exist outside `netprobe/tui/`.
- **False-alarm protection:** configurable debounce (`3` consecutive failures to go `DOWN`, `2` consecutive successes to recover) across multi-provider reference redundancy (`9.9.9.9`, `8.8.8.8`, `1.1.1.1`).
- **Simultaneous multi-interface probing:** native IPv4 adapter discovery and socket binding (`IP_UNICAST_IF` on Windows, `SO_BINDTODEVICE` on Linux) with per-adapter RFC 1035 DNS queries.
- **Client / Server Remote Monitoring Mode (`[S]`, `[K]`, `[R]`):** Run one or multiple simultaneous interface-bound HTTP/JSON status servers (encrypted Bearer tokens at rest, non-blocking async startup with live `starting` / `active` / `failed` badges, connected clients drilldown, and atomic JSONL `connections_history.jsonl` with dual filtered/global views). In Client mode, assign optional labels (`Office`, `Home`) to remote servers, auto-switch to any failing/down remote (`REMOTE DOWN`), and enforce client-local alarm settings over remote state.
- **Unified Targets & Draft Alarm Configuration (`[T]`, `[B]`):** Manage all monitored targets (`Service`, `Internet`, and `System DNS`) from a single `Targets` table with contextual `Edit` / `Delete` popovers, and configure `Alarm Mode` (`EVENTS` / `CONTINUITY`), `Sound alert`, and `Visual alert` as a silent draft in `[B] Alarm` with contextual `ⓘ` mode help.
- **Background Daemon & Localhost IPC (`[G]`, `--daemon`, `--attach`, `--attach-alert`):** Run the headless monitoring backend (`netprobe/core/daemon.py`) without Textual dependencies and attach/detach the TUI over authenticated localhost TCP JSON Lines (`127.0.0.1`, token in `data/daemon.json`, PID in `data/netprobe.pid`, logs in `data/logs/daemon.log`). Closing an attached TUI prompts **Return to background** vs **Stop monitoring and exit**, and outages automatically reopen a maximized terminal window directly without `powershell.exe` startup delays.
- **User-Space Installer & Centralized `data/` (`[N]`, `--install`, `--uninstall`, `--install-status`):** Run in Portable Mode (`./data/`) or install without admin rights to `%LOCALAPPDATA%\Netprobe` (Windows) / `~/.local/share/netprobe` (Linux/macOS), preserving `data/` and `logs/` on updates and uninstall.
- **Transparent Background, Adaptive Themes & Visual Alert Banner:** `netprobe-dark` / `netprobe-light` themes adapt to terminal contrast with transparent main surfaces and solid modal popovers. When **Visual Alert** is enabled, outages replace the top logo with a 0.5 s blinking full-width banner in high-contrast black (`#000000`) on bright red (`#ff3b30` for interface/network outages) or bright yellow (`#ffcc00` for service-only outages).
- **Textual TUI + Mouse & Keyboard Support:** Interactive `NetprobeApp` (`netprobe/tui/textual_app.py` + `netprobe.tcss`) featuring a 3-breakpoint responsive layout (`>= 110`, `70–109`, `< 70` cols), scalable 2-line executive header with live `HH:MM:SS (UTC±HH:MM)` clock, continuous Braille latency charts, native `Checkbox`/`SelectionList` modals, floating `self.notify` toasts (capped at 2), strict 3-row column-major footer with `cell_len`-aligned `ⓘ` tooltips, `ModalNavMixin` (`↑`/`↓`, `←`/`→`, `Home`/`End`, safe focus), and `scroll_x`-preserving live sorting in `[H]`.
- **Isolated `.venv` Launchers:** `run.ps1`, `run.bat`, and `run.sh` automatically create `.venv/`, install `requirements.txt` when needed, and forward CLI flags without modifying global Python packages.
- **Core Reliability & Security Fixes:** Unlocked VPN OS-default probing outside `self._lock`, `_config_generation` stale-probe discard, real `timeout_s` + literal-IPv4 fast path in bound `check_tcp`, atomic `.tmp` + `os.replace` writes, and `AudioEngine.clear_active()`.

---

## 3. Key Features & Controls

### Controls & Hotkeys

| Key / Flag | Action |
| :---: | :--- |
| `T` | Open unified **Targets** manager (`Service`, `Internet`, and `System DNS`) with `Add target` and contextual `Edit` / `Delete` popover. |
| `B` | Open **Alarm Configuration** draft modal (`Alarm Mode: EVENTS/CONTINUITY` with `ⓘ` help, `Sound alert`, `Visual alert`; `Save` / `Cancel` without noisy toasts). |
| `I` | Open vertical `SelectionList` **Interface Selector** (`↑/↓`, `Home`/`End`, `Space`, `A`, `W`, `0/D`, `N`/`Tab` per-NIC alarm). Allows combining `Default(OS)` with physical NICs. |
| `P` | Toggle **VPN active?** (`Direct` vs `VPN` thresholds) with non-destructive OS-default confirmation when physical NICs are active. |
| `S` | Open **Run Mode** selector (**Client Mode** / **Server Mode**), preserving saved server configs with safe confirmation when stopping active servers. |
| `K` | In Client Mode: **Connect** to a remote server (with optional label, port, and Bearer token). In Server Mode: view **Connected Clients** & **Connection History**. |
| `R` | In Client Mode: **Switch View** between Local and configured remote servers. In Server Mode: manage **Active Servers** (multi-instance HTTP/JSON). |
| `H` | Open live-updating **Event History** (renders latest 500 rows with real total count in title, local-timezone timestamps, `↑/↓`/`PgUp`/`PgDn`/`Home`/`End`, `[O]` Open in editor, `[C]` Archive & clear). |
| `M` / `V` | Quick global shortcuts to mute/unmute **Sound alert** (`M`) or toggle solid header **Visual alert** (`V`). |
| `L` / `C` / `G` / `N` / `X` / `Q` | Switch language (`EN`/`ES`), view credits/uninstall (`C`), switch to **Background Daemon** (`G`), install to user space in Portable Mode (`N`), reset `data/config.json` (`X`), or exit cleanly (`Q`). |
| `?` / `F1` | Open the **Quick Help** modal (`F1` at any width, `?` on `>= 70` cols), or **Quick Menu** in compact sidecar mode (`< 70` cols). |

### Synthesized Audio Signatures (16-bit PCM WAV, 10 ms Fade)

| Event | Waveform & Pattern | Priority |
| :--- | :--- | :---: |
| `INTERNET_DOWN` / `CONTINUITY_PULSE` | Triangle wave: `880 Hz (120 ms)` → `80 ms` silence → `622 Hz (160 ms)` → `450 ms` silence | 1 (Highest) |
| `INTERNET_RECOVERED` | Pure sine wave: `523 Hz (100 ms)` → `60 ms` silence → `784 Hz (180 ms)` → `600 ms` silence | 1 (Highest) |
| `DNS_FAILURE` / `DNS_RECOVERED` | Dual mid-tone cues (`660 / 550 Hz`) | 2 |
| `SITE_DOWN` / `SITE_RECOVERED` | Sine wave: `440 Hz (90 ms)` → `50 ms` → `330 Hz (110 ms)` → `400 ms` (rotates with `CONTINUITY_PULSE` on simultaneous outages) | 3 |

---

## 4. Quick Start & Project Structure

```text
netprobe/
├── data/                  # Runtime data (config.json, .netprobe.key, daemon.json, netprobe.pid, logs/)
├── docs/                  # USER_MANUAL.md, DEPLOYMENT.md
├── packaging/             # netprobe.wxs (WiX MSI), netprobe.cmd, netprobe.ico, license.rtf, banner.bmp, dialog.bmp
├── netprobe/
│   ├── core/              # engine.py, probes.py, interfaces.py, logging_csv.py, remote.py, crypto.py, daemon.py, installer.py, autoinstall.py
│   ├── tui/               # textual_app.py, modals.py, widgets.py, theme.py, netprobe.tcss, app.py
│   ├── audio.py           # 16-bit PCM WAV synthesizer
│   ├── audit.py           # AST/bytecode parity & decompilation
│   ├── cli.py             # CLI entry point & flag dispatcher
│   └── models.py          # Constants, dataclasses & ES/EN i18n
├── pyproject.toml         # Source of truth for package metadata & dependencies
├── uv.lock                # Locked dependency graph for reproducible Windows builds
└── requirements.txt       # Synchronized via: uv export --no-hashes --no-dev -o requirements.txt
```

### Installation

- **Windows Native Installer (`.msi`) & Portable ZIP:** Download `Netprobe-Setup.msi` (WiX Toolset, Per-User `%LOCALAPPDATA%\Netprobe` or All-Users `C:\Program Files\Netprobe`, full-purge upgrades preserving `data/` and `logs/`, automatic `netprobe.exe` shutdown, `PATH` registration, and sysadmin unattended `AUTOINSTALL_CONFIG` support — see [Deployment Guide](docs/DEPLOYMENT.md)) or `Netprobe-v2.0.x-win64-portable.zip`, powered by the **official unmodified PSF Python 3.13 Embeddable runtime** (`packaging/netprobe.cmd` injects `PYTHONPATH` without altering `python3xx._pth`).

> [!NOTE]
> **Binary Verification:** Verify downloaded release artifacts against their published `.sha256` checksum (`Get-FileHash` / `sha256sum`), review the VirusTotal scan report linked in the release notes, and note that Windows MSI/ZIP artifacts are currently **unsigned**.

### Usage

Recommended (auto-creates an isolated `.venv` and installs dependencies without touching global Python packages):

```powershell
# Windows (PowerShell or double-click run.bat in CMD)
.\run.ps1
```

```bash
# Linux / macOS
./run.sh
```

Or run manually (`pyproject.toml` and `uv.lock` are the source of truth; `requirements.txt` is kept in sync for `pip`):

```bash
pip install -r requirements.txt
python -m netprobe
```

### CLI Flags Reference

| Flag | Description |
| :--- | :--- |
| `--once` | Run one probe cycle, print status, and exit. |
| `--list-interfaces` | List detected IPv4 network adapters and exit. |
| `-i`, `--interfaces SPEC` | Probe specific adapters simultaneously (`wan`, `all`, `default`, or comma-separated names). |
| `--lang {auto,en,es}` | Override UI language. |
| `--config PATH` / `--log PATH` | Override `data/config.json` or `data/logs/outages.csv` paths. |
| `--daemon` | Run the headless monitoring backend daemon without opening the TUI. |
| `--attach` / `--attach-alert` | Attach the TUI to a running background daemon (normal or alert-focused). |
| `--stop-daemon` | Stop the running background monitoring daemon and exit. |
| `--autoinstall FILE` | Apply an unattended `autoinstall.json` seed file to `data/config.json` (encrypting tokens with OS vault). |
| `--overwrite-config` | With `--autoinstall`, merge/overwrite an existing `data/config.json` while keeping `logs/`. |
| `--install` | Install or update Netprobe in user space (stops active processes, preserves `data/`). |
| `--install-status` / `--status` | Show portable/installed mode, paths, version, and `PATH` status. |
| `--uninstall` | Uninstall from user space and `PATH` (**preserves `data/` and logs**). |
| `--reset` | Reset `data/config.json` to factory defaults (keeps `data/logs/`). |
| `--audit` | Run read-only in-memory AST/bytecode parity audit. |
| `--decompile DIR` | Export package sources, `.dis` bytecode disassembly, and SHA-256 manifest. |

---

## 5. Configuration & Outage Log

- **`data/config.json`:** Auto-generated with safe defaults if missing (legacy root `config.json` and `.netprobe.key` auto-migrate on startup); corrupt fields trigger non-fatal warnings and fall back safely. Resettable via `[X]` or `--reset` without deleting logs.
- **`data/logs/outages.csv`:** Operational audit log (`timestamp,tz,interface,mode,target,protocol,host,port,event,duration_s`) recording every probe (TCP/ICMP/DNS) and state transition, with `INTERRUPTED` recovery, 5 MB rotation (`data/logs/outages.csv.1`), and safe archiving via `[C] Clear` in `[H] History` (`data/logs/outages_<start>_a_<end>.csv`).

> [!NOTE]
> `data/logs/outages.csv` is an operational troubleshooting log for ISP escalation and internal diagnostics; it does not constitute certified SLA proof.

---

## 6. Testing & Verification

```bash
pytest -v
python -m netprobe --audit
```

Automated checks run via CI/CD on auxiliary branches / Pull Requests and before every release.

---

## Estado del Proyecto y Roadmap

- **Estado actual (`v2.0.1`):** Rama estable en fase de cierre visual y documentación (arquitectura cifrada `HKDF-SHA256` + `AES-256-GCM`, bóveda multiplataforma, MSI WiX desatendido con `AUTOINSTALL_CONFIG` y TUI unificada a pantalla completa).
- **`v2.1.0` (Menor — Planificado):**
  - Distribuibles nativos para GNU/Linux (`.deb`, `.rpm`, `.tar.gz` y unidad `systemd` `netprobe.service`).
  - Endpoint `GET /metrics` (Prometheus/Grafana) con `metrics_tokens` hasheados, TLS opcional, `allow_cidrs` y plantilla `grafana-dashboard.json`, junto con `GET /healthz`.
  - `interval_s` configurable por objetivo y modo *snooze* / ventana de mantenimiento temporal.
  - Alertas por Webhook en segundo plano y detección de actualizaciones (`check_updates` / `--check-update`, solo aviso informativo sin auto-actualización silenciosa).
  - Publicación oficial del paquete en **Winget**.
- **`v2.2.0` / `v3.0.0` (Multiusuario RBAC — Planificado):**
  - Rutas REST separadas en el mismo puerto HTTP (`/`, `/api/status`, `/api/alarms`, `/api/targets`, `/api/config`).
  - Control de acceso por roles (`viewer` / `operator` / `admin`) con `single_session`, `rate_limit` y `allowed_cidrs` configurables por perfil, y aislamiento estricto frente a `/metrics`.
  - Auditoría de acciones en JSONL, límites globales de conexión (`max_concurrent_connections`) y solicitud posterior de certificado gratuito de firma en **SignPath Foundation**.

---

## 7. Attribution & License

- **Architecture & Design:** [Sandra Puerto](https://sandrapuerto.com) · [LinkedIn](https://www.linkedin.com/in/sandra-puerto/) · [GitHub](https://github.com/sandra-puerto)
- **Organization / Hosting:** [Isora Cloud Group](https://isora.com.co) *(grouping brand and project hosting space; not a rights-holding legal entity)*
- **Implementation Credits:** Google Antigravity AI
- **Contact & Security:** `contact@isora.com.co` · [Security Policy](SECURITY.md) · [GitHub Issues](https://github.com/isora-cloud-group/netprobe/issues)
- **Legal Ownership & License:** `© 2026 Sandra Gabriela Puerto Torres | Apache License, Version 2.0` — see [LICENSE](LICENSE).
