# User Manual & Step-by-Step Deployment — netprobe
### Network Continuity Probe (`v2.0.1`)

- **Component:** `netprobe` (CLI & Textual TUI Network Continuity Multimeter)
- **Version:** `2.0.1`
- **Author:** Sandra Puerto (`Sandra Gabriela Puerto Torres`)
- **License:** `Apache-2.0` (`© 2026 Sandra Gabriela Puerto Torres`)
- **Author & Architect:** Sandra Gabriela Puerto Torres (SGPT) / Isora Cloud Group
- **AI Engineering:** Google Antigravity AI
- **Contact & Support:** `contact@isora.com.co` | `security@isora.com.co`

---

## Table of Contents

1. [Prerequisites](#1-prerequisites)
2. [Step 1: Installation](#2-step-1-installation)
3. [Step 2: Configuration (`config.json`)](#3-step-2-configuration-configjson)
4. [Step 3: Running & Live Controls](#4-step-3-running--live-controls)
5. [Step 4: Multi-Interface Probing](#5-step-4-multi-interface-probing)
6. [Step 5: Security Audit & Decompilation](#6-step-5-security-audit--decompilation)
7. [Troubleshooting](#7-troubleshooting)

---

## 1. Prerequisites

- **From source:** Python `3.10+`, `rich>=13.0.0`, and `textual>=0.80.0`.
- **Standalone binary:** Windows 10/11 (`netprobe.exe`) or Ubuntu 22.04/24.04 (`netprobe-ubuntu-amd64`).
- **Linux audio (optional):** `paplay` (PulseAudio/PipeWire) or `aplay` (ALSA). If unavailable, `netprobe` automatically activates Visual Flash Mode.

---

## 2. Step 1: Installation, Updates & Uninstallation

`netprobe` supports **Windows Native MSI (`Netprobe-Setup.msi`)**, **Portable Mode** (`Netprobe-v2.0.x-win64-portable.zip` with `./data/`), and **User-Space CLI Installation** without administrator privileges:

- **Windows MSI (`Netprobe-Setup.msi`):** Built with WiX Toolset (`packaging/netprobe.wxs`) over the official unmodified Python 3.13 Embeddable runtime (`packaging/netprobe.cmd` uses `PYTHONPATH` without modifying `python3xx._pth`). Lets you choose **Current User** (`%LOCALAPPDATA%\Netprobe`, no admin) or **All Users** (`C:\Program Files\Netprobe`, storing runtime data safely in `%LOCALAPPDATA%\Netprobe\data`), closes active processes, performs a clean full-purge upgrade (preserving `data/` and `logs/`), registers `bin\` in `PATH`, and supports unattended mass deployment via `AUTOINSTALL_CONFIG` (see [Deployment Guide](DEPLOYMENT.md)).
- **Windows CLI User-Space:** `%LOCALAPPDATA%\Netprobe` (launcher in `%LOCALAPPDATA%\Netprobe\bin\netprobe.cmd`, registered in `HKCU\Environment` `PATH`).
- **Linux / macOS:** `~/.local/share/netprobe` (launcher in `~/.local/bin/netprobe`).

```bash
git clone https://github.com/isora-cloud-group/netprobe.git
cd netprobe
pip install -r requirements.txt
# (pyproject.toml and uv.lock are the source of truth; requirements.txt is kept synchronized)
```

Install or update from CLI (or press **`N`** in the Portable TUI):

```bash
python -m netprobe --install          # Stops active processes, replaces binaries, preserves data/ and logs/
python -m netprobe --install-status   # Shows mode, install path, version, PATH status, and data/ path
python -m netprobe --uninstall        # Removes binaries/.venv and PATH entry (ALWAYS preserves data/ and logs)
```

Verify the installation:

```bash
python -m netprobe --version
python -m netprobe --audit
```

### CLI Flags Reference

| Flag | Description |
| :--- | :--- |
| `--once` | Run one probe cycle, print status, and exit. |
| `--list-interfaces` | List detected IPv4 network adapters and exit. |
| `-i`, `--interfaces SPEC` | Probe specific adapters simultaneously (`wan`, `all`, `default`, or comma-separated names). |
| `--lang {auto,en,es}` | Override UI language. |
| `--config PATH` / `--log PATH` | Override `data/config.json` or `data/logs/outages.csv` paths. |
| `--daemon` | Run headless monitoring daemon (`data/netprobe.pid`, `data/daemon.json`, `data/logs/daemon.log`). |
| `--attach` / `--attach-alert` | Attach the TUI to a running background daemon (normal or alert-focused). |
| `--stop-daemon` | Stop the running background daemon and exit. |
| `--autoinstall FILE` / `--overwrite-config` | Apply an unattended `autoinstall.json` seed to `data/config.json` (encrypts tokens; preserves `logs/`). |
| `--install` / `--uninstall` / `--install-status` | Manage user-space installation (`data/` and `logs/` always preserved). |
| `--reset` | Reset `data/config.json` to factory defaults (keeps `data/logs/`). |
| `--audit` / `--decompile DIR` | Read-only AST/bytecode parity audit or source/disassembly export. |

---

## 3. Step 2: Configuration (`data/config.json`)

On first run, `netprobe` creates `data/config.json` (and auto-migrates legacy root `config.json`, `.netprobe.key`, and `logs/` if present):

```json
{
  "interval_s": 2,
  "timeout_s": 1.5,
  "failures_to_down": 3,
  "successes_to_up": 2,
  "alarm_mode": "continuity",
  "audio_enabled": true,
  "visual_mode": false,
  "continuity_pulse_s": 5,
  "check_dns_resolution": true,
  "dns_test_hostname": "google.com",
  "dns_server": "",
  "detect_gateway": false,
  "language": "auto",
  "interfaces": [],
  "internet_references": [
    {"name": "Quad9", "host": "9.9.9.9", "method": "tcp", "port": 443},
    {"name": "Google", "host": "8.8.8.8", "method": "tcp", "port": 443},
    {"name": "Cloudflare", "host": "1.1.1.1", "method": "tcp", "port": 443}
  ],
  "custom_sites": []
}
```

---

## 4. Step 3: Running & Live Controls

Start the live dashboard:

```bash
python -m netprobe
```

- Press **`T`** to open the unified **Targets** manager (`Service`, `Internet`, and `System DNS`) with **Add target** and contextual **Edit** / **Delete** popovers.
- Press **`B`** to open **Alarm Configuration** (`Alarm Mode: EVENTS/CONTINUITY` with `ⓘ` help, `Sound alert`, `Visual alert`; saved as a silent draft).
- Press **`H`** to open the live-updating **Event History** (`data/logs/outages.csv`, preserving horizontal scroll `scroll_x` on live refresh) with **`[O]`** to open in the OS default editor and **`[C]`** to archive to `data/logs/outages_<start>_a_<end>.csv`.
- Press **`P`** to toggle **VPN active?** (`Direct` vs `VPN` thresholds) and **`X`** (or `--reset`) to reset `data/config.json` while preserving `data/logs/`.
- Press **`G`** to switch to **Background Daemon Mode** (`netprobe/core/daemon.py`). When closing an attached TUI (`Q`), choose **Return to background** (keeps monitoring active) or **Stop monitoring and exit**. If an outage occurs while detached, Netprobe automatically reopens a maximized terminal window (`--attach-alert`) directly without `powershell.exe` startup delays.
- Press **`M`** to mute **Sound alert**, **`V`** to toggle the **Visual Alert** (which replaces the top logo during outages with a 0.5 s blinking full-width banner: red `#ff3b30` for interface/network outages, yellow `#ffcc00` for service-only outages, with `#000000` black text), **`L`** to switch `EN`/`ES`, **`C`** for the Organization (`Isora Cloud Group`) & Founder (`Sandra Gabriela Puerto Torres`) credits modal (including runtime mode `Installed`/`Portable`, install path, `PATH` status, `[X]` reset, and uninstall), **`N`** to install in Portable Mode, **`F1`/`?`** for help, and **`Q`** to quit. The persistent bottom footer displays `Isora Cloud Group (ICG) | Website`.
- **Transparent Background & Adaptive Theme:** Main dashboard surfaces adapt automatically to dark or light terminals (`netprobe-dark` / `netprobe-light`) while keeping modals and popovers solid for high contrast.

---

## 5. Step 4: Multi-Interface Probing

List active IPv4 adapters:

```bash
python -m netprobe --list-interfaces
```

Probe all WAN adapters or specific adapters simultaneously:

```bash
python -m netprobe --interfaces wan
python -m netprobe --interfaces "Ethernet,Wi-Fi"
```

Or press **`I`** inside the live TUI to open the vertical checkbox selector (`↑/↓`, `Space`, `A`, `W`, `0/D`, and `N`/`Tab` to toggle alarms per interface; `Default(OS)` can be combined with physical NICs).

---

## 6. Step 5: Security Audit & Decompilation

Run a read-only AST/bytecode parity audit:

```bash
python -m netprobe --audit
```

Export package sources, full live `.dis` bytecode disassembly, frozen module list, and SHA-256 manifest:

```bash
python -m netprobe --decompile ./audit_out
```

---

## 7. Troubleshooting

| Symptom | Probable Cause | Solution |
| :--- | :--- | :--- |
| No audio on Linux | Missing `paplay` or `aplay` | Install `pulseaudio-utils` or `alsa-utils`, or use Visual Mode (`V`). |
| `[FAIL] (port closed)` on custom site | Host reachable, service not listening on target port | Verify the service daemon and port number in `config.json`. |
| Interface shows `adapter disconnected` | Selected NIC unplugged or disabled | Reconnect the adapter or press `I` to select active interfaces. |
| Corrupt `config.json` warning at startup | Invalid JSON or out-of-range field | Fix the named field in `config.json` or delete the file to regenerate defaults. |
