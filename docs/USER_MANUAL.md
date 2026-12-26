# User Manual & Step-by-Step Deployment — netprobe
### Network Continuity Probe (`v1.6.0`)

- **Component:** `netprobe` (CLI & Textual TUI Network Continuity Multimeter)
- **Version:** `1.6.0`
- **License:** `Apache-2.0`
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

## 2. Step 1: Installation

```bash
git clone https://github.com/isora-cloud-group/netprobe.git
cd netprobe
pip install -r requirements.txt
```

Verify the installation:

```bash
python -m netprobe --version
python -m netprobe --audit
```

---

## 3. Step 2: Configuration (`config.json`)

On first run, `netprobe` creates `config.json` with safe defaults:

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

- Press **`A`** to open the unified **Add Host** form (`Host/IP`, `Port`, `Alias`, `TCP/ICMP`, `Type: Service/Internet`, `Mute`, `Interfaces`). Use **`Space`** to toggle options or open the active-interfaces submenu, and **`Enter`** to save from any field.
- Press **`E`** to **Edit Host** (all `Service`, `Internet`, and `DNS` targets in one list) and **`D`** to remove a custom `Service` site.
- Press **`H`** to open the live-updating **Event History** (`logs/outages.csv`) with `Date`, `Time`, `TZ`, `Interface`, `Mode`, `Target`, `Proto`, `Host`, `Port`, `Event / Status`, **`[O]`** to open in the OS default editor (with a fallback path modal on error), and **`[C]`** to archive to `logs/outages_<start>_a_<end>.csv` and start a clean log.
- Press **`P`** to toggle **VPN Mode** (`Direct` vs `VPN` thresholds) and **`X`** (or `--reset`) to reset `config.json` to factory defaults while preserving `logs/`.
- Press **`B`** to toggle between **Continuity** and **Events**, **`M`** to mute audio, **`V`** to toggle the solid header **Visual Alert**, **`L`** to switch `EN`/`ES`, **`C`** for credits, **`?`** in narrow terminals (`< 70` cols compact sidecar mode) for the quick menu, and **`Q`** to quit.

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
