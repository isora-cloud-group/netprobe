# Netprobe · Enterprise & Unattended Deployment Guide (`v2.0.3`)

This guide covers silent installation, mass deployment (GPO, Intune, SCCM, Ansible, PowerShell), `PATH` registration, and `autoinstall.json` provisioning (local or UNC network share) for **`Netprobe-Setup.msi`**.

---

## 1. Standardized MSI Properties (`msiexec`)

`Netprobe-Setup.msi` is a native Windows Installer package (`Scope="perUserOrMachine"`, `AllowDowngrades="yes"`, `ProductCode="*"`).

| Property | Default | Values | Description |
| :--- | :---: | :--- | :--- |
| `AUTOINSTALL_CONFIG` | `""` | Local or UNC path | Path to `autoinstall.json` (e.g. `C:\config\netprobe.json` or `\\server\netprobe\autoinstall.json`). Fails with non-zero exit code if missing or inaccessible. |
| `OVERWRITE_CONFIG` | `0` | `0` \| `1` | `0` preserves an existing `data/config.json`; `1` merges/replaces config without touching `logs/`. |
| `ADD_PATH` | `1` | `1` \| `0` | Registers `<InstallDir>\bin` (`netprobe.cmd`) in user (`HKCU`) or system (`HKLM`) `PATH`. |
| `DESKTOPSHORTCUT` | `0` | `0` \| `1` | Creates (`1`) or omits (`0`) a Desktop shortcut. |
| `STARTMENU` | `1` | `1` \| `0` | Creates (`1`) or omits (`0`) the Start Menu shortcut. |
| `INSTALLFOLDER` | Scope default | Path | Overrides target installation directory (`APPLICATIONFOLDER`). |
| `ALLUSERS` | `""` (per-user) | `""` / `2` / `1` | `1` installs for all users (`Program Files\Netprobe`); omitted or `2` installs per-user. |

*(Renamed from earlier draft properties: `CONFIG_FILE` → `AUTOINSTALL_CONFIG`, `ADD_TO_PATH` → `ADD_PATH`.)*

---

## 2. Mass Deployment Examples (100+ Machines)

### Single-line Silent Install with UNC Autoinstall (GPO / Intune / SCCM)

```powershell
msiexec /i "\\fileserver\software\Netprobe\Netprobe-Setup.msi" /qn /norestart `
  ALLUSERS=1 `
  AUTOINSTALL_CONFIG="\\fileserver\software\Netprobe\autoinstall.json" `
  OVERWRITE_CONFIG=0 `
  ADD_PATH=1 `
  DESKTOPSHORTCUT=0 `
  /L*v "%TEMP%\netprobe-install.log"
```

### Per-User Silent Install (No Admin Required)

```powershell
msiexec /i Netprobe-Setup.msi /qn /norestart `
  AUTOINSTALL_CONFIG="C:\config\netprobe.json" `
  /L*v "%TEMP%\netprobe-install.log"
```

### PowerShell Fleet Rollout (WinRM / Invoke-Command)

```powershell
$computers = Get-Content ".\hosts.txt"
Invoke-Command -ComputerName $computers -ScriptBlock {
    $msi = "\\fileserver\software\Netprobe\Netprobe-Setup.msi"
    $cfg = "\\fileserver\software\Netprobe\autoinstall.json"
    $log = "$env:TEMP\netprobe-install.log"
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart ALLUSERS=1 AUTOINSTALL_CONFIG=`"$cfg`" /L*v `"$log`"" -Wait -PassThru
    [PSCustomObject]@{ Computer = $env:COMPUTERNAME; ExitCode = $p.ExitCode }
}
```

### Exit Codes & Clean Upgrade Behavior

- **`0`:** Installation or upgrade completed cleanly.
- **`3010`:** Success, reboot requested (suppressed when using `/norestart`).
- **Non-zero (`1602`, `1603`, `1619`, etc.):** Failure (including missing/inaccessible `AUTOINSTALL_CONFIG`) — inspect `/L*v` log.
- **Clean Purge on Upgrade / Reinstall / Downgrade:** Before replacing files, the MSI stops active `netprobe.exe` and `runtime\python*.exe` / `.venv` processes, purges the prior engine/environment (no historical backup folders are kept), and **strictly preserves `data/` and `logs/`**.

---

## 3. Autoinstall Seed Template (`autoinstall.json`)

You can also apply a seed file directly via CLI:
```powershell
netprobe --autoinstall "\\fileserver\software\Netprobe\autoinstall.json" [--overwrite-config]
```

```json
{
  "language": "en",
  "execution_mode": "client",
  "interface": "default",
  "alarm_mode": "continuity",
  "audio_enabled": true,
  "visual_mode": false,
  "targets": [
    { "name": "Core Gateway", "host": "10.0.0.1", "port": 443, "method": "tcp" },
    { "name": "Internal API", "host": "api.corp.local", "port": 8443, "method": "tcp" }
  ],
  "remote_client": {
    "enabled": true,
    "host": "10.0.0.50",
    "port": 8787,
    "name": "NOC Primary",
    "use_auth": true,
    "remember": true,
    "token": "REPLACE_WITH_PROVISIONING_TOKEN"
  },
  "remote_servers": [
    {
      "name": "Branch Probe",
      "host": "0.0.0.0",
      "port": 8787,
      "use_auth": true,
      "enabled": false,
      "token": ""
    }
  ]
}
```

> [!IMPORTANT]
> If `token` is provided with `"remember": true`, `Netprobe` encrypts it immediately using the OS vault (**Windows DPAPI** in installed mode) before writing `data/config.json`. Plaintext tokens are never persisted in `data/config.json`.
