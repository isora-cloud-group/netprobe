# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

## [2.0.4] - 2026-12-28

### Changed
- **Installer & Metadata Publisher (`Isora Cloud Group`):** Updated `Manufacturer="Isora Cloud Group"`, Windows registry key `Software\IsoraCloudGroup\Netprobe` (preserving backward-compatible detection in `netprobe/core/installer.py`), `packaging/license.rtf` publisher line, `pyproject.toml` authors, and `docs/USER_MANUAL.md` header to `Isora Cloud Group`, keeping personal attribution exclusively in Credits, Copyright notices, and License files.
- **Destructive-Only MSI Maintenance Posture (`packaging/netprobe.wxs`):** Added `ARPNOMODIFY="1"`, `ARPNOREPAIR="1"`, and `ARPNOREMOVE="1"` to disable/hide Change, Repair, and Remove actions in Windows Apps & Features and the MSI maintenance wizard.
- **Clean Local Build Script (`packaging/build_msi.ps1`):** Automatically purges temporary `build/`, `dist/`, and `staging/` folders in `finally`, leaving only the final `releases/Netprobe-Setup.msi` and `.sha256`.
- **Version Metadata (`2.0.4`):** Updated package and documentation version references (`pyproject.toml`, `netprobe/models.py`, `README.md`, `ROADMAP.md`, `SECURITY.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`).

## [2.0.3] - 2026-12-28

### Fixed
- **MSI Maintenance (`Change` / `Repair`) Preservation (`packaging/netprobe.wxs`):** Restricted `PurgePriorInstall` to `NOT Installed AND NOT REMOVE="ALL"` so running **Change** or **Repair** on an already-installed `Netprobe-Setup.msi` no longer deletes `bin\` and `netprobe\` or breaks `netprobe` resolution on `PATH`.
- **Version Metadata (`2.0.3`):** Updated package and documentation version references (`pyproject.toml`, `netprobe/models.py`, `README.md`, `ROADMAP.md`, `SECURITY.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`).

## [2.0.2] - 2026-12-27

### Added
- **Dedicated Roadmap (`ROADMAP.md`):** Extracted the project roadmap from `README.md` into `ROADMAP.md` in English (`v2.0.2` current status, `v2.1.0` Linux packages/Prometheus/Webhooks/Winget, `v2.2.0`/`v3.0.0` multi-user RBAC & SignPath Foundation) and linked it in `README.md`.

### Changed
- **Repository-Wide English Standardization:** Eliminated remaining non-i18n Spanish/Spanglish strings across `README.md`, `ROADMAP.md`, `CHANGELOG.md`, and `.github/workflows/release.yml` (`Auxiliary Branch CI` / `Main Branch Release`).
- **Credits Modal `EN`/`ES` i18n (`netprobe/tui/modals.py`, `netprobe/tui/widgets.py`):** Localized the Organization/Founder headings, slogan, and runtime mode label (`Mode: Installed` / `Mode: Portable`) in both English and Spanish modes.
- **Version Metadata (`2.0.2`):** Bumped package and documentation version references (`pyproject.toml`, `netprobe/models.py`, `README.md`, `ROADMAP.md`, `SECURITY.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`).

## [2.0.1] - 2026-12-27

### Added
- **Interactive TUI Demo GIF (`assets/netprobe-demo.gif`):** Added a `1280×720` (`15.0 s`) animated walkthrough showing live Braille latency charts, `[I]` Interface Selector, visual outage alerts, and recovery, embedded in `README.md`.

### Changed
- **Version Metadata (`2.0.1`):** Updated package and documentation version references (`pyproject.toml`, `netprobe/models.py`, `README.md`, `SECURITY.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`).
- **Global TUI Footer Standardization (`netprobe/tui/textual_app.py`, `netprobe/tui/widgets.py`):** Simplified the persistent application footer across all views and modals to `Isora Cloud Group (ICG) | Website` (`https://isora.com.co`), removing personal attribution, `©`, `Apache-2.0`, and `LinkedIn` from the bottom bar.
- **Credits View Structure (`netprobe/tui/modals.py`, `netprobe/tui/widgets.py`):** Reorganized `CreditsModal` into localized Organization (`Isora Cloud Group`, slogan, `Website`) and Founder (`Sandra Gabriela Puerto Torres`, `LinkedIn | Website`) blocks, preserving runtime mode (`Installed`/`Portable`), install path, `PATH` status, and action buttons (`[X] Reset`, `Uninstall`, `[Esc / Enter] Back`) while removing `Apache-2.0` from the modal view.
- **Roadmap & Documentation Audit (`ROADMAP.md`, `README.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`):** Extracted the project roadmap into `ROADMAP.md` (`v2.0.1` stable, `v2.1.0` Linux packages/Prometheus/Webhooks/Winget, `v2.2.0`/`v3.0.0` multi-user RBAC & SignPath Foundation), linked it from `README.md`, and verified dependency consistency across `pyproject.toml`, `uv.lock`, and `requirements.txt`.

## [2.0.0] - 2026-12-27

### Breaking Changes
- **Encrypted Client/Server Transit Protocol (`HKDF-SHA256` + `AES-256-GCM`):** Authenticated remote monitoring now uses `POST /api/v1/status` with AEAD-encrypted JSON envelopes (`v: 2`, 12-byte random nonces, Base64 ciphertext, direction-bound AAD, ±30 s UTC `_ts` anti-replay, and bounded `(nonce, _jti)` replay protection). Plaintext `GET /api/v1/status` with `Authorization: Bearer` headers is rejected with `HTTP 401`. Clients and servers must both run `v2.0.0+` when authentication is enabled.
- **Strict At-Rest Token Matrix (`netprobe/core/crypto.py`):** Saved tokens are stored using explicit v2 backend prefixes (`enc:dpapi:`, `enc:keyring:`, `enc:mid:`, `enc:portable:`) with anti-downgrade enforcement. Legacy `enc:v1:` tokens remain readable and are automatically migrated to v2 when re-saved.
- **New Runtime Dependencies:** Added `cryptography>=43.0.0` and `keyring>=25.0.0` to `pyproject.toml`, `uv.lock`, and `requirements.txt`.

### Added
- **Multiplatform At-Rest Credential Encryption (`netprobe/core/crypto.py`):** Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`), macOS/Linux GUI `keyring`, Linux headless `AES-256-GCM` bound to `data/.netprobe.key` + `/etc/machine-id` (`chmod 0600`), and graceful `sec_machine_mismatch` handling (in-memory invalidation + localized warning without crashing).
- **Portable vs. Installed Mode Separation & `Remember token` Flow (`netprobe/tui/modals.py`, `netprobe/core/engine.py`):** Added `get_runtime_mode()`, `Remember token (Yes/No)` checkbox (secure default `No` — RAM-only token, destination saved), `RememberHelpModal` (`ⓘ`), and `PortableTokenWarningModal` (safe default focus on `Cancel`) when persisting tokens in Portable Mode.
- **Non-Destructive Network Interface Fallback (`netprobe/core/interfaces.py`, `netprobe/core/engine.py`):** Added `resolve_configured_interfaces_with_fallback()` so missing or hot-unplugged sole configured interfaces fall back in memory to `Default(OS)` with a discreet status notice without overwriting `data/config.json`, restoring automatically if the adapter returns.
- **Unattended Sysadmin Deployment & Autoinstall Seed (`netprobe/core/autoinstall.py`, `packaging/netprobe.wxs`, `docs/DEPLOYMENT.md`):**
  - Standardized MSI properties: `AUTOINSTALL_CONFIG` (local & UNC network paths), `OVERWRITE_CONFIG=0|1`, `ADD_PATH=1|0` (with `Guid="*"` so `MajorUpgrade` never drops `PATH`), `DESKTOPSHORTCUT=0|1`, `STARTMENU=1|0`, and `INSTALLFOLDER`.
  - CLI flags `--autoinstall <FILE>` and `--overwrite-config` (provisioning tokens with `"remember": true` are encrypted immediately via OS vault).
- **Clean-Build Packaging Script (`packaging/build_msi.ps1`):** Purges `build/`, `dist/`, `staging/`, `releases/`, and `__pycache__/` before compiling `Netprobe-Setup.msi` and `Netprobe-v2.0.0-win64-portable.zip`.
- **Security & Autoinstall Test Suite (`tests/test_security_v2.py`):** Added 28 tests covering AEAD transit, replay/bit-flip/DoS rejection, multiplatform at-rest backends, anti-downgrade, `Remember` flow, machine-binding mismatch, interface fallback, and autoinstall seed encryption/overwrite rules.

### Changed
- **Full-Purge MSI Upgrade Behavior (`packaging/netprobe.wxs`):** Configured `ProductCode="*"`, `MajorUpgrade Schedule="afterInstallInitialize" AllowDowngrades="yes"`, automatic termination of active `netprobe.exe` (`<util:CloseApplication>`) and `runtime\`/`venv` Python processes, full purge of prior engine/environment without historical backup folders, and strict preservation of `data/` and `logs/`.
- **Unified Full-Screen Modal Layout & Markup-Safe Rendering (`netprobe/tui/netprobe.tcss`, `netprobe/tui/modals.py`, `netprobe/tui/textual_app.py`):** Standardized all secondary screens to `dock: top` header + `1fr` scrollable centered body + `dock: bottom` footer (`100%` width `DataTable` and help legends, consistent button spacing, `markup=False` on 111 literal-text `Static` widgets so `[Esc]`, `[WAN]`, `[LAN]`, `[N]`, etc. render intact), plus clearer help cards in `RunModeModal`, `InterfacesModal`, and `ClientConnectModal`.
- **Version & Documentation Alignment (`2.0.0`):** Updated `pyproject.toml`, `netprobe/models.py`, `packaging/netprobe.wxs`, `README.md`, `SECURITY.md`, `docs/USER_MANUAL.md`, `docs/DEPLOYMENT.md`, and `CLAUDE.md`.

## [1.9.0] - 2026-12-26

### Added
- **Unified `backups/v<version>` Upgrade Backups (`packaging/netprobe.wxs`, `netprobe/core/installer.py`):** Both the WiX MSI installer (`BackupPriorEngine` custom action) and the user-space installer (`backup_existing_installation`) now archive the previous engine (`netprobe/`, `runtime/`, `site-packages/`, `bin/`) into `backups/v<old_version>` (with timestamp suffix if already present) before replacing files, while strictly preserving `data/`.

### Removed
- **Dead Code & Unused Assets Cleanup:** Removed the obsolete `netprobe/tui/compact.py` module, unused legacy `run_rich_tui` (`netprobe/tui/app.py`) and `_style_hotkeys` (`netprobe/tui/theme.py`), unused imports across `daemon.py`, `engine.py`, `textual_app.py`, and `tests/test_textual_tui.py`, and 24 unused `TRANSLATIONS` keys in `netprobe/models.py`.

### Changed
- **Documentation & Version Alignment:** Updated `CLAUDE.md`, `.cursorrules`, `README.md`, `SECURITY.md`, and `docs/USER_MANUAL.md` to reflect `v1.9.0` and the Textual TUI + background daemon architecture.

## [1.8.13] - 2026-12-26

### Added
- **Native Windows MSI Installer (`packaging/netprobe.wxs` → `Netprobe-Setup.msi`):** Built with **WiX Toolset** (`Scope="perUserOrMachine"`, `WixUI_Advanced`, `MajorUpgrade`) supporting dual-scope installation (**Current User** in `%LOCALAPPDATA%\Netprobe` without admin, or **All Users** in `C:\Program Files\Netprobe`), directory selection, custom TUI emblem icon (`packaging/netprobe.ico`), branded installer graphics (`packaging/banner.bmp`, `packaging/dialog.bmp`), full Apache-2.0 overview (`packaging/license.rtf`), Start Menu shortcut, scope-aware `PATH` registration (`HKCU`/`HKLM`), and strict preservation of `data/` across upgrades and uninstallation.
- **Unmodified Official Python Embeddable Launcher (`packaging/netprobe.cmd`):** Resolves `APP_ROOT`, injects `APP_ROOT` and `site-packages/` (resolved from tracked `uv.lock`) via `PYTHONPATH` with an inline `runpy` bootstrap, and enforces `PYTHONUTF8=1` / `PYTHONIOENCODING=utf-8` without modifying `python3xx._pth` or any file in `runtime/`.
- **Automated VirusTotal API v3 Gate & Main-Only Releases (`.github/workflows/release.yml`):** Auxiliary branches run `Despliegue en rama auxiliar` (`pytest -v`), while `main` runs `Despliegue en rama principal` to build `Netprobe-Setup.msi` + `Netprobe-v<ver>-win64-portable.zip`, scan both files via VirusTotal API v3 (`VT_API_KEY`, canceling deployment if any threat is detected), and publish the GitHub Release with SHA-256 checksums and `generate_release_notes: true`.

### Changed
- **Daemon & Data Dir Support for Embeddable / Program Files (`netprobe/core/daemon.py`, `netprobe/core/installer.py`):** Added `_build_python_module_cmd` / `_build_pythonpath_env` for `runtime\pythonw.exe` and `runtime\python.exe` without altering `._pth`, plus automatic `get_data_dir()` fallback to `%LOCALAPPDATA%\Netprobe\data` for All-Users `Program Files` installs.
- **Authorship Standardization & Clickable Organization Link (`netprobe/models.py`, `netprobe/tui/`):** Added `ISORA_URL = "https://isora.com.co"`, converted `Isora Cloud Group` into a clickable link in `CreditsModal` and TUI footers, standardized visible UI/installer branding to `Sandra Puerto` (`Manufacturer="Sandra Puerto"`, `© 2026 Sandra Puerto`), and preserved `Sandra Gabriela Puerto Torres` in `LICENSE`, `CreditsModal`, and formal copyright headers.

### Fixed
- Stabilized CI timing assertions in `tests/test_textual_tui.py` for `HistoryModal` async loading, `ClientConnectModal` connection wait, and `DaemonClientMonitor` disconnect snapshot updates, and removed all legacy style-guide references across documentation.

## [1.7.0] - 2026-12-26

### Added
- **Background Daemon Architecture & Local IPC (`netprobe/core/daemon.py`):** Decoupled the headless monitoring backend (`NetprobeDaemon`, zero Textual imports) from the TUI client (`DaemonClientMonitor`) communicating over localhost TCP (`127.0.0.1`) using JSON Lines authenticated by a per-session token in `data/daemon.json` and PID tracking in `data/netprobe.pid`.
- **Daemon Lifecycle, Auto-Recovery & CLI Flags:** Added `--daemon`, `--attach`, `--attach-alert`, and `--stop-daemon` CLI flags, `[G] Background` footer hotkey (`BackgroundConfirmModal` & `DaemonQuitModal`: *Return to background* vs. *Stop monitoring and exit*), stale PID/IPC cleanup, Windows `stdout`/`stderr` redirection to `data/logs/daemon.log` (preventing pipe deadlocks), automatic TUI reconnection with status indicator, and maximized crash/outage terminal reopening with anti-loop debounce and direct executable launch (bypassing `powershell.exe` / `PSReadLine` startup delays).
- **Transparent Background & Adaptive High-Contrast Themes (`netprobe/tui/theme.py`):** Added `netprobe-dark` and `netprobe-light` themes with `transparent` / `ansi_default` main surfaces, solid high-contrast modal/popover backgrounds, and stronger focus contrast.
- **Restored Full-Width Visual Alert Banner:** Replaced the top `#shell-header` logo during active outages (when Visual Alert is enabled) with a gentle 0.5 s blinking full-width banner using `#000000` black text on bright red (`#ff3b30` / `#c92a22`) for interface/network outages (`INTERFACE DOWN` / `NETWORK OUTAGE`) and bright yellow (`#ffcc00` / `#d4a600`) for service-only outages (`SERVICE DOWN`).

### Changed
- **Fast Non-Blocking Startup & Smooth Modals:** Applied lazy imports across `cli.py` / `textual_app.py`, non-blocking async IPC connection in `--attach` / `--attach-alert`, 1-second session timer ticks, and streamlined modal transitions.
- **Strict 3-Row Column-Major Footer & Exact `ⓘ` Alignment:** Changed `#hotkeys-grid` to strict 3-row vertical chunking (`3 · 3 · 3 · 3 · 1` with 13 items) and `cell_len`-based padding so every `ⓘ` badge aligns vertically per column.
- **Global `↑`/`↓` Form Navigation & Safe `Enter`:** Enabled `↑`/`↓` focus traversal across all modals and forms, removed premature global `Enter` form submission when controls like `Interfaces` open with `Enter`, and improved responsive modal sizing (`min-width`/`max-width`, wrapping 3-button footers in `CreditsModal` without clipping `[Esc / Enter] Back`).
- **Live History Scroll Preservation & Localized IPC Errors:** Preserved horizontal scroll (`scroll_x`) in `[H] History` during live table refreshes, and localized all daemon/IPC error messages in `ES`/`EN`.

### Fixed
- Fixed Windows `daemon IPC unavailable` when starting HTTP/JSON servers without an active daemon, `NetprobeApp` `on_key` / `BackgroundConfirmModal` crashes, and partial-interface outage detection (`down_ifaces`) in `#shell-header`.

## [1.6.0] - 2026-12-26

### Added
- **User-Space Installer & Portable Mode (`netprobe/core/installer.py`):** Added unprivileged installation to `%LOCALAPPDATA%\Netprobe` (Windows `bin/netprobe.cmd`) and `~/.local/share/netprobe` (Linux/macOS `~/.local/bin/netprobe`), automatic replacement backups to `releases/v{old}` (with timestamp suffix on collisions, always stopping active daemon/client processes before replacing), safe user-level `PATH` registration (`HKCU\Environment` preserving `REG_EXPAND_SZ` + `WM_SETTINGCHANGE` on Windows; marked shell blocks on POSIX), clean uninstallation preserving `data/` and logs, `[N] Install` footer option in Portable Mode (placed before `[Q] Quit`), `Uninstall` + install status in `CreditsModal` in Installed Mode, and `--install`, `--uninstall`, and `--install-status` (`--status`) CLI flags.
- **Centralized `data/` Runtime Directory & Auto-Migration:** Unified runtime state under `data/` (`data/config.json`, `data/.netprobe.key`, `data/logs/`) with non-destructive startup migration (`migrate_legacy_runtime_data`) from legacy root files, plus `requirements.txt` sync header.

### Fixed
- Fixed `UnboundLocalError` on `tr` in `netprobe/cli.py` when running `--install`, and audited all CLI flags with safe fallbacks.

## [1.5.0] - 2026-12-26

### Added
- **Non-Blocking Client / Server Mode (`[S]`, `[K]`, `[R]`):** Multi-instance interface-bound HTTP/JSON status servers (`RemoteServerManager`) with encrypted Bearer tokens at rest, immediate non-blocking TUI startup, background server boot (`starting` / `active` / `failed`), `LoadingModal` overlay for explicit network operations, and `StopServersConfirmModal` preserving server configs when switching back to Client Mode.
- **Atomic Connection History (`connections_history.jsonl`) & Dual Views:** Persists atomic fields (`timestamp` ISO 8601 UTC, `event`, `server_ip`, `server_port`, `client_ip`, `client_mac`, `detail`) including exact `SERVER_START_FAILED` causes, plus dual presentation in `ConnectionsHistoryModal` (filtered per-server view hiding redundant `Server` and separating `Client IP` / `MAC` vs. global view with `IP (MAC)`).
- **Unified `[T] Targets` Manager & Contextual Popovers:** Added `TargetsModal` + `TargetActionsModal` + `DeleteTargetConfirmModal` and `ViewActionsModal` in `ViewPickerModal`, replacing inline action bars and allowing editing and deletion of **all** targets (including `System DNS` with persistent `check_dns_resolution: false`).
- **Draft `[B] Alarm` Configuration Modal & Mode Help:** Consolidated `Alarm Mode`, `Sound alert`, and `Visual alert` into `AlarmConfigModal` with local draft state, silent `Save` / `[Esc] Cancel` (no premature toasts), and an inline `ⓘ` button opening `AlarmModeHelpModal` (`EVENTS` vs `CONTINUITY`).
- **Remote Labels, `REMOTE DOWN` Alerts & Client Alarm Precedence:** Added optional `Name (label)` in `ClientConnectModal`, auto-switching the active view to the first failing/down remote server, `REMOTE DOWN: <Name> (<IP>:<Port>)` header/banner replacement, and strict client-local precedence for `alarm_mode`, `audio_enabled`, and `visual_mode`.
- **Live Clock & Immutable Probe Traceability:** Added 1-second live local clock `HH:MM:SS (UTC±HH:MM)` beside `Session:` in `#diag-bar` and `#compact-header`, plus immutable `source_ip` and `source_mac` fields in `logs/outages.csv`.

### Changed
- **3×4 Column-Major Footer & Aligned `ⓘ` Badges:** Refactored `#hotkeys-grid` to fill vertically in columns of max 3 rows (`3 · 3 · 3 · 2` at `>= 95` cols, `6 · 5` at `< 95` cols) with dynamic per-column `ⓘ` alignment, and updated labels (`Destinos`/`Targets`, `Alerta sonora`/`Sound alert`, `¿VPN activa?`/`VPN active?`, `Clientes conectados`/`Connected Clients`, `Servidores activos`/`Active Servers`, `SERVIDORES:` header prefix).
- **Global `ModalNavMixin` & Standardized Confirmations:** Unified `↑`/`↓` traversal, `←`/`→` footer cycling, `Home`/`End` jumps outside `Input`, sequential `Enter`, safe initial focus, consistent confirmation button styles, and removed legacy `EditPickerModal` / `RemoveHostModal` / `.cols-4` / duplicate CSS rules.
- **Full `i18n` (`ES`/`EN`) & Shortcut Audit:** Enforced 1:1 `ES`/`EN` key parity (`381` keys), grammatical consistency (`sonora o visual` / `sound or visual`), English-initial collision-free shortcuts, and exclusive copyright attribution to **Sandra Gabriela Puerto Torres** across all files.

### Fixed
- Eliminated Windows `cp1252`/`utf-8` subprocess reader decoding errors in interface discovery, `ServerManagerModal` `Enter` accidentally toggling server state instead of opening `Edit`, `GeneratedTokenModal` editable-field `c` keystroke leak, and redundant remote name/IP truncation in `#diag-bar` during `server_down`.

## [1.4.0] - 2026-12-26

### Added
- **Textual TUI Migration & Native Mouse Support:** Added `NetprobeApp` ([netprobe/tui/textual_app.py](netprobe/tui/textual_app.py)), [netprobe.tcss](netprobe/tui/netprobe.tcss), and `ModalScreen` dialogs ([netprobe/tui/modals.py](netprobe/tui/modals.py)) with mouse clicks on the bottom 4×3 hotkey bar, modal buttons/toggles, wheel scrolling, and clickable column sorting in `[H] History`, preserving 100% of keyboard shortcuts.
- **Continuous Braille Latency Charts & Native Widgets:** Replaced block sparklines in `NetprobeApp` with high-resolution (`2×4` Braille) continuous line charts colored by latency thresholds, upgraded boolean toggles (`HostFormModal`, `DnsFormModal`) to native `Checkbox`, multi-select lists (`InterfacesModal`, `ActiveInterfacesModal`) to native `SelectionList`, and notifications to floating `self.notify` toasts (strictly capped at 2 visible toasts).
- **Contextual Help (`ⓘ` + `[?]` / `[F1]`):** Added blue `ⓘ` badges and native mouse tooltips to Host/Mode options alongside a keyboard-accessible `HelpModal` (`[F1]` / `[?]`), plus full `ES`/`EN` i18n coverage including the localized `Ctrl+C` quit toast.
- **Isolated `.venv` Launchers:** Added `run.ps1`, `run.bat`, and `run.sh` to auto-create `.venv/`, install `requirements.txt` (`textual`, `rich`) on first run or hash change, and forward all CLI arguments.

### Changed
- **3-Breakpoint Responsive Layout & Scalable Executive Header:** Reorganized `#diag-bar` into a 2-line / 2-zone executive header (no inline NIC/IP lists), added 3 width breakpoints (`≥ 110`, `70–109`, `< 70` cols), and protected latency units (`ms`) from truncating before target names in compact sidecar mode.
- **Refined Footer & Modals:** Added a subtle horizontal divider between status modes and the hotkey grid, cleaned up `CreditsModal` links (`Website | LinkedIn`) and copyright (`© 2026 Sandra Gabriela Puerto Torres | Apache-2.0`), defaulted focus to `Back` instead of destructive `Reset`, anchored the 2-row footer with dynamic aligned columns in `InterfacesModal`, and removed legacy `v1.3` duplicate hint lines.
- **Optimized Event History (`[H]`):** Capped rendered table rows at the latest 500 entries to prevent UI freezes while displaying the true live record count in the title (`N records (latest 500)`), removed the redundant `TZ` column, and normalized ISO 8601 timestamps to local system time (`.astimezone()`).
- **Direct `Home` / `End` Navigation & `Delete Site` for `Internet` Targets:** Bound direct `Home`/`End` keys across all scrollable views and modals (without intercepting `Input` cursors), and enabled `[D] Delete Site` for `Internet` references as well as `Service` targets.

### Fixed
- **Core Concurrency, Probe Accuracy & Gapless WAV Audio:** Moved VPN OS-default check outside `self._lock`, evaluated `_vpn_redirected` before global WAN outage alarms (preserving `v1.3.0` alert parity on explicitly selected NICs), added `_config_generation` to discard stale in-flight probe results, separated `SITE_DOWN` from `CONTINUITY_PULSE`, cached complete `TONES` sequences in `_generate_sequence_wav`, switched `save_config` and `_migrate_header_if_needed` to atomic `.tmp` + `os.replace` writes, deduplicated OS `getaddrinfo` daemon threads, and added `AudioEngine.clear_active()`.
- **Textual Stability:** Reused interface cards in `_refresh_dashboard()` to prevent `DuplicateIds` on rapid interface switches, passed `event.size.width` directly in `on_resize()`, and stopped `HistoryModal` polling timers cleanly in `on_unmount()`.

## [1.3.0] - 2026-12-25

### Added
- **Dedicated `logs/` Directory & 10-Column Audit CSV:** Moved log storage to `logs/outages.csv` (auto-created on startup/write, with non-destructive migration of root `outages.csv`) and expanded the schema to `timestamp,tz,interface,mode,target,protocol,host,port,event,duration_s`.
- **Per-Probe Logging & Safe Archiving:** Every individual TCP, ICMP, and DNS probe result is now recorded alongside state transitions (`INTERNET_DOWN`, `SITE_DOWN`, `DNS_FAILURE`, `VPN_MODE_ON`/`OFF`, recoveries). Pressing `[C]` in `[H] History` archives `logs/outages.csv` to `logs/outages_<start>_a_<end>.csv` (without overwriting existing archives) and creates a fresh header-only file.
- **Live `[H] History` Viewer with `[O] Open` & Fallback Modal:** Auto-refreshes on file `mtime`/`size`/inode changes without losing scroll position, splits ISO 8601 timestamps visually into `Date`, `Time`, and `TZ`, adds `[O] Open` using the OS default editor (`notepad`/`open`/`xdg-open`), and shows a centered fallback modal with the absolute path if opening fails.
- **Compact Sidecar Mode (`netprobe/tui/compact.py`):** Dedicated minimalist view for narrow terminals (`width < 70`) with a centered 1-line header (`NETPROBE · VPN:ON|OFF · OK X/Y`), per-interface and target rows without panels/sparklines, bottom-anchored `[?] Menu  [P] VPN  [Q] Quit`, and `[?]` quick menu modal.
- **VPN Profile Mode (`[P]`):** Persistent `vpn_mode` thresholds (`VPN` vs `Direct`), non-destructive OS-default confirmation modal when physical NICs are active, and `[VPN]` routed-traffic detection.
- **Per-Interface Alarm Toggle & Per-Interface Target Assignment:** Toggle alerts per NIC (`[N]`/`Tab` in `[I]`) and assign `Service` or `Internet` targets to `All active` or specific active interfaces via the `[Space]` submenu (non-destructive when an interface is later disabled).
- **Factory Reset (`[X]` / `--reset`):** Resets `config.json` to factory defaults in-place while preserving `logs/outages.csv`.

### Changed
- **Rounded UI Cards & Responsive Layout:** Wrapped each active interface block (table + left-aligned `Latency (ms)` sparkline) and `Recent Activity` in `box.ROUNDED` (`dim`) panels, anchored the footer to the bottom across all views, centered option bars, and added responsive breakpoints (`>= 100`, `65–99`, `< 65` cols; 4-col to 2-col hotkey grid `< 95` cols; compact footer `< 88` cols).
- **Unified `Internet` / `Service` Groups & Forms:** Merged `[R] Refs / DNS` into `[A] Add Host` / `[E] Edit Host` with a `Type` selector (`Service` / `Internet`), movable cursor (`←/→`, `Home`/`End`, `Del`) with horizontal scrolling, and strict `[Space]` (toggle/open) vs `[Enter]` (always save) key handling.
- **Non-Exclusive `Default(OS)` Selection & Scrollable Dashboard:** `Default(OS)` can now be selected alongside physical NICs in `[I]`, displays `OS Routing` / `auto` instead of `disconnected`, and the main dashboard supports internal vertical scrolling (`↑`/`↓`, `PgUp`/`PgDn`, `Home`/`End`).

### Fixed
- Propagated CSV write/migration errors (`PermissionError`, etc.) to status warnings and `Recent Activity` instead of silently ignoring them.
- Fixed `logs/outages.csv` `mode` (`VPN` / `Directa`) tracking from `initialize()` onward and eliminated column truncation on `Date` (`YYYY-MM-DD`) in `[H] History`.

## [1.2.0] - 2026-12-25

### Added
- **Modify Site (`[E]`):** Edit existing custom sites via a dedicated picker and 5-field form (`ContinuityMonitor.update_site`).
- **Separated `Host / IP` and `Port` fields** in both Add Site and Modify Site forms.
- **Editable Reference Targets & Custom DNS (`[R]`):** Customize WAN reference targets (`update_reference`), DNS test domain, and explicit DNS server IP (`dns_server` via `update_dns_settings` and RFC 1035 queries), persisted in `config.json`.
- **Rotating simultaneous outage audio:** Distinct sine-wave `SITE_DOWN` double-pulse (`440/330 Hz`) that alternates in rotation with `CONTINUITY_PULSE` when both base WAN/DNS and unmuted custom sites are down.

### Changed
- Stabilized header-only Visual Alert: solid non-blinking 3-line/2-line banner (`▲ ALERTA: CAÍDA DE RED DETECTADA` / `● CONEXIÓN RESTABLECIDA`) with zero layout jump and 3.5 s recovery hold.
- Halved inter-repetition audio silence (`450 ms` on `INTERNET_DOWN`/`CONTINUITY_PULSE`, `600 ms` on `INTERNET_RECOVERED`, `400 ms` on `SITE_DOWN`).
- Restored full descriptive hotkey labels in the 3×4 grid (`[A] Add Host`, `[E] Edit Host`, `[D] Delete Host`, `[M] Mute Audio`, `[V] Visual Alert`, `[R] Refs / DNS`).

## [1.1.0] - 2026-12-25

### Added
- Modular Python package architecture (`netprobe/`) with strict separation (`cli -> tui -> core -> models`) and zero `rich` imports outside `netprobe/tui/`.
- Decoupled `ContinuityMonitor` snapshot publishing via `on_update` callbacks and `event_queue`.
- Corporate monochromatic-with-semantic-accents Rich App Shell (`render_shell`) with centered ASCII emblem, single `[v1.1.0]` title badge, 3×3 aligned hotkey grid, and OSC 8 clickable links (`Website` / `LinkedIn`).
- Real-time latency sparkline chart (`0ms`/max scale, 60 samples, min/avg/loss) and adaptive Recent Activity feed.
- Exclusive submenu views (`[I]` vertical checkbox interface selector, `[A]` 4-field Add Site form, `[D]` Remove Site, `[C]` Credits).
- Non-shifting 3-second toast notifications in the status bar.
- Differentiated 16-bit PCM WAV synthesis (`wave`) with 10 ms fade-in/fade-out: triangular double-pulse for `INTERNET_DOWN` / `CONTINUITY_PULSE` and pure sine double-pulse for `INTERNET_RECOVERED`.
- Package-aware `--audit` and `--decompile` verification across all 15 modules.

### Changed
- Replaced `rounds`/`ROUNDED` inner sub-panels with flat `Rule` dividers to fit standard 28–30 row terminals cleanly.
- Updated `README.md` and added `docs/USER_MANUAL.md`, `CHANGELOG.md`, `SECURITY.md`, `CLAUDE.md`, and `.cursorrules`.

## [1.0.0] - 2026-12-25

### Added
- Initial release of `netprobe` with parallel TCP/ICMP/DNS/Gateway probing, debounce state machine, simultaneous multi-interface binding, bilingual `EN`/`ES` TUI, rotating `outages.csv`, and built-in `--audit` / `--decompile` flags.
