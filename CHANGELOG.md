# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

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
- Updated `README.md` and added `docs/USER_MANUAL.md`, `CHANGELOG.md`, `SECURITY.md`, `CLAUDE.md`, and `.cursorrules` per ICG Documentation Style Guide.

## [1.0.0] - 2026-12-25

### Added
- Initial release of `netprobe` with parallel TCP/ICMP/DNS/Gateway probing, debounce state machine, simultaneous multi-interface binding, bilingual `EN`/`ES` TUI, rotating `outages.csv`, and built-in `--audit` / `--decompile` flags.
