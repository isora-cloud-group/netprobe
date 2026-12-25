# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0/).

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
