"""Module entry point for `python -m netprobe`."""

from __future__ import annotations

from netprobe import _emit_attach_alert_splash
from netprobe.cli import main

if __name__ == "__main__":
    _emit_attach_alert_splash()
    raise SystemExit(main())
