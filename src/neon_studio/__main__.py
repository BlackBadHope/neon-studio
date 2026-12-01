"""Allow running Neon Studio via `python -m neon_studio`."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
