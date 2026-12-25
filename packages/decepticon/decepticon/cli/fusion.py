"""Compatibility import for ``python -m decepticon.cli fusion``."""

from decepticon_fusion.cli import main

__all__ = ["main"]


if __name__ == "__main__":
    raise SystemExit(main())
