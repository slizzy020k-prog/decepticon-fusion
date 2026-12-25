"""Packaged Windows application entry point."""

from __future__ import annotations

from decepticon_fusion.cli import main as cli_main
from decepticon_fusion.paths import default_workspace_path


def main() -> int:
    return cli_main(
        [
            "--workspace",
            str(default_workspace_path()),
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "8765",
            "--open-browser",
        ]
    )


if __name__ == "__main__":
    raise SystemExit(main())
