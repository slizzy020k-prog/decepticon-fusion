"""Packaged Windows application entry point."""

from __future__ import annotations

import argparse

from decepticon_fusion.cli import main as cli_main
from decepticon_fusion.paths import default_workspace_path


def main() -> int:
    parser = argparse.ArgumentParser(prog="DecepticonFusion")
    parser.add_argument(
        "--workspace",
        default=str(default_workspace_path()),
        help="Local directory for Fusion data (defaults to the Windows user data directory)",
    )
    args = parser.parse_args()
    return cli_main(
        [
            "--workspace",
            args.workspace,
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
