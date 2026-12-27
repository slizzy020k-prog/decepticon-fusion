from __future__ import annotations

import sys
from pathlib import Path

from decepticon_fusion import desktop


def test_desktop_entrypoint_uses_the_selected_workspace(
    monkeypatch, tmp_path: Path
) -> None:
    workspace = tmp_path / "private workspace"
    captured: list[str] = []

    monkeypatch.setattr(sys, "argv", ["DecepticonFusion", "--workspace", str(workspace)])
    monkeypatch.setattr(desktop, "cli_main", lambda args: captured.extend(args) or 0)

    assert desktop.main() == 0
    assert captured[:3] == ["--workspace", str(workspace), "serve"]
