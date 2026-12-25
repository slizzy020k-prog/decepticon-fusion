"""``python -m decepticon.cli fusion`` — Unified Fusion operations CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from decepticon_core.fusion.contracts import FrameworkOrigin
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.pentestagent_adapter import BUILTIN_PLAYBOOKS
from decepticon_fusion.shannon_adapter import ShannonWorkerAdapter


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="decepticon-cli fusion")
    parser.add_argument(
        "--workspace",
        default=".decepticon-fusion",
        help="Workspace directory for fusion state",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show registered agents, playbooks, and memory backend")

    p_eng = sub.add_parser("init-engagement", help="Create an engagement with fail-closed scope")
    p_eng.add_argument("--name", required=True)
    p_eng.add_argument("--target", action="append", required=True)
    p_eng.add_argument("--exclude", action="append", default=[])
    p_eng.add_argument("--enable-active", action="store_true")

    p_mem = sub.add_parser("memory-search", help="Search persistent fusion memory")
    p_mem.add_argument("query")
    p_mem.add_argument("--namespace", default=None)

    p_srv = sub.add_parser("serve", help="Launch the Decepticon Fusion dashboard server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)
    cp = DecepticonFusionControlPlane(Path(args.workspace))
    try:
        cp.register_agent(ShannonWorkerAdapter())
        if args.cmd == "status":
            payload = {
                "product": "Decepticon",
                "origin": FrameworkOrigin.DECEPTICON.value,
                "memory_backend": cp.memory.backend_name,
                "agents": [d.model_dump(mode="json") for d in cp.agents.list_descriptors()],
                "playbooks": sorted(BUILTIN_PLAYBOOKS.keys()),
            }
            print(json.dumps(payload, indent=2))
            return 0
        if args.cmd == "init-engagement":
            eng, manifest = cp.create_engagement(
                name=args.name,
                authorised_targets=args.target,
                excluded_targets=args.exclude,
                active_capabilities_enabled=args.enable_active,
            )
            print(
                json.dumps(
                    {
                        "engagement": eng.model_dump(mode="json"),
                        "manifest": manifest.model_dump(mode="json"),
                    },
                    indent=2,
                )
            )
            return 0
        if args.cmd == "memory-search":
            hits = cp.memory.search(args.query, namespace=args.namespace)
            print(
                json.dumps(
                    [
                        {
                            "memory_id": e.memory_id,
                            "namespace": e.namespace,
                            "trusted": e.trusted,
                            "score": round(s, 4),
                            "content": e.content,
                        }
                        for e, s in hits
                    ],
                    indent=2,
                )
            )
            return 0
        if args.cmd == "serve":
            import uvicorn
            from decepticon_fusion.dashboard import create_dashboard_app

            app = create_dashboard_app(cp)
            uvicorn.run(app, host=args.host, port=args.port)
            return 0
    finally:
        cp.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
