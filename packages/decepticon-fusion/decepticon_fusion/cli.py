"""Local-first command line entry point for Decepticon Fusion."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import threading
import time
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from decepticon_core.fusion.contracts import FrameworkOrigin
from decepticon_fusion.api_spec import MAX_SPEC_CHARS, SpecParseError, analyze_spec
from decepticon_fusion.backup import create_workspace_backup, restore_workspace_backup
from decepticon_fusion.defense import analyze_log
from decepticon_fusion.knowledge import MAX_DOCUMENT_BYTES, KnowledgeError
from decepticon_fusion.knowledge_api import search_knowledge
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.paths import default_workspace_path
from decepticon_fusion.pentestagent_adapter import BUILTIN_PLAYBOOKS
from decepticon_fusion.shannon_adapter import ShannonWorkerAdapter


def _browser_url(host: str, port: int) -> str:
    if host in {"", "0.0.0.0"}:
        host = "127.0.0.1"
    elif host == "::":
        host = "::1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{port}"


def _is_loopback_host(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _open_browser_when_ready(server: Any, url: str) -> None:
    while not server.started and not server.should_exit:
        time.sleep(0.05)
    if server.started:
        try:
            opened = webbrowser.open(url, new=2)
        except Exception:
            opened = False
        if not opened:
            print(f"Open the Fusion dashboard in your browser: {url}", flush=True)


def _knowledge_command(cp: DecepticonFusionControlPlane, args: argparse.Namespace) -> int:
    def read(path: str) -> str:
        if Path(path).stat().st_size > MAX_DOCUMENT_BYTES:
            raise KnowledgeError("File exceeds the 5 MiB limit")
        return Path(path).read_text(encoding="utf-8-sig", errors="replace")

    try:
        if args.kb_cmd == "list":
            payload: Any = cp.knowledge.list_datasets()
        elif args.kb_cmd == "import":
            payload = cp.knowledge.import_document(
                args.dataset,
                Path(args.file).name,
                read(args.file),
                licence=args.licence,
                source_url=args.source_url,
                licence_url=args.licence_url,
                provenance_note=args.provenance_note,
                licence_reviewed=args.licence_reviewed,
            )
        elif args.kb_cmd == "search":
            payload = search_knowledge(cp, args.query)
        elif args.kb_cmd == "delete":
            payload = {"deleted": cp.knowledge.delete_dataset(args.dataset_id)}
        else:
            payload = analyze_log(read(args.file))
    except (OSError, ValueError) as exc:
        print(f"Knowledge base request failed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="decepticon-fusion")
    parser.add_argument(
        "--workspace",
        default=str(default_workspace_path()),
        help="Local directory for Fusion state (defaults to the OS user data directory)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show registered agents, playbooks, and memory backend")

    p_eng = sub.add_parser("init-engagement", help="Create an engagement with fail-closed scope")
    p_eng.add_argument("--name", required=True)
    p_eng.add_argument("--target", action="append", required=True)
    p_eng.add_argument("--exclude", action="append", default=[])
    p_eng.add_argument("--enable-active", action="store_true")

    p_mem = sub.add_parser("memory-search", help="Search persistent Fusion memory")
    p_mem.add_argument("query")
    p_mem.add_argument("--namespace", default=None)

    p_spec = sub.add_parser(
        "analyze-api-spec", help="Inventory an OpenAPI, Swagger or Postman file offline"
    )
    p_spec.add_argument("file")

    p_kb = sub.add_parser("knowledge", help="Manage the local knowledge base")
    kb = p_kb.add_subparsers(dest="kb_cmd", required=True)
    kb.add_parser("list", help="List imported datasets")
    kb_import = kb.add_parser("import", help="Import one local text document")
    kb_import.add_argument("file")
    kb_import.add_argument("--dataset", required=True)
    kb_import.add_argument("--licence", required=True)
    kb_import.add_argument("--source-url", default="")
    kb_import.add_argument("--licence-url", default="")
    kb_import.add_argument("--provenance-note", default="")
    kb_import.add_argument("--licence-reviewed", action="store_true")
    kb_search = kb.add_parser("search", help="Search with source citations")
    kb_search.add_argument("query")
    kb_delete = kb.add_parser("delete", help="Delete a dataset by id")
    kb_delete.add_argument("dataset_id", type=int)
    kb_log = kb.add_parser("analyze-log", help="Rule-based triage of a local log file")
    kb_log.add_argument("file")

    p_backup = sub.add_parser("backup", help="Create a local, integrity-checked workspace backup")
    p_backup.add_argument("--output", default=None, help="Destination zip path")

    p_restore = sub.add_parser("restore", help="Restore a backup into a new or empty directory")
    p_restore.add_argument("--archive", required=True, help="Backup zip path")
    p_restore.add_argument("--destination", required=True, help="New or empty workspace directory")
    p_restore.add_argument(
        "--max-uncompressed-gib",
        type=int,
        default=10,
        help="Maximum extracted archive size (default: 10 GiB)",
    )

    p_srv = sub.add_parser("serve", help="Launch the local Fusion dashboard")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--open-browser", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "serve" and not _is_loopback_host(args.host):
        parser.error("remote dashboard binding is disabled; use localhost or a loopback IP")
    if args.cmd == "analyze-api-spec":
        try:
            with open(args.file, encoding="utf-8-sig") as handle:
                text = handle.read(MAX_SPEC_CHARS + 1)
            print(json.dumps(analyze_spec(text), indent=2))
        except (OSError, UnicodeError, SpecParseError) as exc:
            print(f"Cannot analyze specification: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.cmd == "restore":
        restored = restore_workspace_backup(
            args.archive,
            args.destination,
            max_uncompressed_bytes=args.max_uncompressed_gib * 1024**3,
        )
        print(json.dumps({"restored_workspace": str(restored)}, indent=2))
        return 0

    cp = DecepticonFusionControlPlane(Path(args.workspace))
    try:
        cp.register_agent(ShannonWorkerAdapter())
        if args.cmd == "status":
            payload = {
                "product": "Decepticon Fusion",
                "origin": FrameworkOrigin.DECEPTICON.value,
                "workspace": str(cp.workspace_dir),
                "privacy_mode": cp.egress.mode.value,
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
                            "memory_id": entry.memory_id,
                            "namespace": entry.namespace,
                            "trusted": entry.trusted,
                            "score": round(score, 4),
                            "content": entry.content,
                        }
                        for entry, score in hits
                    ],
                    indent=2,
                )
            )
            return 0
        if args.cmd == "knowledge":
            return _knowledge_command(cp, args)
        if args.cmd == "backup":
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            output = Path(args.output) if args.output else cp.layout.backups / f"Fusion-{stamp}.zip"
            archive = create_workspace_backup(cp.workspace_dir, output)
            print(json.dumps({"backup": str(archive), "bytes": archive.stat().st_size}, indent=2))
            return 0
        if args.cmd == "serve":
            import uvicorn

            from decepticon_fusion.dashboard import create_dashboard_app

            app = create_dashboard_app(cp)
            try:
                if args.open_browser:
                    server = uvicorn.Server(
                        uvicorn.Config(
                            app,
                            host=args.host,
                            port=args.port,
                            access_log=False,
                        )
                    )
                    threading.Thread(
                        target=_open_browser_when_ready,
                        args=(server, _browser_url(args.host, args.port)),
                        daemon=True,
                    ).start()
                    server.run()
                else:
                    uvicorn.run(app, host=args.host, port=args.port, access_log=False)
            except KeyboardInterrupt:
                return 0
            return 0
    finally:
        cp.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
