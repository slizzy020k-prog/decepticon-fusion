#!/usr/bin/env python3
"""Run local retrieval evaluations over the versioned synthetic corpus."""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path
from typing import Any

import psutil

from decepticon_fusion.hardware import HardwareDetector
from decepticon_fusion.knowledge import (
    KnowledgeError,
    KnowledgeStore,
    evaluate_local_corpus_retrieval,
)
from decepticon_fusion.knowledge_api import evaluate_local_corpus_answers, local_embedder
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.paths import default_workspace_path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = ROOT / "packages" / "decepticon" / "tests" / "fixtures" / "defensive_retrieval_v1"


def load_corpus(
    split: str = "development",
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    if split not in {"development", "heldout"}:
        raise KnowledgeError(f"Unsupported evaluation split: {split}")
    development = json.loads((FIXTURE_ROOT / "evaluation.json").read_text(encoding="utf-8"))
    metadata = development["corpus_metadata"]
    documents = []
    for path in sorted((FIXTURE_ROOT / "documents").glob("REF-*.md")):
        documents.append(
            {
                "filename": path.name,
                "content": path.read_text(encoding="utf-8"),
            }
        )
    if len(documents) != 50 or len(development["questions"]) != 150:
        raise KnowledgeError("The development corpus must contain 50 documents and 150 questions")
    if split == "development":
        return metadata, documents, development["questions"]

    heldout = json.loads((FIXTURE_ROOT / "evaluation_holdout.json").read_text(encoding="utf-8"))
    questions = heldout.get("questions")
    if (
        heldout.get("split") != "heldout"
        or heldout.get("question_count") != 36
        or not isinstance(questions, list)
        or len(questions) != 36
    ):
        raise KnowledgeError("The held-out question manifest is invalid")
    development_ids = {item.get("question_id") for item in development["questions"]}
    development_text = {
        " ".join(item.get("question", "").casefold().split()) for item in development["questions"]
    }
    heldout_ids = {item.get("question_id") for item in questions}
    heldout_text = {" ".join(item.get("question", "").casefold().split()) for item in questions}
    if development_ids & heldout_ids or development_text & heldout_text:
        raise KnowledgeError("Held-out questions must not duplicate development questions or ids")

    document_names = {item["filename"] for item in documents}
    for question in questions:
        for reference in question.get("relevant_documents", []):
            if reference.get("document") not in document_names:
                raise KnowledgeError("The held-out manifest references a missing corpus document")
    return metadata, documents, questions


def system_snapshot() -> dict[str, Any]:
    hardware = HardwareDetector.detect(str(FIXTURE_ROOT))
    return {
        "os": hardware.os_name,
        "cpu_cores": hardware.cpu_cores,
        "ram_total_gb": hardware.total_ram_gb,
        "ram_available_gb": hardware.available_ram_gb,
        "gpu_name": hardware.gpu_name,
        "vram_total_mb": hardware.dedicated_vram_mb,
        "vram_used_mb": hardware.used_vram_mb,
        "vram_free_mb": hardware.free_vram_mb,
        "gpu_utilization_percent": hardware.gpu_utilization_percent,
        "process_rss_mb": round(psutil.Process().memory_info().rss / (1024**2), 1),
        "python": platform.python_version(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=("keyword", "semantic", "both"),
        default="keyword",
        help="Run keyword baseline, local-embedding evaluation, or both.",
    )
    parser.add_argument(
        "--split",
        choices=("development", "heldout"),
        default="development",
        help="Choose the fixed development set or the separate held-out query set.",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=default_workspace_path(),
        help="Private Fusion workspace used only to read a configured local embeddings role.",
    )
    parser.add_argument(
        "--model-answers",
        action="store_true",
        help=(
            "Explicitly generate answers with an already-installed local chat model and "
            "measure citation-ID and abstention proxies."
        ),
    )
    args = parser.parse_args()
    if args.model_answers and args.mode == "both":
        parser.error("--model-answers requires --mode keyword or --mode semantic")

    metadata, documents, questions = load_corpus(args.split)
    dataset_name = "decepticon-synthetic-defensive-v1"
    store = KnowledgeStore(":memory:")
    control_plane: DecepticonFusionControlPlane | None = None
    try:
        for document in documents:
            store.import_document(
                dataset_name,
                document["filename"],
                document["content"],
                licence="Apache-2.0",
                source_url=metadata["source_url"],
                licence_url=metadata["licence_url"],
                provenance_note=metadata["provenance"],
                licence_reviewed=True,
            )

        selected: tuple[Any, str] | None = None
        embedding_index_ms: float | None = None
        if args.mode in {"semantic", "both"} or args.model_answers:
            control_plane = DecepticonFusionControlPlane(args.workspace)
        if args.mode in {"semantic", "both"}:
            assert control_plane is not None
            selected = local_embedder(control_plane)
            if selected is None:
                raise KnowledgeError(
                    "No local embeddings model is assigned in this Fusion workspace. "
                    "Select an already installed model; this script never downloads models."
                )
            embed, model = selected
            dataset_id = store.list_datasets()[0]["id"]
            indexing_started = time.perf_counter()
            store.begin_embedding(dataset_id, model)
            store.run_embedding(dataset_id, embed)
            embedding_index_ms = (time.perf_counter() - indexing_started) * 1000
            state = store.list_datasets()[0]
            if state["embed_error"] or state["pending_chunks"]:
                raise KnowledgeError(
                    state["embed_error"] or "Local embedding index did not complete"
                )

        reports: dict[str, Any] = {}
        if args.mode in {"keyword", "both"}:
            reports["keyword"] = evaluate_local_corpus_retrieval(
                store,
                dataset_names=[dataset_name],
                questions=questions,
                corpus_metadata=metadata,
            )
            baseline = evaluate_local_corpus_retrieval(
                store,
                dataset_names=[dataset_name],
                questions=questions,
                corpus_metadata=metadata,
                apply_keyword_threshold=False,
            )
            comparison_metrics = (
                "top1_accuracy",
                "precision_at_3",
                "recall_at_3",
                "mean_reciprocal_rank",
                "unanswerable_false_positive_rate",
            )
            reports["keyword"]["keyword_threshold_comparison"] = {
                "question_count": len(questions),
                "before": {
                    **{key: baseline[key] for key in comparison_metrics},
                    "by_test_type": baseline["by_test_type"],
                },
                "after": {
                    **{key: reports["keyword"][key] for key in comparison_metrics},
                    "by_test_type": reports["keyword"]["by_test_type"],
                },
                "note": (
                    "Before disables the keyword evidence filter; after applies the documented "
                    "one-term minimum and 15% query coverage threshold. Both score the same fixture."
                ),
            }
        if args.mode in {"semantic", "both"} and selected:
            embed, model = selected
            reports["semantic"] = evaluate_local_corpus_retrieval(
                store,
                dataset_names=[dataset_name],
                questions=questions,
                corpus_metadata=metadata,
                embed=embed,
                embed_model=model,
                embedding_index_ms=embedding_index_ms,
            )
        if args.model_answers:
            if control_plane is None:
                raise KnowledgeError(
                    "Local model evaluation requires an initialized Fusion workspace"
                )
            embed, embed_model = selected if selected else (None, None)
            answer_report = evaluate_local_corpus_answers(
                control_plane,
                store,
                dataset_names=[dataset_name],
                questions=questions,
                embed=embed,
                embed_model=embed_model,
            )
            reports[args.mode]["model_answers"] = answer_report
            reports[args.mode]["citation_accuracy"] = {
                "status": "measured_proxy",
                "report_key": "model_answers.citation_metrics",
                "manual_source_support_review": "required",
            }
            reports[args.mode]["unsupported_answer_frequency"] = {
                "status": "measured_proxy",
                "report_key": "model_answers.abstention_metrics",
                "automated_abstention_check": "heuristic proxy",
            }
        for report in reports.values():
            report["evaluation_split"] = args.split
            report["question_count"] = len(questions)
            report["benchmark"]["system"] = system_snapshot()
        print(json.dumps({"evaluations": reports}, ensure_ascii=False, indent=2))
        return 0
    except (KnowledgeError, OSError, ValueError, RuntimeError) as exc:
        print(f"Local retrieval evaluation failed: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()
        if control_plane is not None:
            control_plane.close()


if __name__ == "__main__":
    raise SystemExit(main())
