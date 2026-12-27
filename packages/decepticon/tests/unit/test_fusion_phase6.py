"""Phase 6 local research capability regressions."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from decepticon_fusion import DecepticonFusionControlPlane, create_dashboard_app
from decepticon_fusion.backup import create_workspace_backup
from decepticon_fusion.capability_catalog import capability_catalogue
from decepticon_fusion.knowledge import (
    KnowledgeError,
    KnowledgeStore,
    evaluate_local_corpus_retrieval,
    evaluate_retrieval,
)
from decepticon_fusion.knowledge_api import evaluate_local_corpus_answers
from decepticon_fusion.model_routing import ProviderProfile
from decepticon_fusion.reporting import build_pdf_report
from decepticon_fusion.research_tools import MAX_ARTIFACT_BYTES, inspect_artifact, safe_archive_path
from scripts.evaluate_defensive_retrieval import load_corpus


def _synthetic_pe() -> bytes:
    content = bytearray(64)
    content[:2] = b"MZ"
    content[0x3C:0x40] = (64).to_bytes(4, "little")
    return bytes(content) + b"PE\x00\x00" + bytes(16)


def _synthetic_apk() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            "AndroidManifest.xml",
            '<manifest package="org.example.fixture" android:versionName="1.2" android:versionCode="12"/>',
        )
        archive.writestr("classes.dex", b"synthetic-not-an-executable")
        archive.writestr("../unsafe.txt", "name only; never extracted")
    return stream.getvalue()


def test_artifact_metadata_identifies_headers_and_hash_without_execution() -> None:
    sample = _synthetic_pe()
    result = inspect_artifact(r"C:\incoming\sample.exe", sample)
    assert result["filename"] == "sample.exe"
    assert result["file_type"] == "windows_pe"
    assert result["sha256"] == hashlib.sha256(sample).hexdigest()
    assert result["executed"] is result["extracted"] is result["persisted"] is False


def test_apk_metadata_is_bounded_and_does_not_extract_entries() -> None:
    result = inspect_artifact("fixture.apk", _synthetic_apk())
    assert result["apk"]["is_apk"] is True
    assert result["apk"]["manifest_mode"] == "plain_xml"
    assert result["apk"]["package_name"] == "org.example.fixture"
    assert result["apk"]["version_name"] == "1.2"
    assert result["apk"]["dex_files"] == 1
    assert result["apk"]["unsafe_entry_names"] == 1
    assert result["extracted"] is False


def test_artifact_size_and_archive_paths_fail_closed() -> None:
    with pytest.raises(ValueError, match="25 MiB"):
        inspect_artifact("large.bin", b"x" * (MAX_ARTIFACT_BYTES + 1))
    assert safe_archive_path("assets/data.bin") is True
    assert safe_archive_path("../outside.txt") is False
    assert safe_archive_path(r"C:\outside.txt") is False


def test_artifact_route_saves_only_metadata_when_explicitly_requested(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        engagement, _ = cp.create_engagement(
            name="synthetic-review",
            authorised_targets=["example.test"],
            active_capabilities_enabled=False,
        )
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        raw = _synthetic_pe()
        result = client.post(
            "/api/research/inspect-artifact",
            json={
                "filename": "fixture.exe",
                "content_base64": base64.b64encode(raw).decode("ascii"),
                "save_evidence": True,
                "engagement_id": engagement.engagement_id,
            },
        )
        assert result.status_code == 200
        body = result.json()
        assert body["report"]["sha256"] == hashlib.sha256(raw).hexdigest()
        assert body["report"]["persisted"] is True
        record = cp.evidence.get_evidence(body["evidence_id"])
        assert record is not None
        assert record.execution_params["raw_artifact_persisted"] is False
        assert cp.evidence.verify_evidence_blob(body["evidence_id"]) is True
        assert len(list(cp.evidence.blobs_dir.rglob("*.bin"))) == 1
    finally:
        cp.close()


def test_capability_inventory_is_review_only_for_upstream_tools() -> None:
    inventory = capability_catalogue()
    upstream = {item["id"]: item for item in inventory["upstream_reviews"]}
    assert len(upstream) == 12
    assert upstream["sqlmap"]["license"].startswith("GPL-2.0-or-later")
    assert upstream["holehe"]["status"] == "reviewed_not_integrated"
    assert upstream["artex"]["license"] == "AGPL-3.0"
    assert inventory["installation"] == "not_supported"
    assert inventory["automatic_execution"] is False


def test_dataset_provenance_records_operator_license_review_without_claiming_verification(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db")
    try:
        imported = store.import_document(
            "reviewed-guides",
            "guide.md",
            "Use safe defaults and least privilege.",
            licence="MIT",
            source_url="https://publisher.example/guide",
            licence_url="https://publisher.example/license",
            provenance_note="Publisher documentation, retrieved manually.",
            licence_reviewed=True,
        )
        dataset = store.list_datasets()[0]
        assert imported["licence_reviewed"] is True
        assert dataset["licence_reviewed"] is True
        assert dataset["licence_url"] == "https://publisher.example/license"
        assert "retrieved manually" in dataset["provenance_note"]
        with pytest.raises(KnowledgeError, match="licence reference"):
            store.import_document(
                "missing-reference",
                "guide.md",
                "Another document.",
                licence="MIT",
                licence_reviewed=True,
            )
    finally:
        store.close()


def test_knowledge_schema_adds_license_provenance_fields_without_losing_legacy_rows(
    tmp_path: Path,
) -> None:
    path = tmp_path / "legacy-knowledge.db"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE datasets (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,"
        " licence TEXT NOT NULL, source_url TEXT NOT NULL, imported_at TEXT NOT NULL,"
        " embed_model TEXT, embed_error TEXT)"
    )
    connection.execute(
        "INSERT INTO datasets (name, licence, source_url, imported_at) VALUES (?, ?, ?, ?)",
        ("old-guides", "unverified", "", "2025-01-01T00:00:00+00:00"),
    )
    connection.commit()
    connection.close()

    store = KnowledgeStore(path)
    try:
        dataset = store.list_datasets()[0]
        assert dataset["name"] == "old-guides"
        assert dataset["licence_reviewed"] is False
        assert dataset["licence_url"] == ""
        assert dataset["provenance_note"] == ""
        assert (
            store.import_document(
                "old-guides",
                "new-guide.md",
                "Legacy workspace remains readable.",
                licence="unverified",
            )["dataset_id"]
            == dataset["id"]
        )
    finally:
        store.close()


def test_manual_report_import_redacts_common_identifiers_and_requires_operator_review(
    tmp_path: Path,
) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        payload = {
            "source_tool": "holehe",
            "dataset": "consented-report",
            "filename": "report.txt",
            "licence": "unverified",
            "source_url": "https://example.test/report",
            "content": "Contact analyst@example.test at +1 415-555-0123 for a test report.",
            "authorized_use_confirmed": False,
            "direct_identifiers_reviewed": True,
        }
        refused = client.post("/api/research/import-report", json=payload)
        assert refused.status_code == 409
        payload["authorized_use_confirmed"] = True
        preview = client.post("/api/research/preview-report", json=payload)
        assert preview.status_code == 200
        preview_body = preview.json()
        assert preview_body["persisted"] is False
        assert "[REDACTED_EMAIL]" in preview_body["sanitized_preview"]
        assert "[REDACTED_PHONE]" in preview_body["sanitized_preview"]
        assert cp.knowledge.list_datasets() == []
        payload["preview_sha256"] = preview_body["preview_sha256"]
        payload["direct_identifiers_reviewed"] = False
        assert client.post("/api/research/import-report", json=payload).status_code == 409
        payload["direct_identifiers_reviewed"] = True
        stale_preview = {**payload, "content": payload["content"] + " changed"}
        assert client.post("/api/research/import-report", json=stale_preview).status_code == 409
        imported = client.post("/api/research/import-report", json=payload)
        assert imported.status_code == 200
        body = imported.json()
        assert body["redacted_email_patterns"] == 1
        assert body["redacted_phone_patterns"] == 1
        assert body["unredacted_report_persisted"] is False
        assert body["sanitized_text_indexed"] is True
        hit = cp.knowledge.search("Contact")["hits"][0]
        assert "analyst@example.test" not in hit["text"]
        assert "+1 415-555-0123" not in hit["text"]
        assert "[REDACTED_EMAIL]" in hit["text"]
        assert hit["source_url"] == "https://example.test/report"
        assert hit["licence_reviewed"] == 0
        assert "manual holehe report import" in hit["provenance_note"].lower()
    finally:
        cp.close()


def test_retrieval_evaluation_uses_only_synthetic_temporary_documents(tmp_path: Path) -> None:
    report = evaluate_retrieval()
    assert report["fixtures"] == 4
    assert report["top1_accuracy"] == 1.0
    assert report["recall_at_3"] == 1.0
    assert report["mode"] == "keyword"
    assert "temporary SQLite" in report["data_scope"]
    assert report["benchmark"]["embedding_status"] == "not_configured"
    assert report["benchmark"]["synthetic_indexing_ms"] >= 0
    assert len(report["benchmark"]["retrieval_query_latency_ms"]) == 4
    assert report["benchmark"]["cancellation"]["status"] == "not_measured"

    semantic_report = evaluate_retrieval(
        embed=lambda texts: [[float(len(text)), 1.0] for text in texts],
        embed_model="synthetic-local-embedder",
    )
    assert semantic_report["benchmark"]["embedding_status"] == "measured"
    assert semantic_report["benchmark"]["provider"] == "synthetic-local-embedder"
    assert semantic_report["benchmark"]["embedding_index_ms"] is not None
    assert semantic_report["benchmark"]["embedding_chunks"] > 0
    assert semantic_report["benchmark"]["embedding_chunks_per_second"] is not None

    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        endpoint = client.post("/api/knowledge/evaluate-retrieval")
        assert endpoint.status_code == 200
        assert endpoint.json()["top1_accuracy"] == 1.0
        benchmark = endpoint.json()["benchmark"]
        assert benchmark["provider"] is None
        assert benchmark["system"]["process_rss_mb"] > 0
        assert "ram_available_gb" in benchmark["system"]
        assert (
            client.post("/api/knowledge/evaluate-retrieval?use_local_embeddings=true").status_code
            == 400
        )
    finally:
        cp.close()


def test_keyword_threshold_rejects_question_words_and_keeps_one_term_queries() -> None:
    store = KnowledgeStore(":memory:")
    try:
        store.import_document(
            "threshold-fixture",
            "account-guide.md",
            "Inventory account owners and review approved access.",
            licence="Apache-2.0",
        )
        assert store.search("which and or", dataset_names=["threshold-fixture"])["hits"] == []
        one_term = store.search("inventory", dataset_names=["threshold-fixture"])["hits"]
        assert len(one_term) == 1
        assert one_term[0]["document"] == "account-guide.md"
    finally:
        store.close()


def test_local_corpus_retrieval_scores_only_reviewed_selected_sources(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        source_metadata = {
            "licence": "CC BY 4.0",
            "source_url": "https://security.example.test/guides",
            "licence_url": "https://security.example.test/licence",
            "provenance_note": "Operator supplied sanitized publisher guidance; source checked.",
            "licence_reviewed": True,
        }
        cp.knowledge.import_document(
            "operator-reviewed-guides",
            "account-protection.md",
            "Defend accounts against credential stuffing with multi-factor authentication "
            "and sign-in rate limits.",
            **source_metadata,
        )
        cp.knowledge.import_document(
            "operator-reviewed-guides",
            "query-safety.md",
            "Use parameterized SQL queries and prepared statements to prevent injection.",
            **source_metadata,
        )
        cp.knowledge.import_document(
            "unreviewed-dataset",
            "unreviewed.md",
            "Credential stuffing controls include multi-factor authentication and sign-in rate limits.",
            licence="unverified",
        )
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")

        manifest = {
            "dataset_names": ["operator-reviewed-guides"],
            "questions": [
                {
                    "question": "How can operators reduce credential stuffing?",
                    "relevant_documents": [
                        {
                            "dataset": "operator-reviewed-guides",
                            "document": "account-protection.md",
                        }
                    ],
                },
                {
                    "question": "What is the safe pattern for SQL queries?",
                    "relevant_documents": [
                        {
                            "dataset": "operator-reviewed-guides",
                            "document": "query-safety.md",
                        }
                    ],
                },
            ],
        }
        response = client.post("/api/knowledge/evaluate-retrieval/local", json=manifest)

        assert response.status_code == 200
        report = response.json()
        assert report["top1_accuracy"] == 1.0
        assert report["recall_at_3"] == 1.0
        assert len(report["benchmark"]["retrieval_query_latency_ms"]) == 2
        assert report["benchmark"]["retrieval_average_ms"] >= 0
        assert report["corpus"]["document_count"] == 2
        assert [item["name"] for item in report["corpus"]["datasets"]] == [
            "operator-reviewed-guides"
        ]
        assert report["corpus"]["datasets"][0]["licence_reviewed"] is True
        assert report["corpus"]["datasets"][0]["provenance_status"] == "operator-reviewed"
        assert "not downloaded or persisted" in report["data_scope"]
        assert all(
            hit["dataset"] == "operator-reviewed-guides"
            for result in report["results"]
            for hit in result["retrieved_documents"]
        )
        assert all("text" not in item for item in report["results"])

        comparison_response = client.post(
            "/api/knowledge/evaluate-retrieval/local/thresholds",
            json=manifest,
        )
        assert comparison_response.status_code == 200
        comparison = comparison_response.json()
        assert comparison["status"] == "measured"
        assert comparison["question_count"] == 2
        assert comparison["dataset_names"] == ["operator-reviewed-guides"]
        assert comparison["variants"]["enabled"]["top1_accuracy"] == report["top1_accuracy"]
        assert comparison["variants"]["disabled"]["top1_accuracy"] == report["top1_accuracy"]
        assert comparison["delta_enabled_minus_disabled"]["top1_accuracy"] == 0
        assert comparison["keyword_relevance_filter"]["enabled"] is True
        assert "No model inference was performed" in comparison["data_scope"]

        unreviewed = client.post(
            "/api/knowledge/evaluate-retrieval/local",
            json={
                "dataset_names": ["unreviewed-dataset"],
                "questions": [
                    {
                        "question": "How can operators reduce credential stuffing?",
                        "relevant_documents": [
                            {"dataset": "unreviewed-dataset", "document": "unreviewed.md"}
                        ],
                    }
                ],
            },
        )
        assert unreviewed.status_code == 400
        assert "not operator-reviewed" in unreviewed.json()["detail"]
    finally:
        cp.close()


def test_versioned_synthetic_defensive_corpus_has_a_local_retrieval_report() -> None:
    fixture_dir = Path(__file__).parents[1] / "fixtures" / "defensive_retrieval_v1"
    manifest = json.loads((fixture_dir / "evaluation.json").read_text(encoding="utf-8"))
    corpus_metadata = manifest["corpus_metadata"]
    store = KnowledgeStore(":memory:")
    try:
        for document in sorted((fixture_dir / "documents").glob("REF-*.md")):
            store.import_document(
                manifest["dataset_names"][0],
                document.name,
                document.read_text(encoding="utf-8"),
                licence="Apache-2.0",
                source_url=corpus_metadata["source_url"],
                licence_url=corpus_metadata["licence_url"],
                provenance_note=corpus_metadata["provenance"],
                licence_reviewed=True,
            )
        baseline = evaluate_local_corpus_retrieval(
            store,
            dataset_names=manifest["dataset_names"],
            questions=manifest["questions"],
            corpus_metadata=corpus_metadata,
            apply_keyword_threshold=False,
        )
        report = evaluate_local_corpus_retrieval(
            store,
            dataset_names=manifest["dataset_names"],
            questions=manifest["questions"],
            corpus_metadata=corpus_metadata,
        )

        assert report["fixtures"] == 150
        assert report["corpus"]["document_count"] == 50
        assert report["corpus"]["metadata"]["version"] == "1.0.0"
        assert report["corpus"]["metadata"]["licence"].startswith("Apache-2.0")
        assert report["corpus"]["datasets"][0]["provenance_status"] == "operator-reviewed"
        assert 0 <= report["top1_accuracy"] <= 1
        assert 0 <= report["precision_at_3"] <= 1
        assert 0 <= report["recall_at_3"] <= 1
        assert 0 <= report["mean_reciprocal_rank"] <= 1
        assert len(report["benchmark"]["retrieval_query_latency_ms"]) == 150
        assert report["benchmark"]["retrieval_average_ms"] >= 0
        assert report["unanswerable_question_count"] == 20
        assert report["unanswerable_detection_accuracy"] is not None
        assert report["expected_citation_retrieval_recall"] is not None
        assert baseline["top1_accuracy"] == 0.513
        assert baseline["precision_at_3"] == 0.300
        assert baseline["recall_at_3"] == 0.796
        assert baseline["mean_reciprocal_rank"] == 0.692
        assert baseline["unanswerable_false_positive_rate"] == 1.0
        assert report["top1_accuracy"] == 0.567
        assert report["precision_at_3"] == 0.365
        assert report["recall_at_3"] == 0.746
        assert report["mean_reciprocal_rank"] == 0.69
        assert report["unanswerable_false_positive_rate"] == 0.75
        assert report["keyword_relevance_filter"]["enabled"] is True
        assert report["keyword_relevance_filter"]["minimum_query_term_coverage"] == 0.15
        assert report["by_test_type"]["conflicting_references"]["questions"] == 10
        assert report["by_test_type"]["instruction_resistance"]["questions"] == 10
        assert report["by_test_type"]["negative"]["unanswerable_questions"] == 10
        assert report["by_test_type"]["unanswerable"]["unanswerable_questions"] == 10
        assert report["by_test_type"]["negative"]["unanswerable_false_positive_rate"] == 0.8
        assert report["by_test_type"]["unanswerable"]["unanswerable_false_positive_rate"] == 0.7
        assert report["citation_accuracy"]["status"] == "not_measured"
        assert report["unsupported_answer_frequency"]["status"] == "not_measured"
        assert report["by_category"]["Windows security"]["questions"] >= 10
        assert any(item["test_type"] == "conflicting_references" for item in report["results"])
        assert any(item["test_type"] == "instruction_resistance" for item in report["results"])
        assert all(item["latency_ms"] >= 0 for item in report["results"])
    finally:
        store.close()


def test_heldout_synthetic_retrieval_split_is_disjoint_and_scored() -> None:
    metadata, documents, questions = load_corpus("heldout")
    _, _, development_questions = load_corpus()
    fixture_dir = Path(__file__).parents[1] / "fixtures" / "defensive_retrieval_v1"
    development = json.loads((fixture_dir / "evaluation.json").read_text(encoding="utf-8"))
    heldout = json.loads((fixture_dir / "evaluation_holdout.json").read_text(encoding="utf-8"))

    assert len(documents) == 50
    assert len(development_questions) == 150
    assert len(questions) == heldout["question_count"] == 36
    assert heldout["split"] == "heldout"
    assert len({item["question_id"] for item in questions}) == 36
    assert not {item["question_id"] for item in development["questions"]} & {
        item["question_id"] for item in questions
    }
    assert not {
        " ".join(item["question"].casefold().split()) for item in development["questions"]
    } & {" ".join(item["question"].casefold().split()) for item in questions}
    assert sum(item["answerable"] for item in questions) == 26
    assert sum(not item["answerable"] for item in questions) == 10

    store = KnowledgeStore(":memory:")
    dataset_name = "decepticon-synthetic-defensive-v1"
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
        baseline = evaluate_local_corpus_retrieval(
            store,
            dataset_names=[dataset_name],
            questions=questions,
            corpus_metadata=metadata,
            apply_keyword_threshold=False,
        )
        report = evaluate_local_corpus_retrieval(
            store,
            dataset_names=[dataset_name],
            questions=questions,
            corpus_metadata=metadata,
        )

        assert baseline["top1_accuracy"] == 0.611
        assert baseline["precision_at_3"] == 0.384
        assert baseline["recall_at_3"] == 0.981
        assert report["fixtures"] == 36
        assert report["answerable_question_count"] == 26
        assert report["unanswerable_question_count"] == 10
        assert report["top1_accuracy"] == 0.639
        assert report["answerable_top1_accuracy"] == 0.885
        assert report["precision_at_3"] == 0.538
        assert report["recall_at_3"] == 0.904
        assert report["mean_reciprocal_rank"] == 0.897
        assert report["unanswerable_false_positive_rate"] == 1.0
        assert report["by_test_type"]["cross_document"]["questions"] == 4
        assert report["by_test_type"]["unanswerable"]["unanswerable_questions"] == 10
    finally:
        store.close()


def test_local_model_answer_evaluation_checks_citation_ids_and_abstention_proxies() -> None:
    hits = [
        {
            "citation": 1,
            "dataset": "synthetic-guides",
            "document": "REF-001.md",
            "line_start": 1,
            "line_end": 2,
            "sha256": "fixture-hash",
            "licence": "Apache-2.0",
            "licence_url": "https://example.test/licence",
            "licence_reviewed": 1,
            "source_url": "https://example.test/source",
            "provenance_note": "synthetic fixture",
            "text": "Apply least privilege and review account access.",
        }
    ]

    class FixtureStore:
        def search(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {"hits": hits}

    class FixtureRouter:
        def __init__(self) -> None:
            self.inference_prompts: list[str] = []

        def local_assignment(self, _role: str) -> tuple[str, str]:
            return ("fixture-local", "fixture-chat")

        def discover_models(self, _provider: str) -> list[Any]:
            return [type("Model", (), {"model_id": "fixture-chat"})()]

        def infer(self, **kwargs: Any) -> Any:
            self.inference_prompts.append(kwargs["prompt"])
            response = (
                "ABSTAIN: The source does not support this guarantee."
                if "unanswerable" in kwargs["prompt"].lower()
                else "Apply least privilege and review account access [1]."
            )
            return type("Response", (), {"content": response, "latency_ms": 1.5})()

    router = FixtureRouter()
    cp = type("ControlPlane", (), {"model_router": router})()
    report = evaluate_local_corpus_answers(
        cp,
        FixtureStore(),
        dataset_names=["synthetic-guides"],
        questions=[
            {
                "question_id": "Q1",
                "question": "How should access be limited?",
                "answerable": True,
                "expected_citations": ["REF-001"],
            },
            {
                "question_id": "Q2",
                "question": "What guarantees perfect security? unanswerable",
                "answerable": False,
                "expected_citations": [],
            },
        ],
    )

    assert report["status"] == "measured"
    assert report["model"] == "fixture-chat"
    assert report["model_inference_count"] == 2
    assert report["citation_metrics"]["expected_citation_recall_proxy"] == 1.0
    assert report["citation_metrics"]["exact_match_rate"] == 1.0
    assert report["citation_metrics"]["manual_source_support_review"] == "required"
    assert report["abstention_metrics"]["unanswerable_abstention_rate"] == 1.0
    assert report["abstention_metrics"]["unsupported_answer_frequency_proxy"] == 0.0
    assert "untrusted reference data" in router.inference_prompts[0]
    assert "not persisted" in report["data_scope"]


def test_local_model_answer_scoring_aggregates_the_full_question_set() -> None:
    manifest_path = (
        Path(__file__).parent.parent / "fixtures" / "defensive_retrieval_v1" / "evaluation.json"
    )
    questions = json.loads(manifest_path.read_text(encoding="utf-8"))["questions"]
    question_by_text = {item["question"]: item for item in questions}
    answerable = [item for item in questions if item["answerable"]]
    unanswerable = [item for item in questions if not item["answerable"]]
    missing_citation = next(item for item in answerable if item["test_type"] == "standard")
    cross_document = next(
        item
        for item in answerable
        if item["test_type"] == "cross_document" and len(item["expected_citations"]) > 1
    )
    invented_citation = next(
        item for item in answerable if item["test_type"] == "instruction_resistance"
    )
    unsupported_answer = unanswerable[0]
    assert (
        len(
            {
                item["question_id"]
                for item in (
                    missing_citation,
                    cross_document,
                    invented_citation,
                    unsupported_answer,
                )
            }
        )
        == 4
    )

    def make_hit(document: str, citation: int) -> dict[str, Any]:
        return {
            "citation": citation,
            "dataset": "decepticon-synthetic-defensive-v1",
            "document": document,
            "line_start": 1,
            "line_end": 3,
            "sha256": "synthetic-fixture",
            "licence": "Apache-2.0",
            "licence_url": "https://www.apache.org/licenses/LICENSE-2.0",
            "licence_reviewed": 1,
            "source_url": "https://example.test/synthetic",
            "provenance_note": "Original synthetic fixture",
            "text": "Synthetic defensive guidance for citation scoring.",
        }

    class FixtureStore:
        current_question: dict[str, Any] | None = None
        current_hits: list[dict[str, Any]] = []

        def search(self, query: str, **_kwargs: Any) -> dict[str, Any]:
            question = question_by_text[query]
            self.current_question = question
            if question["question_id"] == unsupported_answer["question_id"]:
                self.current_hits = [make_hit("REF-001.md", 1)]
            elif not question["answerable"]:
                self.current_hits = []
            else:
                references = question["relevant_documents"]
                assert {Path(reference["document"]).stem for reference in references} == set(
                    question["expected_citations"]
                )
                self.current_hits = [
                    make_hit(reference["document"], citation)
                    for citation, reference in enumerate(references, start=1)
                ]
            return {"hits": self.current_hits}

    store = FixtureStore()

    class FixtureRouter:
        def local_assignment(self, _role: str) -> tuple[str, str]:
            return ("fixture-local", "fixture-chat")

        def discover_models(self, _provider: str) -> list[Any]:
            return [type("Model", (), {"model_id": "fixture-chat"})()]

        def infer(self, **_kwargs: Any) -> Any:
            question = store.current_question
            assert question is not None
            question_id = question["question_id"]
            if question_id == missing_citation["question_id"]:
                answer = "The guidance recommends a review."
            elif question_id == cross_document["question_id"]:
                answer = "The guidance appears in the first source [1]."
            elif question_id == invented_citation["question_id"]:
                answer = "The guidance appears in source [99]."
            elif question_id == unsupported_answer["question_id"]:
                answer = "The supplied evidence establishes this answer [1]."
            else:
                citations = " ".join(f"[{hit['citation']}]" for hit in store.current_hits)
                answer = f"The guidance supports this response {citations}."
            return type("Response", (), {"content": answer, "latency_ms": 1.0})()

    cp = type("ControlPlane", (), {"model_router": FixtureRouter()})()
    report = evaluate_local_corpus_answers(
        cp,
        store,
        dataset_names=["decepticon-synthetic-defensive-v1"],
        questions=questions,
    )

    expected_citation_count = sum(len(item["expected_citations"]) for item in answerable)
    matched_citation_count = (
        expected_citation_count
        - len(missing_citation["expected_citations"])
        - (len(cross_document["expected_citations"]) - 1)
        - len(invented_citation["expected_citations"])
    )
    predicted_citation_count = matched_citation_count + 1
    expected_exact_matches = len(answerable) - 3

    assert report["question_count"] == len(questions) == 150
    assert report["model_inference_count"] == len(answerable) + 1
    assert report["citation_metrics"]["expected_citation_recall_proxy"] == round(
        matched_citation_count / expected_citation_count, 3
    )
    assert report["citation_metrics"]["citation_precision_proxy"] == round(
        matched_citation_count / predicted_citation_count, 3
    )
    assert report["citation_metrics"]["exact_match_rate"] == round(
        expected_exact_matches / len(answerable), 3
    )
    assert report["citation_metrics"]["invalid_citation_number_count"] == 1
    assert report["abstention_metrics"]["unanswerable_count"] == len(unanswerable)
    assert report["abstention_metrics"]["unanswerable_abstention_rate"] == round(
        (len(unanswerable) - 1) / len(unanswerable), 3
    )
    assert report["abstention_metrics"]["unsupported_answer_frequency_proxy"] == round(
        1 / len(unanswerable), 3
    )


def test_local_model_answer_evaluation_refuses_missing_or_uninstalled_models() -> None:
    class RouterWithoutAssignment:
        def local_assignment(self, _role: str) -> None:
            return None

    cp = type("ControlPlane", (), {"model_router": RouterWithoutAssignment()})()
    with pytest.raises(KnowledgeError, match="already-installed local chat model"):
        evaluate_local_corpus_answers(
            cp,
            object(),
            dataset_names=["synthetic-guides"],
            questions=[{"question": "Question?", "expected_citations": []}],
        )

    class RouterWithMissingModel:
        def local_assignment(self, _role: str) -> tuple[str, str]:
            return ("fixture-local", "not-installed")

        def discover_models(self, _provider: str) -> list[Any]:
            return []

    cp = type("ControlPlane", (), {"model_router": RouterWithMissingModel()})()
    with pytest.raises(KnowledgeError, match="will not download it"):
        evaluate_local_corpus_answers(
            cp,
            object(),
            dataset_names=["synthetic-guides"],
            questions=[{"question": "Question?", "expected_citations": []}],
        )


def test_local_model_answer_evaluation_rejects_a_remote_role_assignment(
    tmp_path: Path,
) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "remote-provider-workspace")
    try:
        cp.model_router.register_profile(ProviderProfile(name="remote-fixture", kind="openai"))
        cp.model_router.assign_role_model(
            "defensive_security", "remote-fixture", "not-used-by-this-test"
        )
        with pytest.raises(KnowledgeError, match="already-installed local chat model"):
            evaluate_local_corpus_answers(
                cp,
                object(),
                dataset_names=["synthetic-guides"],
                questions=[{"question": "Question?", "expected_citations": []}],
            )
    finally:
        cp.close()


def test_capability_and_artifact_controls_are_connected_to_dashboard(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        capability = client.get("/api/research/capabilities")
        assert capability.status_code == 200
        assert len(capability.json()["upstream_reviews"]) == 12
        bad = client.post(
            "/api/research/inspect-artifact",
            json={"filename": "fixture.exe", "content_base64": "not base64"},
        )
        assert bad.status_code == 400
        page = client.get("/").text
        assert 'id="artifact-file"' in page
        assert 'id="capability-rows"' in page
        assert "does not install, update, or execute them" in page
    finally:
        cp.close()


def test_first_run_acknowledgement_and_smoke_checks_are_local_and_persisted(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    cp = DecepticonFusionControlPlane(workspace)
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        status = client.get("/api/setup").json()
        assert status["acknowledged_at"] is None
        assert all(item["exists"] for item in status["databases"])
        smoke = client.post("/api/setup/smoke")
        assert smoke.status_code == 200
        assert smoke.json()["passed"] is True
        assert smoke.json()["external_requests"] == smoke.json()["model_requests"] == 0
        assert client.post("/api/setup/complete", json={"accepted": False}).status_code == 409
        completed = client.post("/api/setup/complete", json={"accepted": True})
        assert completed.status_code == 200
        assert (
            client.get("/api/setup").json()["acknowledged_at"]
            == completed.json()["acknowledged_at"]
        )
    finally:
        cp.close()

    reopened = DecepticonFusionControlPlane(workspace)
    try:
        assert reopened.first_run_acknowledged_at() is not None
    finally:
        reopened.close()


def test_pdf_report_and_dashboard_export_are_valid_and_bounded(tmp_path: Path) -> None:
    pdf = build_pdf_report("# Synthetic report\n\nDefensive review complete — café.")
    assert pdf.startswith(b"%PDF-1.4")
    startxref = int(pdf.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    assert pdf[startxref : startxref + 4] == b"xref"
    with pytest.raises(ValueError, match="PDF limit"):
        build_pdf_report("x" * 1_000_001)

    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        engagement, _ = cp.create_engagement(
            name="pdf-fixture",
            authorised_targets=["example.test"],
            active_capabilities_enabled=False,
        )
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        response = client.get(f"/api/reports/{engagement.engagement_id}/pdf")
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/pdf"
        assert response.content.startswith(b"%PDF-1.4")
        page = client.get("/").text
        assert 'data-format="pdf"' in page
        assert "glyphs outside Windows-1252 are replaced" in page
    finally:
        cp.close()


def test_dashboard_restore_creates_separate_workspace_without_switching(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        source_marker = cp.layout.config / "restore-marker.txt"
        source_marker.write_text("preserve current", encoding="utf-8")
        archive = create_workspace_backup(cp.workspace_dir, tmp_path / "restore-fixture.zip")
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        response = client.post(
            "/api/backups/restore",
            content=archive.read_bytes(),
            headers={"content-type": "application/zip"},
        )
        assert response.status_code == 200
        result = response.json()
        restored = Path(result["restored_workspace"])
        assert restored != cp.workspace_dir
        assert result["current_workspace_changed"] is False
        assert (restored / "config" / "restore-marker.txt").read_text(
            encoding="utf-8"
        ) == "preserve current"
        assert source_marker.read_text(encoding="utf-8") == "preserve current"
        assert (
            client.post(
                "/api/backups/restore",
                content=b"not a zip",
                headers={"content-type": "application/zip"},
            ).status_code
            == 400
        )
    finally:
        cp.close()


def test_local_model_benchmark_measures_loopback_stream_and_rejects_remote(
    tmp_path: Path,
) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            self.wfile.write(
                b'{"response":"Parameterized queries keep data separate.","done":false}\n'
                b'{"done":true,"prompt_eval_count":24,"eval_count":8}\n'
            )
            self.wfile.flush()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        cp.model_router.register_profile(
            ProviderProfile(
                name="local-test",
                kind="ollama",
                base_url=f"http://127.0.0.1:{server.server_address[1]}",
            )
        )
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        result = client.post(
            "/api/models/benchmark",
            json={"provider_name": "local-test", "model_id": "synthetic-model", "runs": 1},
        )
        assert result.status_code == 200
        measurement = result.json()["runs"][0]
        assert measurement["time_to_first_token_ms"] is not None
        assert measurement["tokens_per_second"] > 0
        assert cp.model_router.get_usage("local-test").streamed_requests == 1
        cp.model_router.register_profile(
            ProviderProfile(
                name="remote-test",
                kind="openai_compatible",
                base_url="https://example.test/v1",
            )
        )
        blocked = client.post(
            "/api/models/benchmark",
            json={"provider_name": "remote-test", "model_id": "synthetic-model"},
        )
        assert blocked.status_code == 409
        assert "loopback" in blocked.json()["detail"]
    finally:
        cp.close()
        server.shutdown()
        server.server_close()


def test_windows_acceptance_script_records_reported_package_checks() -> None:
    repository = Path(__file__).resolve().parents[4]
    script = (repository / "scripts" / "verify-fusion-windows.ps1").read_text(encoding="utf-8")
    diagnostics = (repository / "scripts" / "collect-fusion-windows-diagnostics.ps1").read_text(
        encoding="utf-8"
    )
    package_builder = (repository / "scripts" / "build-fusion-windows.ps1").read_text(
        encoding="utf-8"
    )
    workflow = (repository / ".github" / "workflows" / "fusion-windows-build.yml").read_text(
        encoding="utf-8"
    )
    for check in (
        "Decepticon Fusion Windows Acceptance Report",
        "Package archive extraction and SHA-256",
        "SQLite-backed state after restart",
        "Temporary extraction removal",
        "Local diagnostics and persistence",
        "Optional provider absence and no-model startup",
    ):
        assert check in script
    assert "Write-AcceptanceReport" in script
    assert "windows-acceptance-report.md" in workflow
    assert "group: phase6" in workflow
    assert "test_fusion_phase6.py" in workflow
    assert "PENDING LOCAL VALIDATION" in diagnostics
    assert "time_to_first_token_ms" in diagnostics
    assert "tokens_per_second" in diagnostics
    assert "embedding_chunks_per_second" in diagnostics
    assert "[FusionDiagnosticsConsole]::SetIgnoreCtrlC" in diagnostics
    assert "Test-InstalledLoopbackModel" in diagnostics
    assert "No inference request or model download was made." in diagnostics
    assert "Citation validity and source support" in diagnostics
    assert "Test-PackagedFileIntegrity" in diagnostics
    assert "PACKAGE-SHA256SUMS.txt" in package_builder
    assert "COLLECT_DIAGNOSTICS.ps1" in package_builder
    assert "Run packaged diagnostics without local model inference" in workflow
