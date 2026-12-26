"""Phase 5 defensive analysis, local-provider and knowledge-base regressions."""

from __future__ import annotations

import array
import json
import threading
import tracemalloc
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from decepticon_core.fusion.contracts import (
    EvidenceReliability,
    FrameworkOrigin,
    SecurityFinding,
    SeverityLevel,
)
from decepticon_fusion import DecepticonFusionControlPlane, ProviderProfile, create_dashboard_app
from decepticon_fusion.cvss import CVSSError, score_vector
from decepticon_fusion.knowledge import KnowledgeError, KnowledgeStore
from decepticon_fusion.reporting import build_sarif
from decepticon_fusion.source_analysis import analyze_python_source


def test_source_analysis_is_read_only_bounded_and_reviewable(tmp_path: Path) -> None:
    marker = tmp_path / "should-not-exist"
    submitted = (
        "import subprocess\n"
        "import requests\n"
        "import tempfile\n"
        "def inspect(value):\n"
        "    eval(value)\n"
        "    subprocess.run(value, shell=True)\n"
        "    requests.get('https://example.test', verify=False)\n"
        f"    open({str(marker)!r}, 'w').write('executed')\n"
    )
    result = analyze_python_source(submitted, filename=r"folder\review.py")
    rules = {finding["rule_id"] for finding in result["findings"]}

    assert result["parsed"] is True
    assert result["filename"] == "review.py"
    assert {"PY-EVAL", "PY-SHELL", "PY-TLS-VERIFY"} <= rules
    assert all(finding["automatic_change"] is False for finding in result["findings"])
    assert all(finding["review_suggestion"] for finding in result["findings"])
    assert not marker.exists()


def test_source_analysis_avoids_common_safe_forms_and_handles_bad_source() -> None:
    safe = analyze_python_source(
        "import requests\nimport yaml\n"
        "requests.get(url, verify=True)\n"
        "yaml.safe_load(content)\n"
        "yaml.load(content, Loader=yaml.SafeLoader)\n"
        "hashlib.md5(data, usedforsecurity=False)\n"
    )
    assert safe["findings"] == []
    broken = analyze_python_source("def missing(:\n")
    assert broken["parsed"] is False
    assert "syntax error" in broken["error"]
    with pytest.raises(ValueError, match="character limit"):
        analyze_python_source("x" * 500_001)


def test_cvss_source_reuse_matches_reference_vectors() -> None:
    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")["base_score"] == 9.8
    environmental = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L")
    assert environmental["environmental_score"] < environmental["base_score"]
    with pytest.raises(CVSSError, match="missing mandatory"):
        score_vector("CVSS:3.1/AV:N/AC:L")


def test_sarif_source_fingerprints_are_stable_and_paths_are_confined() -> None:
    def make_finding(title: str, line: int, *, source_path: str = "src/app.py") -> SecurityFinding:
        return SecurityFinding(
            engagement_id="eng-test",
            asset_id="asset-test",
            execution_id="exec-test",
            origin=FrameworkOrigin.DECEPTICON,
            title=title,
            description="synthetic finding",
            severity=SeverityLevel.HIGH,
            reliability=EvidenceReliability.SCANNER_OBSERVATION,
            cwe_id="CWE-89",
            evidence_ids=["ev-test"],
            metadata={"source_path": source_path, "source_line": line},
        )

    first = build_sarif(
        engagement_id="eng-test",
        findings=[make_finding("SQL injection in query", 24)],
    )["runs"][0]["results"][0]
    reworded = build_sarif(
        engagement_id="eng-test",
        findings=[make_finding("Unsafe database query", 24)],
    )["runs"][0]["results"][0]
    moved = build_sarif(
        engagement_id="eng-test",
        findings=[make_finding("SQL injection in query", 25)],
    )["runs"][0]["results"][0]
    escaped = build_sarif(
        engagement_id="eng-test",
        findings=[make_finding("SQL injection in query", 24, source_path="../../secret.py")],
    )["runs"][0]["results"][0]
    assert first["partialFingerprints"] == reworded["partialFingerprints"]
    assert first["partialFingerprints"] != moved["partialFingerprints"]
    assert first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/app.py"
    assert (
        escaped["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "asset://asset-test"
    )


def test_source_review_cvss_routes_and_dashboard_are_connected(tmp_path: Path) -> None:
    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        source = client.post(
            "/api/knowledge/analyze-source",
            json={"filename": "review.py", "content": "eval(value)\n"},
        )
        assert source.status_code == 200
        assert source.json()["findings"][0]["rule_id"] == "PY-EVAL"
        assert source.json()["automatic_changes"] is False
        cvss = client.post(
            "/api/knowledge/cvss-score",
            json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        )
        assert cvss.status_code == 200
        assert cvss.json()["base_score"] == 9.8
        assert client.post("/api/knowledge/cvss-score", json={"vector": "nope"}).status_code == 400
        page = client.get("/").text
        assert 'id="kb-analyze-source"' in page
        assert 'id="kb-score-cvss"' in page
    finally:
        cp.close()


def test_import_tracks_cross_dataset_duplicate_provenance_and_rejects_bad_urls(
    tmp_path: Path,
) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db")
    try:
        body = "# Synthetic guide\nRate limit sign-in attempts.\n"
        store.import_document("first", "guide.md", body, licence="CC0-1.0")
        imported = store.import_document(
            "second",
            r"C:\incoming\guide.md",
            body,
            licence="MIT",
            source_url="https://example.test/dataset",
        )
        assert imported["document"] == "guide.md"
        assert any(
            "Exact content duplicate of first/guide.md" in item for item in imported["warnings"]
        )
        with pytest.raises(KnowledgeError, match="HTTP\\(S\\)"):
            store.import_document(
                "third", "guide.md", body, licence="unverified", source_url="javascript:alert(1)"
            )
    finally:
        store.close()


def test_cannot_delete_dataset_while_embedding_worker_is_active(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db")
    try:
        imported = store.import_document(
            "guides", "guide.md", "A short defensive guide.", licence="unverified"
        )
        store.begin_embedding(imported["dataset_id"], "local:test")
        with pytest.raises(KnowledgeError, match="indexing to finish"):
            store.delete_dataset(imported["dataset_id"])
        store.run_embedding(imported["dataset_id"], lambda _: [[1.0, 0.0]])
        assert store.delete_dataset(imported["dataset_id"]) is True
    finally:
        store.close()


def test_partial_embedding_is_visible_and_resumes_after_reopen(tmp_path: Path) -> None:
    path = tmp_path / "knowledge.db"
    store = KnowledgeStore(path)
    body = "\n".join(f"line {number} " + "x" * 1150 for number in range(20))
    imported = store.import_document("guides", "long.md", body, licence="unverified")
    dataset_id = imported["dataset_id"]
    store.begin_embedding(dataset_id, "local:test")
    calls = 0

    def fail_after_one_batch(texts: list[str]) -> list[list[float]]:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise RuntimeError("synthetic interruption")
        return [[1.0, 0.0] for _ in texts]

    store.run_embedding(dataset_id, fail_after_one_batch)
    status = store.list_datasets()[0]
    assert status["embedded_chunks"] == 16
    assert status["pending_chunks"] == status["chunks"] - 16
    assert status["embedding_interrupted"] is True
    store.close()

    reopened = KnowledgeStore(path)
    try:
        reopened.begin_embedding(dataset_id, "local:test")
        reopened.run_embedding(dataset_id, lambda texts: [[1.0, 0.0] for _ in texts])
        recovered = reopened.list_datasets()[0]
        assert recovered["pending_chunks"] == 0
        assert recovered["embedded_chunks"] == recovered["chunks"]
        assert recovered["embedding_interrupted"] is False
        reopened.begin_embedding(dataset_id, "other-model")
        reopened.run_embedding(dataset_id, lambda texts: [[1.0] * 4097 for _ in texts])
        # The worker records provider errors instead of raising them through
        # the dashboard thread; assert its durable failure state below.
        failed = reopened.list_datasets()[0]
        assert "dimension" in failed["embed_error"].lower()
    finally:
        reopened.close()


@pytest.mark.parametrize(
    ("kind", "model"),
    [
        ("ollama", "qwen2.5:3b-instruct-q4_K_M"),
        ("lm_studio", "custom-defensive-q4_K_M.gguf"),
        ("llama_cpp", "custom-defensive-q4_K_M.gguf"),
        ("openai_compatible", "local-embedding-test-model"),
    ],
)
def test_local_model_acceptance_protocols_without_external_models(
    kind: str, model: str, tmp_path: Path
) -> None:
    requests: list[tuple[str, dict[str, Any]]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, payload))
            if self.path == "/api/embed":
                reply = {"embeddings": [[1.0, 0.0] for _ in payload["input"]]}
            elif self.path.endswith("/embeddings"):
                reply = {
                    "data": [
                        {"index": i, "embedding": [1.0, 0.0]}
                        for i, _ in enumerate(payload["input"])
                    ]
                }
            elif self.path == "/api/generate":
                reply = {"response": '{"status":"ok"}', "prompt_eval_count": 3, "eval_count": 2}
            elif self.path.endswith("/chat/completions"):
                reply = {
                    "choices": [{"message": {"content": '{"status":"ok"}'}}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 2},
                }
            else:
                self.send_response(404)
                self.end_headers()
                return
            raw = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    cp = DecepticonFusionControlPlane(tmp_path / kind)
    try:
        profile_base = base if kind == "ollama" else f"{base}/v1"
        cp.model_router.register_profile(
            ProviderProfile(name="local", kind=kind, base_url=profile_base)
        )
        response = cp.model_router.infer(
            profile_name="local",
            model_id=model,
            prompt="benign defensive fixture",
            require_json=True,
        )
        assert response.structured_valid is True
        assert cp.model_router.embed("local", model, ["synthetic defensive documentation"]) == [
            [1.0, 0.0]
        ]
        if kind == "ollama":
            assert any(path == "/api/generate" for path, _ in requests)
            assert any(path == "/api/embed" for path, _ in requests)
        else:
            assert any(path.endswith("/chat/completions") for path, _ in requests)
            assert any(path.endswith("/embeddings") for path, _ in requests)
    finally:
        cp.close()
        server.shutdown()
        server.server_close()


def test_semantic_search_streams_bounded_vector_batches(tmp_path: Path) -> None:
    store = KnowledgeStore(tmp_path / "knowledge.db")
    try:
        text = "\n".join(f"fixture line {number} " + "x" * 1100 for number in range(1500))
        imported = store.import_document("synthetic", "fixtures.md", text, licence="CC0-1.0")
        vector = array.array("f", [1.0] + [0.0] * 4095).tobytes()
        with store._db:
            store._db.execute(
                "UPDATE chunks SET vector = ? WHERE document_id IN "
                "(SELECT id FROM documents WHERE dataset_id = ?)",
                (vector, imported["dataset_id"]),
            )
            store._db.execute(
                "UPDATE datasets SET embed_model = ?, embedding_dimension = ? WHERE id = ?",
                ("local:memory-fixture", 4096, imported["dataset_id"]),
            )
        tracemalloc.start()
        store.search(
            "fixture",
            embed=lambda _: [[1.0] + [0.0] * 4095],
            embed_model="local:memory-fixture",
        )
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert peak < 16 * 1024 * 1024
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        store.close()
