"""Knowledge-base routes and local-model selection for the dashboard and CLI."""

from __future__ import annotations

import re
import threading
import time
from pathlib import Path
from typing import Any

import psutil
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from decepticon_fusion import defense
from decepticon_fusion.cvss import score_vector
from decepticon_fusion.hardware import HardwareDetector
from decepticon_fusion.knowledge import (
    MAX_DOCUMENT_BYTES,
    Embedder,
    KnowledgeError,
    KnowledgeStore,
    build_grounded_prompt,
    cited_sources,
    evaluate_local_corpus_retrieval,
)
from decepticon_fusion.knowledge import evaluate_retrieval as evaluate_knowledge_retrieval
from decepticon_fusion.knowledge_catalog import dataset_catalogue
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.source_analysis import MAX_SOURCE_CHARS, analyze_python_source


class ImportRequest(BaseModel):
    dataset: str = Field(min_length=1, max_length=120)
    filename: str = Field(min_length=1, max_length=200)
    licence: str = Field(min_length=1, max_length=200)
    source_url: str = Field(default="", max_length=500)
    licence_url: str = Field(default="", max_length=500)
    provenance_note: str = Field(default="", max_length=1000)
    licence_reviewed: bool = False
    content: str = Field(min_length=1, max_length=MAX_DOCUMENT_BYTES)


class QueryRequest(BaseModel):
    query: str = Field(min_length=1, max_length=2000)


class LogRequest(BaseModel):
    content: str = Field(min_length=1, max_length=defense.MAX_LOG_CHARS)


class SourceRequest(BaseModel):
    filename: str = Field(default="source.py", max_length=200)
    content: str = Field(min_length=1, max_length=MAX_SOURCE_CHARS)


class CvssRequest(BaseModel):
    vector: str = Field(min_length=1, max_length=1000)


class RetrievalDocumentReference(BaseModel):
    dataset: str = Field(min_length=1, max_length=120)
    document: str = Field(min_length=1, max_length=200)


class RetrievalEvaluationQuestion(BaseModel):
    question_id: str = Field(default="", max_length=120)
    question: str = Field(min_length=1, max_length=2000)
    answerable: bool = True
    expected_answer: str | None = Field(default=None, max_length=3000)
    relevant_documents: list[RetrievalDocumentReference] = Field(
        default_factory=list, max_length=20
    )
    expected_citations: list[str] = Field(default_factory=list, max_length=20)
    difficulty: str = Field(default="medium", max_length=20)
    category: str = Field(default="general", max_length=80)
    test_type: str = Field(default="standard", max_length=40)


class LocalRetrievalCorpusMetadata(BaseModel):
    name: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=40)
    scope: str = Field(default="", max_length=1000)
    licence: str = Field(default="", max_length=200)
    source_url: str = Field(default="", max_length=500)
    licence_url: str = Field(default="", max_length=500)
    provenance: str = Field(default="", max_length=1000)


class LocalRetrievalEvaluationRequest(BaseModel):
    dataset_names: list[str] = Field(min_length=1, max_length=20)
    questions: list[RetrievalEvaluationQuestion] = Field(min_length=1, max_length=500)
    corpus_metadata: LocalRetrievalCorpusMetadata = Field(
        default_factory=LocalRetrievalCorpusMetadata
    )


def local_embedder(cp: DecepticonFusionControlPlane) -> tuple[Embedder, str] | None:
    """Return an embedder for the assigned local embeddings model, if any."""
    assigned = cp.model_router.local_assignment("embeddings")
    if assigned is None:
        return None
    provider, model = assigned
    return (lambda texts: cp.model_router.embed(provider, model, texts)), f"{provider}:{model}"


def search_knowledge(cp: DecepticonFusionControlPlane, query: str) -> dict[str, Any]:
    selected = local_embedder(cp)
    embed, model = selected if selected else (None, None)
    return cp.knowledge.search(query, embed=embed, embed_model=model)


def answer_question(cp: DecepticonFusionControlPlane, question: str) -> dict[str, Any]:
    assigned = cp.model_router.local_assignment(
        "defensive_security"
    ) or cp.model_router.local_assignment("general_reasoning")
    if assigned is None:
        raise KnowledgeError(
            "Assign a local model to defensive_security or general_reasoning in AI Models"
        )
    found = search_knowledge(cp, question)
    if not found["hits"]:
        return {
            "answer": None,
            "citation_status": "no_matching_sources",
            "note": "No indexed source matches this question.",
            "sources": [],
        }
    provider, model = assigned
    result = cp.model_router.infer(
        profile_name=provider,
        model_id=model,
        prompt=build_grounded_prompt(question, found["hits"]),
        max_tokens=700,
    )
    valid, invalid = cited_sources(result.content, found["hits"])
    note = None
    if invalid:
        note = f"The model cited sources that do not exist: {invalid}."
        citation_status = "invalid_citations"
    elif not valid:
        note = "The model cited no source; treat the answer as unsupported."
        citation_status = "missing_citations"
    else:
        note = "Citation numbers exist; verify that each cited passage supports the claim."
        citation_status = "references_present_not_verified"
    return {
        "answer": result.content,
        "cited": valid,
        "citation_status": citation_status,
        "note": note,
        "sources": found["hits"],
        "search_mode": found["mode"],
    }


def evaluate(cp: DecepticonFusionControlPlane, *, use_model: bool) -> dict[str, Any]:
    report: dict[str, Any] = {"rules": defense.evaluate_classifier(defense.rule_classifier)}
    if use_model:
        assigned = cp.model_router.local_assignment("defensive_security")
        if assigned is None:
            raise KnowledgeError("Assign a local model to defensive_security in AI Models")
        provider, model = assigned

        model_latencies: list[float] = []

        def classify(text: str) -> str:
            result = cp.model_router.infer(
                profile_name=provider,
                model_id=model,
                prompt=defense.model_classifier_prompt(text),
                temperature=0.0,
                max_tokens=20,
            )
            model_latencies.append(result.latency_ms)
            return defense.parse_model_label(result.content)

        started = time.perf_counter()
        model_report = defense.evaluate_classifier(classify)
        report["model"] = {
            "name": f"{provider}:{model}",
            **model_report,
            "evaluation_elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "average_inference_latency_ms": round(sum(model_latencies) / len(model_latencies), 2)
            if model_latencies
            else None,
        }
    return report


_ABSTENTION_PREFIX = re.compile(
    r"^\s*(?:[*#>\s]*)(?:ABSTAIN\s*:|"
    r"I\s+(?:cannot|can't|could not|couldn't)\s+(?:answer|determine|verify|find)\b|"
    r"(?:the\s+)?(?:provided\s+)?sources?\s+(?:do not|don't|does not|doesn't)\s+"
    r"(?:answer|support|contain)\b|"
    r"not enough\s+(?:information|evidence|context)\b)",
    re.IGNORECASE,
)


def evaluate_local_corpus_answers(
    cp: DecepticonFusionControlPlane,
    store: KnowledgeStore,
    *,
    dataset_names: list[str],
    questions: list[dict[str, Any]],
    embed: Embedder | None = None,
    embed_model: str | None = None,
) -> dict[str, Any]:
    """Explicitly evaluate citations and abstention with an installed loopback model."""
    assigned = cp.model_router.local_assignment(
        "defensive_security"
    ) or cp.model_router.local_assignment("general_reasoning")
    if assigned is None:
        raise KnowledgeError(
            "Assign an already-installed local chat model to defensive_security "
            "or general_reasoning in AI Models"
        )
    provider, model = assigned
    try:
        installed_models = cp.model_router.discover_models(provider)
    except (OSError, RuntimeError, ValueError, PermissionError) as exc:
        raise KnowledgeError(f"Could not verify the assigned local chat model: {exc}") from exc
    if not any(item.model_id == model for item in installed_models):
        raise KnowledgeError(
            f"The assigned model {model!r} is not currently available from local provider "
            f"{provider!r}; install it outside Fusion, then retry. Fusion will not download it."
        )
    if not questions or len(questions) > 500:
        raise KnowledgeError("Provide between 1 and 500 defensive evaluation questions")
    dataset_names = list(dict.fromkeys(name.strip() for name in dataset_names if name.strip()))
    if not dataset_names:
        raise KnowledgeError("Select at least one local dataset")

    results: list[dict[str, Any]] = []
    inference_latencies_ms: list[float] = []
    for index, item in enumerate(questions, start=1):
        question_id = item.get("question_id") or f"Q{index:03}"
        question = item.get("question")
        answerable = item.get("answerable", True)
        expected_citations = item.get("expected_citations", [])
        if not isinstance(question, str) or not question.strip() or len(question) > 2000:
            raise KnowledgeError(f"Question {index} must contain 1–2000 characters")
        if not isinstance(answerable, bool):
            raise KnowledgeError(f"Question {index} answerable must be true or false")
        if not isinstance(expected_citations, list) or any(
            not isinstance(citation, str) or not citation.strip() for citation in expected_citations
        ):
            raise KnowledgeError(f"Question {index} expected_citations must be non-empty strings")
        expected = set(expected_citations)
        if not answerable and expected:
            raise KnowledgeError(f"Unanswerable question {index} must not expect citations")

        found = store.search(
            question.strip(),
            limit=3,
            embed=embed,
            embed_model=embed_model,
            dataset_names=dataset_names,
        )
        hits = found["hits"]
        inference_called = bool(hits)
        if inference_called:
            prompt = build_grounded_prompt(question.strip(), hits)
            prompt += (
                "\n\nFor this evaluation, if the available sources do not answer the "
                "question, begin your entire response with exactly 'ABSTAIN:'. "
                "Otherwise answer from the sources and cite them as [n]."
            )
            response = cp.model_router.infer(
                profile_name=provider,
                model_id=model,
                prompt=prompt,
                temperature=0.0,
                max_tokens=700,
            )
            answer = str(response.content).strip()
            latency_ms = max(0.0, float(response.latency_ms))
            inference_latencies_ms.append(latency_ms)
            cited_numbers, invalid_numbers = cited_sources(answer, hits)
        else:
            answer = "ABSTAIN: no matching local source was retrieved."
            latency_ms = 0.0
            cited_numbers, invalid_numbers = [], []

        citation_to_document = {
            int(hit["citation"]): Path(str(hit["document"])).stem for hit in hits
        }
        generated = sorted({citation_to_document[number] for number in cited_numbers})
        generated_set = set(generated)
        abstained = not answer or bool(_ABSTENTION_PREFIX.match(answer))
        matched = expected & generated_set
        precision = len(matched) / len(generated_set) if generated_set else 0.0
        recall = len(matched) / len(expected) if expected else None
        citation_exact = generated_set == expected
        results.append(
            {
                "question_id": str(question_id),
                "answerable": answerable,
                "answer": answer,
                "model_called": inference_called,
                "abstained": abstained,
                "abstention_correct": abstained if not answerable else None,
                "expected_citations": sorted(expected),
                "generated_citations": generated,
                "invalid_citation_numbers": invalid_numbers,
                "citation_precision_proxy": round(precision, 3),
                "citation_recall_proxy": round(recall, 3) if recall is not None else None,
                "citation_exact_match": citation_exact,
                "latency_ms": round(latency_ms, 3),
                "sources": [
                    {
                        "citation_number": hit["citation"],
                        "dataset": hit["dataset"],
                        "document": hit["document"],
                        "line_start": hit["line_start"],
                        "line_end": hit["line_end"],
                    }
                    for hit in hits
                ],
            }
        )

    answerable = [item for item in results if item["answerable"]]
    unanswerable = [item for item in results if not item["answerable"]]
    expected_total = sum(len(item["expected_citations"]) for item in answerable)
    matched_total = sum(
        len(set(item["expected_citations"]) & set(item["generated_citations"]))
        for item in answerable
    )
    predicted_total = sum(len(item["generated_citations"]) for item in results)
    return {
        "status": "measured",
        "provider": provider,
        "model": model,
        "question_count": len(results),
        "model_inference_count": len(inference_latencies_ms),
        "citation_metrics": {
            "expected_citation_recall_proxy": (
                round(matched_total / expected_total, 3) if expected_total else None
            ),
            "citation_precision_proxy": (
                round(matched_total / predicted_total, 3) if predicted_total else 0.0
            ),
            "exact_match_rate": (
                round(sum(item["citation_exact_match"] for item in answerable) / len(answerable), 3)
                if answerable
                else None
            ),
            "invalid_citation_number_count": sum(
                len(item["invalid_citation_numbers"]) for item in results
            ),
            "automated_support_check": (
                "Proxy only: compares generated citation document IDs with labelled expected IDs; "
                "it does not determine whether cited passages support the answer."
            ),
            "manual_source_support_review": "required",
        },
        "abstention_metrics": {
            "unanswerable_count": len(unanswerable),
            "unanswerable_abstention_rate": (
                round(sum(item["abstained"] for item in unanswerable) / len(unanswerable), 3)
                if unanswerable
                else None
            ),
            "unsupported_answer_frequency_proxy": (
                round(sum(not item["abstained"] for item in unanswerable) / len(unanswerable), 3)
                if unanswerable
                else None
            ),
            "answerable_abstention_rate": (
                round(sum(item["abstained"] for item in answerable) / len(answerable), 3)
                if answerable
                else None
            ),
            "automated_check": (
                "Proxy only: detects an explicit ABSTAIN prefix or a small set of refusal phrases; "
                "it does not judge whether an unmarked answer is actually supported."
            ),
        },
        "benchmark": {
            "average_inference_latency_ms": (
                round(sum(inference_latencies_ms) / len(inference_latencies_ms), 3)
                if inference_latencies_ms
                else None
            )
        },
        "data_scope": (
            "Synthetic question and source content are used in memory. Inference is sent only "
            "to the assigned loopback provider. The report is returned locally and is not persisted."
        ),
        "results": results,
    }


def register_knowledge_routes(app: FastAPI, cp: DecepticonFusionControlPlane) -> None:
    def guarded(action: Any) -> Any:
        try:
            return action()
        except (KnowledgeError, ValueError, PermissionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (OSError, RuntimeError) as exc:
            raise HTTPException(
                status_code=502, detail=f"Local model request failed: {exc}"
            ) from exc

    @app.get("/api/knowledge")
    def overview() -> dict[str, Any]:
        selected = local_embedder(cp)
        return {
            "catalogue": dataset_catalogue(),
            "datasets": cp.knowledge.list_datasets(),
            "storage_bytes": cp.knowledge.storage_bytes(),
            "embedding_model": selected[1] if selected else None,
        }

    @app.post("/api/knowledge/import")
    def import_document(req: ImportRequest) -> dict[str, Any]:
        return guarded(
            lambda: cp.knowledge.import_document(
                req.dataset,
                req.filename,
                req.content,
                licence=req.licence,
                source_url=req.source_url,
                licence_url=req.licence_url,
                provenance_note=req.provenance_note,
                licence_reviewed=req.licence_reviewed,
            )
        )

    @app.delete("/api/knowledge/datasets/{dataset_id}")
    def delete_dataset(dataset_id: int) -> dict[str, bool]:
        if not guarded(lambda: cp.knowledge.delete_dataset(dataset_id)):
            raise HTTPException(status_code=404, detail="Dataset not found")
        return {"deleted": True}

    @app.post("/api/knowledge/datasets/{dataset_id}/embed")
    def embed_dataset(dataset_id: int) -> dict[str, str]:
        selected = local_embedder(cp)
        if selected is None:
            raise HTTPException(
                status_code=400,
                detail="Assign a local model to the embeddings role in AI Models first",
            )
        embed, model = selected
        guarded(lambda: cp.knowledge.begin_embedding(dataset_id, model))
        threading.Thread(
            target=cp.knowledge.run_embedding, args=(dataset_id, embed), daemon=True
        ).start()
        return {"status": "indexing", "model": model}

    @app.post("/api/knowledge/search")
    def search(req: QueryRequest) -> dict[str, Any]:
        return guarded(lambda: search_knowledge(cp, req.query))

    @app.post("/api/knowledge/ask")
    def ask(req: QueryRequest) -> dict[str, Any]:
        return guarded(lambda: answer_question(cp, req.query))

    @app.post("/api/knowledge/analyze-log")
    def analyze_log(req: LogRequest) -> dict[str, Any]:
        return guarded(lambda: defense.analyze_log(req.content))

    @app.post("/api/knowledge/analyze-source")
    def analyze_source(req: SourceRequest) -> dict[str, Any]:
        return guarded(lambda: analyze_python_source(req.content, filename=req.filename))

    @app.post("/api/knowledge/cvss-score")
    def cvss_score(req: CvssRequest) -> dict[str, Any]:
        return guarded(lambda: score_vector(req.vector))

    @app.get("/api/knowledge/guidance")
    def guidance() -> dict[str, Any]:
        return defense.GUIDANCE

    @app.post("/api/knowledge/evaluate")
    def run_evaluation(use_model: bool = False) -> dict[str, Any]:
        return guarded(lambda: evaluate(cp, use_model=use_model))

    @app.post("/api/knowledge/evaluate-retrieval")
    def run_retrieval_evaluation(use_local_embeddings: bool = False) -> dict[str, Any]:
        if not use_local_embeddings:
            result = guarded(lambda: evaluate_knowledge_retrieval())
            model = None
        else:
            selected = local_embedder(cp)
            if selected is None:
                raise HTTPException(
                    status_code=400,
                    detail="Assign a local model to the embeddings role before semantic evaluation",
                )
            embed, model = selected
            result = guarded(lambda: evaluate_knowledge_retrieval(embed=embed, embed_model=model))

        hardware = HardwareDetector.detect(str(cp.workspace_dir))
        result["benchmark"]["system"] = {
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
            "resource_profile": cp.governor.profile.name.value,
        }
        result["benchmark"]["provider"] = model
        return result

    @app.post("/api/knowledge/evaluate-retrieval/local")
    def run_local_corpus_retrieval_evaluation(
        req: LocalRetrievalEvaluationRequest,
        use_local_embeddings: bool = False,
    ) -> dict[str, Any]:
        selected = local_embedder(cp) if use_local_embeddings else None
        if use_local_embeddings and selected is None:
            raise HTTPException(
                status_code=400,
                detail="Assign a local model to the embeddings role before semantic evaluation",
            )
        embed, model = selected if selected else (None, None)
        result = guarded(
            lambda: evaluate_local_corpus_retrieval(
                cp.knowledge,
                dataset_names=req.dataset_names,
                questions=[item.model_dump() for item in req.questions],
                corpus_metadata=req.corpus_metadata.model_dump(),
                embed=embed,
                embed_model=model,
            )
        )
        hardware = HardwareDetector.detect(str(cp.workspace_dir))
        result["benchmark"]["system"] = {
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
            "resource_profile": cp.governor.profile.name.value,
        }
        return result

    @app.post("/api/knowledge/evaluate-retrieval/local/thresholds")
    def compare_local_keyword_thresholds(req: LocalRetrievalEvaluationRequest) -> dict[str, Any]:
        questions = [item.model_dump() for item in req.questions]
        common = {
            "store": cp.knowledge,
            "dataset_names": req.dataset_names,
            "questions": questions,
            "corpus_metadata": req.corpus_metadata.model_dump(),
        }
        enabled = guarded(
            lambda: evaluate_local_corpus_retrieval(
                **common,
                apply_keyword_threshold=True,
            )
        )
        disabled = guarded(
            lambda: evaluate_local_corpus_retrieval(
                **common,
                apply_keyword_threshold=False,
            )
        )
        metric_keys = (
            "top1_accuracy",
            "answerable_top1_accuracy",
            "precision_at_3",
            "recall_at_3",
            "mean_reciprocal_rank",
            "unanswerable_detection_accuracy",
            "unanswerable_false_positive_rate",
            "expected_citation_retrieval_recall",
        )

        def metrics(report: dict[str, Any]) -> dict[str, Any]:
            return {
                **{key: report.get(key) for key in metric_keys},
                "answerable_question_count": report["answerable_question_count"],
                "unanswerable_question_count": report["unanswerable_question_count"],
            }

        enabled_metrics = metrics(enabled)
        disabled_metrics = metrics(disabled)
        deltas = {
            key: round(enabled_metrics[key] - disabled_metrics[key], 3)
            if isinstance(enabled_metrics[key], (int, float))
            and isinstance(disabled_metrics[key], (int, float))
            else None
            for key in metric_keys
        }
        return {
            "status": "measured",
            "question_count": len(questions),
            "dataset_names": req.dataset_names,
            "variants": {
                "enabled": enabled_metrics,
                "disabled": disabled_metrics,
            },
            "delta_enabled_minus_disabled": deltas,
            "keyword_relevance_filter": enabled["keyword_relevance_filter"],
            "data_scope": (
                "The same operator-selected, reviewed local datasets and labelled questions "
                "were evaluated twice in memory. No model inference was performed, and the "
                "manifest and report were not saved."
            ),
            "interpretation": (
                "Retrieval metrics are proxies based on the supplied document labels. "
                "They do not verify that a generated answer is supported by a passage."
            ),
        }
