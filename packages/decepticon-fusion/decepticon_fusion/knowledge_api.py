"""Knowledge-base routes and local-model selection for the dashboard and CLI."""

from __future__ import annotations

import threading
import time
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
