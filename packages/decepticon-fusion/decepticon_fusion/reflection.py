"""Structured post-task ReflectionAgent (ShadowClaw-derived).

Stores structured reflection records in ``FusionMemoryStore`` under the
``reflection`` namespace with ``trusted=False`` so retrieved lessons inform
future reasoning without ever granting new tool permissions or authority.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import SCHEMA_VERSION, MemoryEntry, new_id, utc_now
from decepticon_fusion.memory import FusionMemoryStore


class ReflectionRecord(BaseModel):
    schema_version: str = SCHEMA_VERSION
    reflection_id: str = Field(default_factory=lambda: new_id("rfl"))
    engagement_id: str
    task_id: str
    original_objective: str
    selected_approach: str
    tools_used: list[str] = Field(default_factory=list)
    observed_outcomes: list[str] = Field(default_factory=list)
    verified_facts: list[str] = Field(default_factory=list)
    failure_categories: list[str] = Field(default_factory=list)
    lessons_learned: list[str] = Field(default_factory=list)
    suggested_improvements: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utc_now)


class ReflectionEngine:
    """Produces and retrieves structured post-task reflections."""

    def __init__(self, memory: FusionMemoryStore) -> None:
        self.memory = memory

    def record(self, reflection: ReflectionRecord) -> tuple[MemoryEntry, bool]:
        summary = (
            f"Objective: {reflection.original_objective} | "
            f"Approach: {reflection.selected_approach} | "
            f"Tools: {', '.join(reflection.tools_used)} | "
            f"Failures: {', '.join(reflection.failure_categories) or 'none'} | "
            f"Lessons: {'; '.join(reflection.lessons_learned)}"
        )
        entry = MemoryEntry(
            engagement_id=reflection.engagement_id,
            namespace="reflection",
            content=summary,
            # Retrieved reflections are untrusted advisory context only.
            trusted=False,
            provenance=f"reflection:{reflection.task_id}",
            confidence=0.8 if reflection.verified_facts else 0.5,
            metadata=reflection.model_dump(mode="json"),
        )
        return self.memory.store(entry)

    def retrieve_lessons(
        self,
        query: str,
        *,
        engagement_id: str | None = None,
        top_k: int = 3,
    ) -> list[dict[str, object]]:
        hits = self.memory.search(
            query,
            namespace="reflection",
            engagement_id=engagement_id,
            top_k=top_k,
        )
        return [
            {
                "memory_id": entry.memory_id,
                "score": round(score, 4),
                "trusted": entry.trusted,
                "provenance": entry.provenance,
                "summary": entry.content,
            }
            for entry, score in hits
        ]
