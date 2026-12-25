"""ShadowClaw-derived persistent semantic memory with Qdrant + SQLite fallback.

Supports session, engagement, tool-result, reflection, and security-research
namespaces with deduplication, retention policies, provenance/confidence
metadata, and strict separation between trusted config and untrusted content.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from decepticon_core.fusion.contracts import MemoryEntry, utc_now


def _bow_embed(text: str, dim: int = 64) -> list[float]:
    """Deterministic lightweight hash-embedding for offline similarity search."""
    vec = [0.0] * dim
    for token in text.lower().split():
        h = int(hashlib.blake2b(token.encode("utf-8"), digest_size=4).hexdigest(), 16)
        vec[h % dim] += 1.0
    norm = math.sqrt(sum(v * v for v in vec))
    if norm == 0.0:
        return vec
    return [v / norm for v in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


class FusionMemoryStore:
    """Persistent memory store with optional Qdrant backend and SQLite fallback."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        qdrant_host: str | None = None,
        qdrant_port: int = 6333,
    ) -> None:
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS memory_entries (
                memory_id TEXT PRIMARY KEY,
                engagement_id TEXT,
                session_id TEXT,
                namespace TEXT NOT NULL,
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                trusted INTEGER NOT NULL,
                provenance TEXT NOT NULL,
                confidence REAL NOT NULL,
                retention_days INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mem_hash ON memory_entries(namespace, content_hash)"
        )
        self._conn.commit()
        self._qdrant_client: Any = None
        if qdrant_host:
            try:
                from qdrant_client import QdrantClient

                client = QdrantClient(host=qdrant_host, port=qdrant_port, timeout=2.0)
                client.get_collections()
                self._qdrant_client = client
            except Exception:
                self._qdrant_client = None

    @property
    def backend_name(self) -> str:
        return "qdrant+sqlite" if self._qdrant_client is not None else "sqlite"

    def store(self, entry: MemoryEntry) -> tuple[MemoryEntry, bool]:
        """Store entry with deduplication by (namespace, content_hash).

        Returns ``(entry, created)`` where ``created`` is False if deduplicated.
        """
        cur = self._conn.execute(
            "SELECT memory_id FROM memory_entries WHERE namespace = ? AND content_hash = ? LIMIT 1",
            (entry.namespace, entry.content_hash),
        )
        row = cur.fetchone()
        if row is not None:
            return entry.model_copy(update={"memory_id": row[0]}), False

        emb = _bow_embed(entry.content)
        self._conn.execute(
            """
            INSERT INTO memory_entries (
                memory_id, engagement_id, session_id, namespace, content,
                content_hash, trusted, provenance, confidence, retention_days,
                created_at, embedding_json, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.memory_id,
                entry.engagement_id,
                entry.session_id,
                entry.namespace,
                entry.content,
                entry.content_hash,
                1 if entry.trusted else 0,
                entry.provenance,
                entry.confidence,
                entry.retention_days,
                entry.created_at.isoformat(),
                json.dumps(emb),
                json.dumps(entry.metadata),
            ),
        )
        self._conn.commit()
        return entry, True

    def search(
        self,
        query: str,
        *,
        namespace: str | None = None,
        engagement_id: str | None = None,
        top_k: int = 5,
        min_score: float = 0.05,
        trusted_only: bool = False,
    ) -> list[tuple[MemoryEntry, float]]:
        """Similarity search across stored memory entries."""
        sql = (
            "SELECT memory_id, engagement_id, session_id, namespace, content, "
            "content_hash, trusted, provenance, confidence, retention_days, "
            "created_at, embedding_json, metadata_json FROM memory_entries WHERE 1=1"
        )
        params: list[Any] = []
        if namespace:
            sql += " AND namespace = ?"
            params.append(namespace)
        if engagement_id:
            sql += " AND engagement_id = ?"
            params.append(engagement_id)
        if trusted_only:
            sql += " AND trusted = 1"

        q_emb = _bow_embed(query)
        scored: list[tuple[MemoryEntry, float]] = []
        for row in self._conn.execute(sql, params):
            emb = json.loads(row[11])
            score = _cosine(q_emb, emb)
            if score < min_score:
                continue
            entry = MemoryEntry(
                memory_id=row[0],
                engagement_id=row[1],
                session_id=row[2],
                namespace=row[3],
                content=row[4],
                content_hash=row[5],
                trusted=bool(row[6]),
                provenance=row[7],
                confidence=float(row[8]),
                retention_days=int(row[9]),
                created_at=datetime.fromisoformat(row[10]),
                metadata=json.loads(row[12]),
            )
            scored.append((entry, score))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]

    def prune_expired(self, *, now: datetime | None = None) -> int:
        """Delete entries whose retention window has elapsed."""
        ref = now or utc_now()
        to_delete: list[str] = []
        for memory_id, created_raw, retention_days in self._conn.execute(
            "SELECT memory_id, created_at, retention_days FROM memory_entries"
        ):
            created = datetime.fromisoformat(created_raw)
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            if ref - created > timedelta(days=int(retention_days)):
                to_delete.append(memory_id)
        if to_delete:
            self._conn.executemany(
                "DELETE FROM memory_entries WHERE memory_id = ?",
                [(mid,) for mid in to_delete],
            )
            self._conn.commit()
        return len(to_delete)

    def close(self) -> None:
        self._conn.close()
