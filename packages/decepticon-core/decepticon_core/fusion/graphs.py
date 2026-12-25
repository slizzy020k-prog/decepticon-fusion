"""Asset Graph and Exploration Graph models (ARTEX-aligned).

Provides a shared logical schema in Apache-2.0 ``decepticon-core`` for
assets, relationships, planned tests, observations, evidence links,
verified findings, retest status, and coverage gaps.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import (
    SCHEMA_VERSION,
    EvidenceReliability,
    FrameworkOrigin,
    new_id,
    utc_now,
)


class AssetKind(StrEnum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    SERVICE = "service"
    APPLICATION = "application"
    API_ENDPOINT = "api_endpoint"
    REPOSITORY = "repository"


class AssetNode(BaseModel):
    schema_version: str = SCHEMA_VERSION
    asset_id: str = Field(default_factory=lambda: new_id("ast"))
    engagement_id: str
    kind: AssetKind
    identifier: str
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    attributes: dict[str, Any] = Field(default_factory=dict)
    discovered_at: datetime = Field(default_factory=utc_now)


class AssetEdge(BaseModel):
    schema_version: str = SCHEMA_VERSION
    edge_id: str = Field(default_factory=lambda: new_id("edg"))
    engagement_id: str
    source_asset_id: str
    target_asset_id: str
    relation: str  # resolves_to | hosts | exposes | depends_on | authenticates_with
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    created_at: datetime = Field(default_factory=utc_now)


class ExplorationStatus(StrEnum):
    OBJECTIVE = "objective"
    PLANNED = "planned"
    RUNNING = "running"
    OBSERVED = "observed"
    VERIFIED = "verified"
    RETEST_REQUIRED = "retest_required"
    COVERAGE_GAP = "coverage_gap"


class ExplorationNode(BaseModel):
    schema_version: str = SCHEMA_VERSION
    node_id: str = Field(default_factory=lambda: new_id("exp"))
    engagement_id: str
    asset_id: str | None = None
    objective: str
    test_name: str
    status: ExplorationStatus = ExplorationStatus.PLANNED
    reliability: EvidenceReliability = EvidenceReliability.UNVERIFIED_SUSPICION
    observation_ids: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    retest_status: str = "not_needed"  # not_needed | pending | passed | failed
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    updated_at: datetime = Field(default_factory=utc_now)


class AssetExplorationGraph(BaseModel):
    """In-memory / serializable graph container for engagement intelligence."""

    schema_version: str = SCHEMA_VERSION
    engagement_id: str
    assets: dict[str, AssetNode] = Field(default_factory=dict)
    edges: list[AssetEdge] = Field(default_factory=list)
    explorations: dict[str, ExplorationNode] = Field(default_factory=dict)

    def add_asset(self, node: AssetNode) -> AssetNode:
        for existing in self.assets.values():
            if existing.kind == node.kind and existing.identifier == node.identifier:
                return existing
        self.assets[node.asset_id] = node
        return node

    def add_edge(self, edge: AssetEdge) -> None:
        self.edges.append(edge)

    def add_exploration(self, node: ExplorationNode) -> ExplorationNode:
        self.explorations[node.node_id] = node
        return node

    def coverage_gaps(self) -> list[ExplorationNode]:
        return [
            n for n in self.explorations.values() if n.status == ExplorationStatus.COVERAGE_GAP
        ]
