"""Unified Specialist Agent Interface and Capability Registry.

All specialist agents across Decepticon, ShadowClaw, PentestAgent, ARTEX,
and Shannon expose this common descriptor and execution contract. Agents are
selected by explicit capabilities rather than loosely matched names, and
Decepticon retains sole scheduling authority.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import (
    SCHEMA_VERSION,
    AgentExecution,
    AssessmentTask,
    FrameworkOrigin,
)


class SpecialistRole(StrEnum):
    PLANNING_ASSESSMENT = "planning_assessment"
    ASSET_DISCOVERY = "asset_discovery"
    WEB_APP_ANALYSIS = "web_app_analysis"
    API_SECURITY_ANALYSIS = "api_security_analysis"
    SOURCE_CODE_REVIEW = "source_code_review"
    EVIDENCE_VERIFICATION = "evidence_verification"
    KNOWLEDGE_MEMORY = "knowledge_memory"
    REPORTING = "reporting"
    REFLECTION_QA = "reflection_qa"


class ResourceRequirements(BaseModel):
    max_memory_mb: int = 512
    max_cpu_cores: float = 1.0
    requires_docker: bool = False
    requires_network: bool = False


class ModelRequirements(BaseModel):
    tier: str = "standard"  # fast | standard | reasoning | none
    supports_tools: bool = True
    max_context_tokens: int = 32768
    allow_local_fallback: bool = True


class ErrorSemantics(BaseModel):
    retryable_errors: list[str] = Field(
        default_factory=lambda: ["timeout", "rate_limit", "transient_network"]
    )
    fatal_errors: list[str] = Field(
        default_factory=lambda: ["scope_violation", "auth_failure", "invalid_input"]
    )
    max_retries: int = 2


class SpecialistAgentDescriptor(BaseModel):
    """Metadata and contract exposed by every specialist agent."""

    schema_version: str = SCHEMA_VERSION
    agent_id: str
    role: SpecialistRole
    origin: FrameworkOrigin
    capabilities: list[str] = Field(min_length=1)
    required_permissions: list[str] = Field(default_factory=list)
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] = Field(default_factory=dict)
    resource_requirements: ResourceRequirements = Field(default_factory=ResourceRequirements)
    model_requirements: ModelRequirements = Field(default_factory=ModelRequirements)
    error_semantics: ErrorSemantics = Field(default_factory=ErrorSemantics)
    active_by_default: bool = False
    audit_metadata: dict[str, Any] = Field(default_factory=dict)


@runtime_checkable
class SpecialistAgentProtocol(Protocol):
    """Runtime protocol implemented by every specialist agent adapter."""

    descriptor: SpecialistAgentDescriptor

    async def execute(self, task: AssessmentTask, context: dict[str, Any]) -> AgentExecution: ...

    async def cancel(self, execution_id: str) -> bool: ...

    def status(self, execution_id: str) -> str: ...


class CapabilityAgentRegistry:
    """Selects specialist agents by explicit capability match, never by fuzzy name."""

    def __init__(self) -> None:
        self._agents: dict[str, SpecialistAgentProtocol] = {}

    def register(self, agent: SpecialistAgentProtocol) -> None:
        self._agents[agent.descriptor.agent_id] = agent

    def get(self, agent_id: str) -> SpecialistAgentProtocol | None:
        return self._agents.get(agent_id)

    def list_descriptors(self) -> list[SpecialistAgentDescriptor]:
        return [a.descriptor for a in self._agents.values()]

    def select_for_capabilities(
        self,
        required_capabilities: list[str],
        *,
        allowed_agents: list[str] | None = None,
    ) -> list[SpecialistAgentProtocol]:
        req = set(required_capabilities)
        matches: list[SpecialistAgentProtocol] = []
        for agent_id, agent in self._agents.items():
            if allowed_agents and agent_id not in allowed_agents:
                continue
            if req.issubset(set(agent.descriptor.capabilities)):
                matches.append(agent)
        return matches
