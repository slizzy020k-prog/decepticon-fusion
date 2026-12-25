"""Unified Model & Provider Routing layer for Decepticon Fusion.

Extends Decepticon's ``ModelRouter`` with provider profiles, configurable
local model endpoints (e.g. Ollama), timeout budgets, token/cost accounting,
concurrent request budgets, and health checks — while never silently replacing
a selected provider or credential on failure.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from decepticon_core.types.llm import LLMModelMapping


@dataclass(frozen=True)
class ProviderProfile:
    name: str
    kind: str  # hosted | gateway | local_ollama | openai_compatible
    base_url: str | None = None
    api_key_env: str | None = None
    timeout_seconds: float = 60.0
    max_concurrent: int = 4
    cost_per_1k_tokens_usd: float = 0.0
    enabled: bool = True

    def is_credential_configured(self) -> bool:
        if self.kind == "local_ollama":
            return True
        if not self.api_key_env:
            return False
        return bool(os.environ.get(self.api_key_env))


@dataclass
class TokenUsageStats:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0


class FusionModelRouter:
    """Wraps Decepticon's ``LLMModelMapping`` without duplicating LiteLLM/native adapters."""

    def __init__(self, mapping: LLMModelMapping | None = None) -> None:
        self._mapping = mapping or LLMModelMapping()
        self._profiles: dict[str, ProviderProfile] = {}
        self._usage: dict[str, TokenUsageStats] = {}
        self._active_requests: dict[str, int] = {}

    def register_profile(self, profile: ProviderProfile) -> None:
        self._profiles[profile.name] = profile

    def list_profiles(self) -> list[ProviderProfile]:
        return list(self._profiles.values())

    def resolve_role_chain(self, role: str) -> list[str]:
        assignment = self._mapping.get_assignment(role)
        return [assignment.primary, *assignment.fallbacks]

    def check_provider_health(self, profile_name: str) -> dict[str, Any]:
        profile = self._profiles.get(profile_name)
        if profile is None:
            return {"profile": profile_name, "healthy": False, "reason": "unregistered"}
        if not profile.enabled:
            return {"profile": profile_name, "healthy": False, "reason": "disabled"}
        if not profile.is_credential_configured():
            # Never silently substitute another credential.
            return {
                "profile": profile_name,
                "healthy": False,
                "reason": f"missing credential env var {profile.api_key_env}",
            }
        return {"profile": profile_name, "healthy": True, "kind": profile.kind}

    def acquire_slot(self, profile_name: str) -> bool:
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled:
            return False
        current = self._active_requests.get(profile_name, 0)
        if current >= profile.max_concurrent:
            return False
        self._active_requests[profile_name] = current + 1
        return True

    def release_slot(self, profile_name: str) -> None:
        current = self._active_requests.get(profile_name, 0)
        if current > 0:
            self._active_requests[profile_name] = current - 1

    def record_usage(
        self,
        profile_name: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> TokenUsageStats:
        stats = self._usage.setdefault(profile_name, TokenUsageStats())
        stats.prompt_tokens += prompt_tokens
        stats.completion_tokens += completion_tokens
        profile = self._profiles.get(profile_name)
        rate = profile.cost_per_1k_tokens_usd if profile else 0.0
        stats.estimated_cost_usd += ((prompt_tokens + completion_tokens) / 1000.0) * rate
        return stats

    def get_usage(self, profile_name: str) -> TokenUsageStats:
        return self._usage.get(profile_name, TokenUsageStats())
