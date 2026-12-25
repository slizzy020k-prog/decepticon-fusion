"""Decepticon Fusion runtime adapters and unified control plane."""

from decepticon_fusion.artex_adapter import ArtexServiceAdapter, FusionEvidenceStore
from decepticon_fusion.memory import FusionMemoryStore
from decepticon_fusion.model_routing import FusionModelRouter, ProviderProfile
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.pentestagent_adapter import (
    BUILTIN_PLAYBOOKS,
    ControlledWorkerPool,
    PlaybookDefinition,
    PlaybookStep,
    register_pentestagent_mcp_config,
)
from decepticon_fusion.recovery import AdaptiveRecoveryEngine, RecoveryDecision
from decepticon_fusion.reflection import ReflectionEngine, ReflectionRecord
from decepticon_fusion.shannon_adapter import ShannonWorkerAdapter

__all__ = [
    "BUILTIN_PLAYBOOKS",
    "AdaptiveRecoveryEngine",
    "ArtexServiceAdapter",
    "ControlledWorkerPool",
    "DecepticonFusionControlPlane",
    "FusionEvidenceStore",
    "FusionMemoryStore",
    "FusionModelRouter",
    "PlaybookDefinition",
    "PlaybookStep",
    "ProviderProfile",
    "RecoveryDecision",
    "ReflectionEngine",
    "ReflectionRecord",
    "ShannonWorkerAdapter",
    "register_pentestagent_mcp_config",
]
