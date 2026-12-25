"""Compatibility re-export of ``decepticon_fusion`` under ``decepticon.fusion``."""

from decepticon_fusion import (
    BUILTIN_PLAYBOOKS,
    AdaptiveRecoveryEngine,
    ArtexServiceAdapter,
    ControlledWorkerPool,
    DecepticonFusionControlPlane,
    FusionEvidenceStore,
    FusionMemoryStore,
    FusionModelRouter,
    PlaybookDefinition,
    PlaybookStep,
    ProviderProfile,
    RecoveryDecision,
    ReflectionEngine,
    ReflectionRecord,
    ShannonWorkerAdapter,
    register_pentestagent_mcp_config,
)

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
