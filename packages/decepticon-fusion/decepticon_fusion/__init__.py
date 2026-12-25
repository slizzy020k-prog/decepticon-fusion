"""Decepticon Fusion runtime adapters and unified control plane."""

from decepticon_fusion.artex_adapter import ArtexServiceAdapter, FusionEvidenceStore
from decepticon_fusion.dashboard import create_dashboard_app
from decepticon_fusion.hardware import HardwareDetector, HardwareInfo, ResourceGovernor, ResourceProfileName
from decepticon_fusion.memory import FusionMemoryStore
from decepticon_fusion.model_routing import FusionModelRouter, ModelDescriptor, ProviderProfile
from decepticon_fusion.orchestrator import DecepticonFusionControlPlane
from decepticon_fusion.pentestagent_adapter import (
    BUILTIN_PLAYBOOKS,
    ControlledWorkerPool,
    PlaybookDefinition,
    PlaybookStep,
    register_pentestagent_mcp_config,
)
from decepticon_fusion.privacy import (
    DataClassification,
    EgressCategory,
    EgressPolicyEngine,
    PrivacyMode,
    redact_sensitive_text,
)
from decepticon_fusion.recovery import AdaptiveRecoveryEngine, RecoveryDecision
from decepticon_fusion.reflection import ReflectionEngine, ReflectionRecord
from decepticon_fusion.reporting import build_sarif, export_report_bundle
from decepticon_fusion.security import (
    SecretMaskingFilter,
    safe_resolve_path,
    sanitize_untrusted_text,
    validate_command_argv,
    wrap_untrusted_tool_output,
)
from decepticon_fusion.shannon_adapter import ShannonWorkerAdapter

__all__ = [
    "BUILTIN_PLAYBOOKS",
    "AdaptiveRecoveryEngine",
    "ArtexServiceAdapter",
    "ControlledWorkerPool",
    "DataClassification",
    "DecepticonFusionControlPlane",
    "EgressCategory",
    "EgressPolicyEngine",
    "FusionEvidenceStore",
    "FusionMemoryStore",
    "FusionModelRouter",
    "HardwareDetector",
    "HardwareInfo",
    "ModelDescriptor",
    "PlaybookDefinition",
    "PlaybookStep",
    "PrivacyMode",
    "ProviderProfile",
    "RecoveryDecision",
    "ReflectionEngine",
    "ReflectionRecord",
    "ResourceGovernor",
    "ResourceProfileName",
    "SecretMaskingFilter",
    "ShannonWorkerAdapter",
    "build_sarif",
    "create_dashboard_app",
    "export_report_bundle",
    "redact_sensitive_text",
    "register_pentestagent_mcp_config",
    "safe_resolve_path",
    "sanitize_untrusted_text",
    "validate_command_argv",
    "wrap_untrusted_tool_output",
]
