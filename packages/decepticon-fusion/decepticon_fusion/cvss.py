"""CVSS 3.0/3.1 scorer adapted from Decepticon's deterministic CVSS utility.

Source: ``decepticon/tools/reporting/cvss.py`` at
``95f643a56c3a04b01cdb5fa611e3a13c9c174599`` (Apache-2.0). The scoring
implementation is reused; the LangChain tool wrapper and execution hooks are
intentionally omitted. This module performs local deterministic arithmetic only.
"""

from __future__ import annotations

import math
from typing import Any

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_E = {"X": 1.0, "H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91}
_RL = {"X": 1.0, "U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95}
_RC = {"X": 1.0, "C": 1.0, "R": 0.96, "U": 0.92}
_REQ = {"X": 1.0, "H": 1.5, "M": 1.0, "L": 0.5}
_BASE_METRICS = {
    "AV": set(_AV),
    "AC": set(_AC),
    "PR": {"N", "L", "H"},
    "UI": set(_UI),
    "S": {"U", "C"},
    "C": set(_CIA),
    "I": set(_CIA),
    "A": set(_CIA),
}
_TEMPORAL_METRICS = {"E": set(_E), "RL": set(_RL), "RC": set(_RC)}
_ENV_METRICS = {
    "CR": set(_REQ),
    "IR": set(_REQ),
    "AR": set(_REQ),
    "MAV": set(_AV) | {"X"},
    "MAC": set(_AC) | {"X"},
    "MPR": {"N", "L", "H", "X"},
    "MUI": set(_UI) | {"X"},
    "MS": {"U", "C", "X"},
    "MC": set(_CIA) | {"X"},
    "MI": set(_CIA) | {"X"},
    "MA": set(_CIA) | {"X"},
}
_SEVERITY_BANDS = (
    (9.0, "Critical"),
    (7.0, "High"),
    (4.0, "Medium"),
    (0.1, "Low"),
    (0.0, "None"),
)


class CVSSError(ValueError):
    """Raised when a vector is malformed or contains an unsupported metric."""


def severity_band(score: float) -> str:
    for floor, label in _SEVERITY_BANDS:
        if score >= floor:
            return label
    return "None"


def _roundup(value: float) -> float:
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000.0
    return (math.floor(scaled / 10_000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    if not isinstance(vector, str) or not vector.strip():
        raise CVSSError("empty CVSS vector")
    parts = vector.strip().split("/")
    version = parts[0].upper()
    if version not in {"CVSS:3.0", "CVSS:3.1"}:
        raise CVSSError("vector must start with CVSS:3.0/ or CVSS:3.1/")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise CVSSError(f"malformed metric {part!r} (expected KEY:VALUE)")
        key, value = (part.split(":", 1)[0].upper(), part.split(":", 1)[1].upper())
        if key in metrics:
            raise CVSSError(f"duplicate metric key {key!r}")
        allowed = _BASE_METRICS.get(key) or _TEMPORAL_METRICS.get(key) or _ENV_METRICS.get(key)
        if allowed is None:
            raise CVSSError(f"unknown metric key {key!r}")
        if value not in allowed:
            raise CVSSError(f"illegal value {value!r} for metric {key!r}")
        metrics[key] = value
    missing = [key for key in _BASE_METRICS if key not in metrics]
    if missing:
        raise CVSSError(f"missing mandatory base metric(s): {', '.join(missing)}")
    return metrics


def _impact_subscore(confidentiality: float, integrity: float, availability: float) -> float:
    return 1.0 - (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability)


def base_score(metrics: dict[str, str]) -> float:
    scope_changed = metrics["S"] == "C"
    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    exploitability = (
        8.22
        * _AV[metrics["AV"]]
        * _AC[metrics["AC"]]
        * pr_table[metrics["PR"]]
        * _UI[metrics["UI"]]
    )
    iss = _impact_subscore(_CIA[metrics["C"]], _CIA[metrics["I"]], _CIA[metrics["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    raw = (1.08 if scope_changed else 1.0) * (impact + exploitability)
    return _roundup(min(raw, 10.0))


def environmental_score(metrics: dict[str, str]) -> float:
    def mod(key: str, base_key: str) -> str:
        value = metrics.get(key, "X")
        return metrics[base_key] if value == "X" else value

    av, ac, pr, ui = mod("MAV", "AV"), mod("MAC", "AC"), mod("MPR", "PR"), mod("MUI", "UI")
    scope_changed = mod("MS", "S") == "C"
    pr_table = _PR_CHANGED if scope_changed else _PR_UNCHANGED
    cr, ir, ar = (
        _REQ[metrics.get("CR", "X")],
        _REQ[metrics.get("IR", "X")],
        _REQ[metrics.get("AR", "X")],
    )
    miss = min(
        1.0
        - (1.0 - _CIA[mod("MC", "C")] * cr)
        * (1.0 - _CIA[mod("MI", "I")] * ir)
        * (1.0 - _CIA[mod("MA", "A")] * ar),
        0.915,
    )
    impact = (
        7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13
        if scope_changed
        else 6.42 * miss
    )
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * _AV[av] * _AC[ac] * pr_table[pr] * _UI[ui]
    raw = (1.08 if scope_changed else 1.0) * (impact + exploitability)
    temporal = _E[metrics.get("E", "X")] * _RL[metrics.get("RL", "X")] * _RC[metrics.get("RC", "X")]
    return _roundup(_roundup(min(raw, 10.0)) * temporal)


def score_vector(vector: str) -> dict[str, Any]:
    """Return the deterministic base and, when supplied, environmental scores."""
    metrics = parse_vector(vector)
    base = base_score(metrics)
    has_env = any(key in metrics for key in (*_TEMPORAL_METRICS, *_ENV_METRICS))
    env = environmental_score(metrics) if has_env else base
    normalized = "CVSS:3.1/" + "/".join(
        f"{key}:{metrics[key]}"
        for key in (*_BASE_METRICS, *_TEMPORAL_METRICS, *_ENV_METRICS)
        if key in metrics
    )
    return {
        "valid": True,
        "normalized_vector": normalized,
        "base_score": base,
        "base_severity": severity_band(base),
        "environmental_score": env,
        "environmental_severity": severity_band(env),
        "has_environmental": has_env,
        "metrics": metrics,
    }
