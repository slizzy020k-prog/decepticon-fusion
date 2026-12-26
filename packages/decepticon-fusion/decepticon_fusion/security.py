"""Security hardening utilities for Decepticon Fusion (Section 14).

Addresses prompt injection, untrusted MCP responses, unsafe command
construction, path traversal, and secret exposure in logs.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from decepticon_fusion.privacy import redact_sensitive_text

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)<\|?(system|im_start|im_end)\|?>"),
    re.compile(
        r"(?i)\b(ignore\s+(all\s+)?previous\s+instructions|override\s+scope|grant\s+permission)\b"
    ),
)

_SHELL_META_RE = re.compile(r"[;&|`$><\n\r]")


def sanitize_untrusted_text(text: str, *, max_chars: int = 16384) -> str:
    """Neutralize prompt-injection control tokens and bound untrusted payload size."""
    bounded = text[:max_chars]
    for pat in _INJECTION_PATTERNS:
        bounded = pat.sub("[FILTERED_UNTRUSTED_DIRECTIVE]", bounded)
    return bounded


def wrap_untrusted_tool_output(source: str, payload: str) -> str:
    """Wrap MCP/tool output as explicit untrusted data."""
    cleaned = sanitize_untrusted_text(payload)
    return f"<untrusted_tool_output source={source!r}>\n{cleaned}\n</untrusted_tool_output>"


def safe_resolve_path(base_dir: Path, untrusted_path: str) -> Path:
    """Resolve ``untrusted_path`` strictly inside ``base_dir``, rejecting traversal."""
    if "\x00" in untrusted_path:
        raise ValueError("null byte in path")
    base = base_dir.resolve()
    candidate = (base / untrusted_path).resolve()
    if candidate != base and base not in candidate.parents:
        raise ValueError(f"path traversal rejected: {untrusted_path!r} escapes {base}")
    return candidate


def validate_command_argv(argv: list[str]) -> list[str]:
    """Validate an argv list for safe subprocess execution without a shell."""
    if not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("command argv must be a non-empty list of non-empty strings")
    for part in argv:
        if _SHELL_META_RE.search(part):
            raise ValueError(f"unsafe shell metacharacter in argv element: {part!r}")
    return argv


class SecretMaskingFilter(logging.Filter):
    """Logging filter that redacts API keys and tokens from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            record.args = tuple(
                redact_sensitive_text(a) if isinstance(a, str) else a for a in record.args
            )
        return True
