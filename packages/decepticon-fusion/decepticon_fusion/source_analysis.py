"""Bounded, offline Python source checks with review-only remediation guidance.

Source is parsed as data. This module never imports, executes, writes, or
automatically edits the submitted program. The checks are conservative
heuristics; a result needs human review and a clean result is not proof of safety.
"""

from __future__ import annotations

import ast
from typing import Any

from decepticon_fusion.privacy import redact_sensitive_text

MAX_SOURCE_CHARS = 500_000
MAX_SOURCE_FINDINGS = 200
_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

_REMEDIATION: dict[str, tuple[str, str]] = {
    "PY-EVAL": (
        "Avoid evaluating input as Python. Parse a defined data format; use ast.literal_eval only for trusted literal syntax.",
        "Replace dynamic evaluation with a schema-checked parser for the expected input format.",
    ),
    "PY-SHELL": (
        "Shell command construction can interpret input as shell syntax.",
        "Use subprocess with an argument list and shell=False; validate each argument for the intended operation.",
    ),
    "PY-SQL-FSTRING": (
        "Interpolated SQL can turn data into query syntax.",
        "Use the database driver's parameter placeholders and pass values separately.",
    ),
    "PY-YAML-LOAD": (
        "yaml.load can construct Python objects from a document.",
        "Use yaml.safe_load for ordinary data, or a narrowly configured safe loader when required.",
    ),
    "PY-TLS-VERIFY": (
        "Disabling TLS certificate verification removes server identity checks.",
        "Keep verification enabled and configure the correct CA bundle for private services.",
    ),
    "PY-TEMPFILE": (
        "mktemp returns a name without safely creating the file.",
        "Use tempfile.NamedTemporaryFile or another API that creates the file atomically.",
    ),
    "PY-WEAK-HASH": (
        "MD5 and SHA-1 are not suitable for security-sensitive integrity or authentication.",
        "Use SHA-256 or a modern password-hashing function appropriate to the data.",
    ),
    "PY-PICKLE": (
        "Unpickling untrusted bytes can execute attacker-controlled object construction.",
        "Use a non-executable data format or accept pickle only from a trusted, integrity-checked source.",
    ),
}


def _dotted_name(node: ast.expr) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _has_true_keyword(node: ast.Call, name: str) -> bool:
    return any(
        keyword.arg == name
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is True
        for keyword in node.keywords
    )


def _has_false_keyword(node: ast.Call, name: str) -> bool:
    return any(
        keyword.arg == name
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for keyword in node.keywords
    )


def _is_dynamic_sql(node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return True
    return False


class _SourceVisitor(ast.NodeVisitor):
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.findings: list[dict[str, Any]] = []

    def _add(self, rule_id: str, node: ast.AST, severity: str) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        excerpt = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        title = {
            "PY-EVAL": "Dynamic Python evaluation",
            "PY-SHELL": "Subprocess call enables shell interpretation",
            "PY-SQL-FSTRING": "SQL statement is dynamically constructed",
            "PY-YAML-LOAD": "YAML loader may construct Python objects",
            "PY-TLS-VERIFY": "TLS certificate verification is disabled",
            "PY-TEMPFILE": "Unsafe temporary-file name generation",
            "PY-WEAK-HASH": "Legacy hash algorithm is used",
            "PY-PICKLE": "Pickle data is deserialized",
        }[rule_id]
        cwe = {
            "PY-EVAL": "CWE-95",
            "PY-SHELL": "CWE-78",
            "PY-SQL-FSTRING": "CWE-89",
            "PY-YAML-LOAD": "CWE-502",
            "PY-TLS-VERIFY": "CWE-295",
            "PY-TEMPFILE": "CWE-377",
            "PY-WEAK-HASH": "CWE-327",
            "PY-PICKLE": "CWE-502",
        }[rule_id]
        remediation, suggestion = _REMEDIATION[rule_id]
        self.findings.append(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "cwe": cwe,
                "line": line,
                "column": col + 1,
                "excerpt": redact_sensitive_text(excerpt[:240]),
                "remediation": remediation,
                "review_suggestion": suggestion,
                "automatic_change": False,
            }
        )

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted_name(node.func)
        if name in {"eval", "exec"}:
            self._add("PY-EVAL", node, "high")
        elif name in {
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_call",
            "subprocess.check_output",
        } and _has_true_keyword(node, "shell"):
            self._add("PY-SHELL", node, "high")
        elif name in {"yaml.load", "yaml.full_load"} and not (
            any(
                keyword.arg in {"Loader", "loader"}
                and isinstance(keyword.value, ast.Attribute)
                and keyword.value.attr in {"SafeLoader", "CSafeLoader"}
                for keyword in node.keywords
            )
            or any(
                isinstance(argument, ast.Attribute)
                and argument.attr in {"SafeLoader", "CSafeLoader"}
                for argument in node.args[1:]
            )
        ):
            self._add("PY-YAML-LOAD", node, "high")
        elif name == "tempfile.mktemp":
            self._add("PY-TEMPFILE", node, "medium")
        elif name in {"pickle.loads", "pickle.load"}:
            self._add("PY-PICKLE", node, "high")
        elif name.startswith(("requests.", "httpx.")) and _has_false_keyword(node, "verify"):
            self._add("PY-TLS-VERIFY", node, "medium")
        elif (
            name.endswith((".execute", ".executemany"))
            and node.args
            and _is_dynamic_sql(node.args[0])
        ):
            self._add("PY-SQL-FSTRING", node, "medium")
        elif name in {"hashlib.md5", "hashlib.sha1"} and not _has_false_keyword(
            node, "usedforsecurity"
        ):
            self._add("PY-WEAK-HASH", node, "low")
        self.generic_visit(node)


def analyze_python_source(source: str, *, filename: str = "source.py") -> dict[str, Any]:
    """Parse one bounded Python source string and return reviewable findings."""
    if len(source) > MAX_SOURCE_CHARS:
        raise ValueError(f"Source exceeds the {MAX_SOURCE_CHARS:,}-character limit")
    if "\x00" in source:
        raise ValueError("Source contains a NUL byte")
    try:
        tree = ast.parse(source, filename=filename, mode="exec")
        visitor = _SourceVisitor(source.splitlines())
        visitor.visit(tree)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        if isinstance(exc, SyntaxError):
            location = f" at line {exc.lineno}" if exc.lineno is not None else ""
            detail = f"Python syntax error{location}: {exc.msg}"
        else:
            detail = "Source could not be parsed within the safety limits"
        return {
            "filename": filename[:200],
            "parsed": False,
            "error": detail,
            "findings": [],
            "note": "Source was not executed or stored.",
        }

    findings = sorted(
        visitor.findings,
        key=lambda finding: (
            _SEVERITY_ORDER[finding["severity"]],
            finding["line"],
            finding["column"],
            finding["rule_id"],
        ),
    )[:MAX_SOURCE_FINDINGS]
    return {
        "filename": filename.replace("\\", "/").rsplit("/", 1)[-1][:200],
        "parsed": True,
        "rules_run": 8,
        "findings": findings,
        "findings_truncated": len(visitor.findings) > MAX_SOURCE_FINDINGS,
        "automatic_changes": False,
        "note": (
            "Offline AST heuristics only. Review each result; no findings does not "
            "prove the source is safe. Source was not executed or stored."
        ),
    }
