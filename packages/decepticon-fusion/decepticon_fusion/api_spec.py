"""Offline inventory of OpenAPI 3.x, Swagger 2.0 and Postman v2.1 specifications.

Recognition and base-URL extraction are adapted from Strix
(https://github.com/usestrix/strix, ``strix/utils/api_spec.py`` at commit
1435efc26a73d0fcf7f8f2e572c610980716d71d), Apache-2.0; see
``licenses/Strix-Apache-2.0.txt``. Modified for Decepticon Fusion: the Postman
cloud API fetch is removed, YAML aliases are rejected, output is bounded, URLs
carrying credentials are dropped, and an operation inventory is added.

Nothing here sends a request. Declared hosts are information for the operator;
they never add anything to an engagement's authorised scope.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

import yaml

MAX_SPEC_CHARS = 2_000_000
MAX_OPERATIONS = 2_000
_MAX_URL_CHARS = 2_048
_MAX_POSTMAN_DEPTH = 25
_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
_SERVER_VAR = re.compile(r"\{([^{}/]+)\}")
_POSTMAN_VAR = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")


class SpecParseError(ValueError):
    """Raised when a specification cannot be read or recognised."""


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader that refuses aliases, which can expand exponentially."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise SpecParseError("YAML aliases are not supported in API specifications")
        return super().compose_node(parent, index)


def parse_spec(text: str) -> dict[str, Any]:
    """Parse JSON or YAML text into a mapping."""
    if len(text) > MAX_SPEC_CHARS:
        raise SpecParseError(f"Specification exceeds {MAX_SPEC_CHARS} characters")
    try:
        try:
            data: Any = json.loads(text)
        except json.JSONDecodeError:
            data = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - SafeLoader subclass
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        if isinstance(exc, SpecParseError):
            raise
        raise SpecParseError("Specification is not valid JSON or YAML") from exc
    if not isinstance(data, dict):
        raise SpecParseError("Specification does not contain a mapping at the top level")
    return data


def classify_spec(raw: dict[str, Any]) -> str | None:
    """Return ``openapi`` / ``swagger`` / ``postman``, or ``None`` if unrecognised."""
    if isinstance(raw.get("openapi"), str):
        return "openapi"
    if str(raw.get("swagger", ""))[:1] == "2":
        return "swagger"
    info = raw.get("info")
    if isinstance(info, dict) and ("_postman_id" in info or "item" in raw):
        return "postman"
    return None


def _text(value: Any, default: str = "") -> str:
    """Accept scalar values only, so nested structures are never stringified."""
    if isinstance(value, (str, int, float)):
        return str(value)[:_MAX_URL_CHARS].strip()
    return default


def _absolute_urls(candidates: list[str]) -> list[str]:
    urls: list[str] = []
    for candidate in candidates:
        value = candidate.strip()
        if len(value) > _MAX_URL_CHARS:
            continue
        try:
            split = urlsplit(value)
        except ValueError:
            continue
        if split.scheme in ("http", "https") and split.netloc and "@" not in split.netloc:
            urls.append(value.rstrip("/"))
    return list(dict.fromkeys(urls))


def _substitute(pattern: re.Pattern[str], text: str, values: dict[str, str]) -> str:
    result = text
    for match in list(pattern.finditer(text))[:20]:
        replacement = values.get(match.group(1), match.group(0))
        result = result.replace(match.group(0), replacement)[: _MAX_URL_CHARS + 1]
    return result


def _openapi_base_urls(raw: dict[str, Any]) -> list[str]:
    servers = raw.get("servers")
    if not isinstance(servers, list):
        return []
    urls: list[str] = []
    for server in servers[:100]:
        if not isinstance(server, dict):
            continue
        variables = server.get("variables")
        defaults = {
            str(name): _text(spec.get("default"))
            for name, spec in (variables.items() if isinstance(variables, dict) else [])
            if isinstance(spec, dict) and spec.get("default") is not None
        }
        urls.append(_substitute(_SERVER_VAR, _text(server.get("url")), defaults))
    return _absolute_urls(urls)


def _swagger_base_urls(raw: dict[str, Any]) -> list[str]:
    host = _text(raw.get("host"))
    if not host:
        return []
    schemes = raw.get("schemes")
    schemes = schemes if isinstance(schemes, list) and schemes else ["https"]
    base_path = _text(raw.get("basePath"))
    return _absolute_urls(
        [f"{scheme}://{host}{base_path}" for scheme in schemes[:4] if isinstance(scheme, str)]
    )


def _walk_postman(
    items: Any,
    found: list[tuple[str, str, dict[str, Any]]],
    inherited_auth: Any,
    depth: int = 0,
) -> None:
    if depth > _MAX_POSTMAN_DEPTH or not isinstance(items, list):
        return
    for node in items:
        if len(found) > MAX_OPERATIONS or not isinstance(node, dict):
            continue
        auth = node.get("auth", inherited_auth)
        if isinstance(node.get("item"), list):
            _walk_postman(node["item"], found, auth, depth + 1)
            continue
        request = node.get("request")
        if not isinstance(request, dict):
            continue
        url = request.get("url")
        if isinstance(url, dict):
            url = url.get("raw")
        effective = request.get("auth", auth)
        declared = isinstance(effective, dict) and effective.get("type") != "noauth"
        found.append(
            (
                _text(request.get("method"), "GET").upper()[:10],
                _text(url),
                {"auth_declared": declared},
            )
        )


def analyze_spec(text: str) -> dict[str, Any]:
    """Return the format, declared base URLs, operations and review notes."""
    raw = parse_spec(text)
    spec_format = classify_spec(raw)
    if spec_format is None:
        raise SpecParseError("File is not a recognised OpenAPI, Swagger, or Postman spec")
    info = raw.get("info")
    info = info if isinstance(info, dict) else {}
    operations: list[dict[str, Any]] = []
    truncated = False

    if spec_format == "postman":
        variables = {
            str(entry["key"]): _text(entry.get("value"))
            for entry in (raw.get("variable") if isinstance(raw.get("variable"), list) else [])
            if isinstance(entry, dict) and isinstance(entry.get("key"), str)
        }
        requests: list[tuple[str, str, dict[str, Any]]] = []
        _walk_postman(raw.get("item"), requests, raw.get("auth"))
        truncated = len(requests) > MAX_OPERATIONS
        hosts: list[str] = []
        for method, url, extra in requests[:MAX_OPERATIONS]:
            resolved = _substitute(_POSTMAN_VAR, url, variables)
            try:
                split = urlsplit(resolved)
            except ValueError:
                split = urlsplit("")
            if split.scheme and split.netloc:
                hosts.append(f"{split.scheme}://{split.netloc}")
                path = split.path or "/"
            else:
                # Unresolved host templates: keep the path, never query values.
                path = url.split("?", 1)[0].split("#", 1)[0]
            operations.append({"method": method, "path": path, **extra})
        base_urls = _absolute_urls(sorted(set(hosts)))
    else:
        base_urls = _openapi_base_urls(raw) if spec_format == "openapi" else _swagger_base_urls(raw)
        paths = raw.get("paths")
        for path, item in (paths if isinstance(paths, dict) else {}).items():
            if not isinstance(item, dict):
                continue
            for method in _METHODS:
                operation = item.get(method)
                if not isinstance(operation, dict):
                    continue
                if len(operations) >= MAX_OPERATIONS:
                    truncated = True
                    break
                security = operation.get("security", raw.get("security"))
                # An empty requirement object ({}) means anonymous access is allowed.
                declared = (
                    isinstance(security, list)
                    and bool(security)
                    and all(isinstance(entry, dict) and entry for entry in security)
                )
                operations.append(
                    {"method": method.upper(), "path": _text(path), "auth_declared": declared}
                )

    notes: list[str] = []
    plain = [url for url in base_urls if url.startswith("http://")]
    if plain:
        notes.append(f"{len(plain)} declared base URL(s) use unencrypted HTTP.")
    unauthenticated = sum(not op["auth_declared"] for op in operations)
    if unauthenticated:
        notes.append(
            f"{unauthenticated} operation(s) declare no required authentication in this file; "
            "confirm against the implementation."
        )
    if truncated:
        notes.append(f"Only the first {MAX_OPERATIONS} operations are listed.")
    return {
        "format": spec_format,
        "title": _text(info.get("title") or info.get("name"), "API") or "API",
        "base_urls": base_urls,
        "operation_count": len(operations),
        "operations": operations,
        "review_notes": notes,
        "scope_notice": "Declared hosts are not authorised targets. No requests were sent.",
    }
