"""Unified local & cloud AI model router and management layer.

Supports Ollama, LM Studio, llama.cpp, OpenAI-compatible local endpoints,
and optional cloud providers (OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek)
under strict PrivacyMode and EgressPolicyEngine enforcement.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    build_opener,
)

from pydantic import BaseModel, Field

from decepticon_core.types.llm import LLMModelMapping
from decepticon_fusion.hardware import HardwareInfo
from decepticon_fusion.privacy import (
    DataClassification,
    EgressCategory,
    EgressPolicyEngine,
    PrivacyMode,
    is_local_destination,
    normalize_http_origin,
)

LOCAL_PROVIDER_KINDS = frozenset(
    {"ollama", "local_ollama", "lm_studio", "llama_cpp", "openai_compatible", "self_hosted"}
)
CLOUD_PROVIDER_KINDS = frozenset(
    {"openai", "anthropic", "gemini", "openrouter", "deepseek", "hosted"}
)
STREAM_CONNECT_TIMEOUT_SECONDS = 5.0


class ModelDescriptor(BaseModel):
    model_id: str
    provider_name: str
    context_window: int | None = None
    capabilities: list[str] = Field(default_factory=list)
    supports_tools: bool | None = None
    supports_structured_output: bool | None = None
    estimated_vram_mb: int | None = None
    quantization: str | None = None
    custom: bool = False


@dataclass(frozen=True)
class ProviderProfile:
    name: str
    kind: str  # ollama | lm_studio | llama_cpp | openai_compatible | self_hosted | openai | anthropic | gemini | openrouter | deepseek
    base_url: str | None = None
    api_key_env: str | None = None
    timeout_seconds: float = 60.0
    max_concurrent: int = 1
    cost_per_1k_tokens_usd: float = 0.0
    retention_note: str = ""
    enabled: bool = True

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("provider name must not be empty")
        if not math.isfinite(self.timeout_seconds) or not 0 < self.timeout_seconds <= 300:
            raise ValueError("provider timeout must be greater than 0 and at most 300 seconds")
        if self.max_concurrent < 1:
            raise ValueError("provider concurrency must be at least 1")
        if not math.isfinite(self.cost_per_1k_tokens_usd) or self.cost_per_1k_tokens_usd < 0:
            raise ValueError("provider token cost must not be negative")
        if self.base_url is not None:
            if normalize_http_origin(self.base_url) is None or urlsplit(self.base_url).query:
                raise ValueError(
                    "provider base_url must be a valid HTTP(S) URL without credentials or query parameters"
                )
        else:
            self.resolved_base_url()

    @property
    def is_local(self) -> bool:
        if self.kind in LOCAL_PROVIDER_KINDS and self.base_url:
            return is_local_destination(self.base_url)
        return (
            self.kind in {"ollama", "local_ollama", "lm_studio", "llama_cpp"} and not self.base_url
        )

    def resolved_base_url(self) -> str:
        if self.base_url:
            return self.base_url.rstrip("/")
        defaults = {
            "ollama": "http://127.0.0.1:11434",
            "local_ollama": "http://127.0.0.1:11434",
            "lm_studio": "http://127.0.0.1:1234/v1",
            "llama_cpp": "http://127.0.0.1:8080/v1",
            "openai": "https://api.openai.com/v1",
            "hosted": "https://api.openai.com/v1",
            "openrouter": "https://openrouter.ai/api/v1",
            "deepseek": "https://api.deepseek.com/v1",
        }
        if self.kind not in defaults:
            raise ValueError(f"provider kind {self.kind!r} requires an explicit base_url")
        return defaults[self.kind]

    def is_credential_configured(self) -> bool:
        if self.kind in LOCAL_PROVIDER_KINDS and not self.api_key_env:
            return True
        if not self.api_key_env:
            return False
        return bool(os.environ.get(self.api_key_env))


@dataclass
class TokenUsageStats:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    estimated_cost_usd: float = 0.0
    total_requests: int = 0
    last_latency_ms: float = 0.0
    streamed_requests: int = 0
    last_stream_ttft_ms: float | None = None
    last_stream_tokens_per_second: float | None = None


@dataclass
class _ActiveInference:
    profile_name: str
    cancelled: threading.Event = field(default_factory=threading.Event)
    response: Any | None = None
    started: bool = False
    finished: bool = False
    content: str = ""
    estimated_prompt_tokens: int = 0
    reported_prompt_tokens: int | None = None
    reported_completion_tokens: int | None = None
    started_at: float = 0.0
    first_token_at: float | None = None
    usage_recorded: bool = False
    record_partial_usage: Callable[[], None] | None = None


def _interrupt_http_response(response: Any) -> None:
    """Interrupt a blocked urllib read before closing the response wrapper."""
    sock = getattr(response, "sock", None)
    if sock is None:
        raw = getattr(getattr(response, "fp", None), "raw", None)
        sock = getattr(raw, "_sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        response.close()
    except (OSError, ValueError):
        pass


class _InterruptibleHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, *, on_connect: Callable[[Any], None], **kwargs: Any) -> None:
        self._on_connect = on_connect
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        configured_timeout = self.timeout
        self.timeout = min(configured_timeout, STREAM_CONNECT_TIMEOUT_SECONDS)
        try:
            super().connect()
        finally:
            self.timeout = configured_timeout
            if self.sock is not None:
                self.sock.settimeout(configured_timeout)
        self._on_connect(self)


class _InterruptibleHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, on_connect: Callable[[Any], None], **kwargs: Any) -> None:
        self._on_connect = on_connect
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        configured_timeout = self.timeout
        self.timeout = min(configured_timeout, STREAM_CONNECT_TIMEOUT_SECONDS)
        try:
            super().connect()
        finally:
            self.timeout = configured_timeout
            if self.sock is not None:
                self.sock.settimeout(configured_timeout)
        self._on_connect(self)


class _InterruptibleHTTPHandler(HTTPHandler):
    def __init__(self, on_connect: Callable[[Any], None]) -> None:
        super().__init__()
        self._on_connect = on_connect

    def http_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            lambda host, **kwargs: _InterruptibleHTTPConnection(
                host,
                on_connect=self._on_connect,
                **kwargs,
            ),
            req,
        )


class _InterruptibleHTTPSHandler(HTTPSHandler):
    def __init__(self, on_connect: Callable[[Any], None]) -> None:
        super().__init__()
        self._on_connect = on_connect

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            lambda host, **kwargs: _InterruptibleHTTPSConnection(
                host,
                on_connect=self._on_connect,
                **kwargs,
            ),
            req,
            context=self._context,
            check_hostname=self._check_hostname,
        )


class InferenceResult(BaseModel):
    provider_name: str
    model_id: str
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_ms: float = 0.0
    time_to_first_token_ms: float | None = None
    tokens_per_second: float | None = None
    structured_valid: bool | None = None
    redacted_egress: bool = False


class _SameOriginRedirectHandler(HTTPRedirectHandler):
    """Reject provider redirects that could move prompts or credentials elsewhere."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if normalize_http_origin(req.full_url) != normalize_http_origin(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class FusionModelRouter:
    """Provider-independent local & optional cloud AI router."""

    TASK_ROLES: tuple[str, ...] = (
        "general_reasoning",
        "code_analysis",
        "defensive_security",
        "report_generation",
        "reflection",
        "evidence_summarisation",
        "embeddings",
    )

    def __init__(
        self,
        mapping: LLMModelMapping | None = None,
        *,
        egress: EgressPolicyEngine | None = None,
    ) -> None:
        self._mapping = mapping or LLMModelMapping()
        self.egress = egress or EgressPolicyEngine(mode=PrivacyMode.LOCAL_ONLY)
        self._profiles: dict[str, ProviderProfile] = {}
        self._models: dict[str, ModelDescriptor] = {}
        self._role_assignments: dict[str, str] = {}
        self._role_context_tokens: dict[str, int] = {}
        self._default_model: str | None = None
        self._usage: dict[str, TokenUsageStats] = {}
        self._active_requests: dict[str, int] = {}
        self._active_inference: dict[str, _ActiveInference] = {}
        self._state_lock = threading.RLock()
        self._usage_sink: Callable[[dict[str, dict[str, Any]]], None] | None = None

    def set_usage_sink(
        self,
        sink: Callable[[dict[str, dict[str, Any]]], None] | None,
    ) -> None:
        self._usage_sink = sink

    def usage_snapshot(self) -> dict[str, dict[str, Any]]:
        with self._state_lock:
            return {name: asdict(stats) for name, stats in self._usage.items()}

    def restore_usage(self, snapshot: dict[str, dict[str, Any]]) -> None:
        restored: dict[str, TokenUsageStats] = {}
        for name, raw in snapshot.items():
            restored[name] = TokenUsageStats(
                prompt_tokens=max(0, int(raw.get("prompt_tokens", 0))),
                completion_tokens=max(0, int(raw.get("completion_tokens", 0))),
                estimated_cost_usd=max(0.0, float(raw.get("estimated_cost_usd", 0.0))),
                total_requests=max(0, int(raw.get("total_requests", 0))),
                last_latency_ms=max(0.0, float(raw.get("last_latency_ms", 0.0))),
                streamed_requests=max(0, int(raw.get("streamed_requests", 0))),
                last_stream_ttft_ms=(
                    max(0.0, float(raw["last_stream_ttft_ms"]))
                    if raw.get("last_stream_ttft_ms") is not None
                    else None
                ),
                last_stream_tokens_per_second=(
                    max(0.0, float(raw["last_stream_tokens_per_second"]))
                    if raw.get("last_stream_tokens_per_second") is not None
                    else None
                ),
            )
        with self._state_lock:
            self._usage = restored

    def register_profile(self, profile: ProviderProfile) -> None:
        self._profiles[profile.name] = profile

    def remove_profile(self, name: str) -> bool:
        return self._profiles.pop(name, None) is not None

    def list_profiles(self) -> list[ProviderProfile]:
        return list(self._profiles.values())

    def register_model(self, model: ModelDescriptor) -> None:
        key = f"{model.provider_name}:{model.model_id}"
        with self._state_lock:
            self._models[key] = model
            if self._default_model is None:
                self._default_model = key

    def list_models(self) -> list[ModelDescriptor]:
        with self._state_lock:
            return list(self._models.values())

    def active_inference_count(self) -> int:
        """Return the number of currently tracked inference streams."""
        with self._state_lock:
            return len(self._active_inference)

    def _replace_provider_models(
        self,
        provider_name: str,
        models: list[ModelDescriptor],
    ) -> None:
        """Replace a provider's discovered catalog after a complete successful scan."""
        with self._state_lock:
            for key, model in list(self._models.items()):
                if model.provider_name == provider_name and not model.custom:
                    self._models.pop(key, None)
            for model in models:
                key = f"{model.provider_name}:{model.model_id}"
                self._models[key] = model
            if self._default_model not in self._models:
                self._default_model = next(iter(self._models), None)

    def assign_role_model(
        self,
        role: str,
        provider_name: str,
        model_id: str,
        *,
        context_tokens: int | None = None,
    ) -> None:
        if role not in self.TASK_ROLES:
            raise ValueError(f"unsupported task role {role!r}")
        if context_tokens is not None and context_tokens < 1:
            raise ValueError("context_tokens must be at least 1")
        self._role_assignments[role] = f"{provider_name}:{model_id}"
        if context_tokens is not None:
            self._role_context_tokens[role] = context_tokens

    def get_role_assignments(self) -> dict[str, str]:
        return dict(self._role_assignments)

    def get_role_context_tokens(self) -> dict[str, int]:
        return dict(self._role_context_tokens)

    def restore_role_context_tokens(self, snapshot: dict[str, int]) -> None:
        restored = {
            role: int(tokens)
            for role, tokens in snapshot.items()
            if role in self.TASK_ROLES and int(tokens) >= 1
        }
        self._role_context_tokens = restored

    def resolve_role_chain(self, role: str) -> list[str]:
        if role in self._role_assignments:
            return [self._role_assignments[role]]
        assignment = self._mapping.get_assignment(role)
        return [assignment.primary, *assignment.fallbacks]

    def _http_json(
        self,
        *,
        url: str,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        proxy_handler = ProxyHandler({}) if is_local_destination(url) else ProxyHandler()
        opener = build_opener(proxy_handler, _SameOriginRedirectHandler())
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def discover_models(self, profile_name: str) -> list[ModelDescriptor]:
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled:
            return []
        base = profile.resolved_base_url()
        decision = self.egress.evaluate(
            category=EgressCategory.MODEL_REQUEST,
            destination=base,
            classification=DataClassification.PUBLIC,
        )
        if not decision.allowed:
            raise PermissionError(decision.reason)

        headers: dict[str, str] = {}
        if profile.api_key_env and os.environ.get(profile.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[profile.api_key_env]}"

        discovered: list[ModelDescriptor] = []
        if profile.kind in {"ollama", "local_ollama"}:
            data = self._http_json(
                url=f"{base}/api/tags", headers=headers, timeout=profile.timeout_seconds
            )
            for m in data.get("models", []):
                mid = str(m.get("name", ""))
                if not mid:
                    continue
                try:
                    metadata = self._http_json(
                        url=f"{base}/api/show",
                        method="POST",
                        payload={"model": mid},
                        headers=headers,
                        timeout=profile.timeout_seconds,
                    )
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        raise
                    metadata = {}
                capabilities = metadata.get("capabilities", [])
                if not isinstance(capabilities, list):
                    capabilities = []
                capabilities = [str(value) for value in capabilities if isinstance(value, str)]
                context_window = self._reported_context_window(metadata.get("model_info", {}))
                supports_tools = "tools" in capabilities if capabilities else None
                supports_structured = (
                    any(value in capabilities for value in ("structured_output", "json"))
                    if capabilities
                    else None
                )
                desc = ModelDescriptor(
                    model_id=mid,
                    provider_name=profile.name,
                    context_window=context_window,
                    capabilities=capabilities,
                    supports_tools=supports_tools,
                    supports_structured_output=supports_structured,
                )
                discovered.append(desc)
        else:
            data = self._http_json(
                url=f"{base}/models", headers=headers, timeout=profile.timeout_seconds
            )
            for m in data.get("data", []):
                mid = str(m.get("id", ""))
                if not mid:
                    continue
                capabilities = m.get("capabilities", [])
                if not isinstance(capabilities, list):
                    capabilities = []
                capabilities = [str(value) for value in capabilities if isinstance(value, str)]
                desc = ModelDescriptor(
                    model_id=mid,
                    provider_name=profile.name,
                    context_window=self._reported_context_window(m),
                    capabilities=capabilities,
                    supports_tools=m.get("supports_tools")
                    if isinstance(m.get("supports_tools"), bool)
                    else ("tools" in capabilities if capabilities else None),
                    supports_structured_output=(
                        m.get("supports_structured_output")
                        if isinstance(m.get("supports_structured_output"), bool)
                        else (
                            any(value in capabilities for value in ("structured_output", "json"))
                            if capabilities
                            else None
                        )
                    ),
                )
                discovered.append(desc)
        self._replace_provider_models(profile.name, discovered)
        return discovered

    @staticmethod
    def _reported_context_window(metadata: Any) -> int | None:
        """Return a provider-reported context limit without inventing a default."""
        if not isinstance(metadata, dict):
            return None
        for key, value in metadata.items():
            if key.lower().endswith(("context_length", "n_ctx_train")):
                try:
                    parsed = int(value)
                except (TypeError, ValueError):
                    continue
                if parsed > 0:
                    return parsed
            if isinstance(value, dict):
                nested = FusionModelRouter._reported_context_window(value)
                if nested is not None:
                    return nested
        return None

    def check_provider_health(
        self, profile_name: str, *, probe_network: bool = False
    ) -> dict[str, Any]:
        profile = self._profiles.get(profile_name)
        if profile is None:
            return {"profile": profile_name, "healthy": False, "reason": "unregistered"}
        if not profile.enabled:
            return {"profile": profile_name, "healthy": False, "reason": "disabled"}
        if not profile.is_credential_configured():
            return {
                "profile": profile_name,
                "healthy": False,
                "reason": f"missing credential env var {profile.api_key_env}",
            }
        base = profile.resolved_base_url()
        if not probe_network:
            return {
                "profile": profile_name,
                "healthy": True,
                "kind": profile.kind,
                "base_url": base,
            }

        decision = self.egress.evaluate(
            category=EgressCategory.MODEL_REQUEST,
            destination=base,
            classification=DataClassification.PUBLIC,
        )
        if not decision.allowed:
            return {"profile": profile_name, "healthy": False, "reason": decision.reason}

        t0 = time.perf_counter()
        try:
            self.discover_models(profile_name)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return {
                "profile": profile_name,
                "healthy": True,
                "kind": profile.kind,
                "latency_ms": latency_ms,
            }
        except Exception as exc:
            return {"profile": profile_name, "healthy": False, "reason": str(exc)}

    def infer(
        self,
        *,
        profile_name: str,
        model_id: str,
        prompt: str,
        classification: DataClassification = DataClassification.INTERNAL,
        explicit_approval: bool = False,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        require_json: bool = False,
    ) -> InferenceResult:
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled:
            raise ValueError(f"provider {profile_name!r} is unavailable or disabled")
        if not profile.is_credential_configured():
            raise PermissionError(f"missing credential env var {profile.api_key_env}")

        base = profile.resolved_base_url()
        decision = self.egress.evaluate(
            category=EgressCategory.MODEL_REQUEST,
            destination=base,
            classification=classification,
            bytes_estimate=len(prompt.encode("utf-8")),
            explicit_approval=explicit_approval,
            retention_note=profile.retention_note,
        )
        if not decision.allowed:
            raise PermissionError(decision.reason)

        if not self.acquire_slot(profile_name):
            raise RuntimeError(f"concurrency limit reached for provider {profile_name!r}")

        safe_prompt = self.egress.prepare_payload(prompt, destination=base)
        headers: dict[str, str] = {}
        if profile.api_key_env and os.environ.get(profile.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[profile.api_key_env]}"

        t0 = time.perf_counter()
        try:
            if profile.kind in {"ollama", "local_ollama"}:
                body: dict[str, Any] = {
                    "model": model_id,
                    "prompt": safe_prompt,
                    "stream": False,
                    "options": {"temperature": temperature, "num_predict": max_tokens},
                }
                if require_json:
                    body["format"] = "json"
                resp = self._http_json(
                    url=f"{base}/api/generate",
                    method="POST",
                    payload=body,
                    headers=headers,
                    timeout=profile.timeout_seconds,
                )
                content = str(resp.get("response", ""))
                p_tok = int(resp.get("prompt_eval_count", max(1, len(safe_prompt) // 4)))
                c_tok = int(resp.get("eval_count", max(1, len(content) // 4)))
            else:
                body = {
                    "model": model_id,
                    "messages": [{"role": "user", "content": safe_prompt}],
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                if require_json:
                    body["response_format"] = {"type": "json_object"}
                resp = self._http_json(
                    url=f"{base}/chat/completions",
                    method="POST",
                    payload=body,
                    headers=headers,
                    timeout=profile.timeout_seconds,
                )
                choices = resp.get("choices", [])
                content = str(choices[0]["message"]["content"]) if choices else ""
                usage = resp.get("usage", {})
                p_tok = int(usage.get("prompt_tokens", max(1, len(safe_prompt) // 4)))
                c_tok = int(usage.get("completion_tokens", max(1, len(content) // 4)))

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            structured_valid: bool | None = None
            if require_json:
                try:
                    json.loads(content)
                    structured_valid = True
                except json.JSONDecodeError:
                    structured_valid = False

            self.record_usage(
                profile_name,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                latency_ms=latency_ms,
            )
            return InferenceResult(
                provider_name=profile_name,
                model_id=model_id,
                content=content,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                latency_ms=latency_ms,
                structured_valid=structured_valid,
                redacted_egress=decision.redacted,
            )
        finally:
            self.release_slot(profile_name)

    def stream_infer(
        self,
        *,
        request_id: str,
        profile_name: str,
        model_id: str,
        prompt: str,
        classification: DataClassification = DataClassification.INTERNAL,
        explicit_approval: bool = False,
        temperature: float = 0.2,
        max_tokens: int = 1024,
        require_json: bool = False,
    ) -> Iterator[dict[str, Any]]:
        """Stream provider text; connect waits cap at 5s and reads use provider timeout.

        Cancellation shuts down the active socket immediately. If cancellation
        arrives before a socket exists, connection setup is bounded by five
        seconds; once connected, provider reads use the configured timeout
        (maximum 300 seconds) unless cancellation shuts them down first.
        """
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled:
            raise ValueError(f"provider {profile_name!r} is unavailable or disabled")
        if not profile.is_credential_configured():
            raise PermissionError(f"missing credential env var {profile.api_key_env}")

        base = profile.resolved_base_url()
        decision = self.egress.evaluate(
            category=EgressCategory.MODEL_REQUEST,
            destination=base,
            classification=classification,
            bytes_estimate=len(prompt.encode("utf-8")),
            explicit_approval=explicit_approval,
            retention_note=profile.retention_note,
        )
        if not decision.allowed:
            raise PermissionError(decision.reason)
        safe_prompt = self.egress.prepare_payload(prompt, destination=base)
        headers: dict[str, str] = {}
        if profile.api_key_env and os.environ.get(profile.api_key_env):
            headers["Authorization"] = f"Bearer {os.environ[profile.api_key_env]}"
        if not self.acquire_slot(profile_name):
            raise RuntimeError(f"concurrency limit reached for provider {profile_name!r}")

        state = _ActiveInference(profile_name=profile_name)
        with self._state_lock:
            if request_id in self._active_inference:
                self.release_slot(profile_name)
                raise ValueError("inference request ID is already active")
            self._active_inference[request_id] = state

        def generate() -> Iterator[dict[str, Any]]:
            state.estimated_prompt_tokens = max(1, len(safe_prompt) // 4)
            response: Any | None = None
            started_at = time.perf_counter()
            state.started_at = started_at

            def record_partial_usage() -> None:
                with self._state_lock:
                    if state.usage_recorded or not state.content:
                        return
                    state.usage_recorded = True
                    prompt_count = state.reported_prompt_tokens or state.estimated_prompt_tokens
                    completion_count = state.reported_completion_tokens or max(
                        1, len(state.content) // 4
                    )
                    now = time.perf_counter()
                    latency = round((now - state.started_at) * 1000.0, 2)
                    ttft = (
                        round((state.first_token_at - state.started_at) * 1000.0, 2)
                        if state.first_token_at is not None
                        else None
                    )
                    tokens_per_second = (
                        round(completion_count / max(now - state.first_token_at, 0.001), 2)
                        if state.first_token_at is not None
                        else None
                    )
                self.record_usage(
                    profile_name,
                    prompt_tokens=prompt_count,
                    completion_tokens=completion_count,
                    latency_ms=latency,
                    stream_ttft_ms=ttft,
                    stream_tokens_per_second=tokens_per_second,
                )

            state.record_partial_usage = record_partial_usage

            def register_connection(connection: Any) -> None:
                with self._state_lock:
                    state.response = connection
                    close_immediately = state.cancelled.is_set()
                if close_immediately:
                    _interrupt_http_response(connection)

            try:
                with self._state_lock:
                    cancelled_before_start = state.cancelled.is_set() or state.finished
                    if not cancelled_before_start:
                        state.started = True
                if cancelled_before_start:
                    yield {"type": "cancelled", "content": ""}
                    return

                is_ollama = profile.kind in {"ollama", "local_ollama"}
                if is_ollama:
                    body: dict[str, Any] = {
                        "model": model_id,
                        "prompt": safe_prompt,
                        "stream": True,
                        "options": {"temperature": temperature, "num_predict": max_tokens},
                    }
                    if require_json:
                        body["format"] = "json"
                    url = f"{base}/api/generate"
                else:
                    body = {
                        "model": model_id,
                        "messages": [{"role": "user", "content": safe_prompt}],
                        "temperature": temperature,
                        "max_tokens": max_tokens,
                        "stream": True,
                    }
                    if require_json:
                        body["response_format"] = {"type": "json_object"}
                    url = f"{base}/chat/completions"

                request = urllib.request.Request(
                    url,
                    data=json.dumps(body).encode("utf-8"),
                    method="POST",
                )
                request.add_header("Content-Type", "application/json")
                for key, value in headers.items():
                    request.add_header(key, value)
                proxy_handler = ProxyHandler({}) if is_local_destination(url) else ProxyHandler()
                opener = build_opener(
                    proxy_handler,
                    _InterruptibleHTTPHandler(register_connection),
                    _InterruptibleHTTPSHandler(register_connection),
                    _SameOriginRedirectHandler(),
                )
                response = opener.open(request, timeout=profile.timeout_seconds)
                with self._state_lock:
                    state.response = response
                    close_immediately = state.cancelled.is_set()
                if close_immediately:
                    _interrupt_http_response(response)

                for raw_line in response:
                    if state.cancelled.is_set():
                        break
                    line = raw_line.decode("utf-8").strip()
                    if not line:
                        continue
                    if is_ollama:
                        item = json.loads(line)
                        with self._state_lock:
                            if item.get("prompt_eval_count") is not None:
                                state.reported_prompt_tokens = int(item["prompt_eval_count"])
                            if item.get("eval_count") is not None:
                                state.reported_completion_tokens = int(item["eval_count"])
                        token = str(item.get("response", ""))
                        done = bool(item.get("done", False))
                    else:
                        if not line.startswith("data:"):
                            continue
                        data = line[5:].strip()
                        if data == "[DONE]":
                            break
                        item = json.loads(data)
                        usage = item.get("usage") or {}
                        with self._state_lock:
                            if usage.get("prompt_tokens") is not None:
                                state.reported_prompt_tokens = int(usage["prompt_tokens"])
                            if usage.get("completion_tokens") is not None:
                                state.reported_completion_tokens = int(usage["completion_tokens"])
                        choices = item.get("choices") or []
                        delta = choices[0].get("delta", {}) if choices else {}
                        token = str(delta.get("content", "") or "")
                        done = False
                    if token:
                        with self._state_lock:
                            if state.first_token_at is None:
                                state.first_token_at = time.perf_counter()
                            state.content += token
                        yield {"type": "token", "content": token}
                    if done:
                        break

                with self._state_lock:
                    cancelled = state.cancelled.is_set()
                    content = state.content
                    final_prompt_tokens = (
                        state.reported_prompt_tokens or state.estimated_prompt_tokens
                    )
                    final_completion_tokens = (
                        state.reported_completion_tokens
                        if state.reported_completion_tokens is not None
                        else max(1, len(content) // 4)
                        if content
                        else 0
                    )
                    first_token_at = state.first_token_at
                    already_recorded = state.usage_recorded

                if cancelled:
                    record_partial_usage()
                    yield {"type": "cancelled", "content": content}
                    return

                structured_valid: bool | None = None
                if require_json:
                    try:
                        json.loads(content)
                        structured_valid = True
                    except json.JSONDecodeError:
                        structured_valid = False
                latency_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
                now = time.perf_counter()
                ttft_ms = (
                    round((first_token_at - started_at) * 1000.0, 2)
                    if first_token_at is not None
                    else None
                )
                tokens_per_second = (
                    round(final_completion_tokens / max(now - first_token_at, 0.001), 2)
                    if first_token_at is not None
                    else None
                )
                if not already_recorded:
                    with self._state_lock:
                        if state.usage_recorded:
                            already_recorded = True
                        else:
                            state.usage_recorded = True
                    if not already_recorded:
                        self.record_usage(
                            profile_name,
                            prompt_tokens=final_prompt_tokens,
                            completion_tokens=final_completion_tokens,
                            latency_ms=latency_ms,
                            stream_ttft_ms=ttft_ms,
                            stream_tokens_per_second=tokens_per_second,
                        )
                result = InferenceResult(
                    provider_name=profile_name,
                    model_id=model_id,
                    content=content,
                    prompt_tokens=final_prompt_tokens,
                    completion_tokens=final_completion_tokens,
                    latency_ms=latency_ms,
                    time_to_first_token_ms=ttft_ms,
                    tokens_per_second=tokens_per_second,
                    structured_valid=structured_valid,
                    redacted_egress=decision.redacted,
                )
                yield {"type": "done", "result": result.model_dump(mode="json")}
            except Exception as exc:
                if state.cancelled.is_set():
                    record_partial_usage()
                    yield {"type": "cancelled", "content": state.content}
                else:
                    record_partial_usage()
                    yield {
                        "type": "error",
                        "message": f"provider request failed ({type(exc).__name__})",
                    }
            finally:
                if response is not None:
                    try:
                        response.close()
                    except (OSError, ValueError):
                        pass
                with self._state_lock:
                    state.response = None
                    should_release = not state.finished
                    state.finished = True
                    if self._active_inference.get(request_id) is state:
                        self._active_inference.pop(request_id, None)
                if should_release:
                    self.release_slot(profile_name)

        return generate()

    def cancel_inference(self, request_id: str) -> bool:
        """Cancel an active stream, persist partial usage, and free its slot.

        Active sockets are shut down synchronously. If connection setup has not
        produced a socket yet, its connection attempt has a five-second limit.
        """
        with self._state_lock:
            state = self._active_inference.get(request_id)
            if state is None or state.finished:
                return False
            state.cancelled.set()
            response = state.response
            state.finished = True
            self._active_inference.pop(request_id, None)
            record_partial_usage = state.record_partial_usage
        if response is not None:
            _interrupt_http_response(response)
        if record_partial_usage is not None:
            record_partial_usage()
        self.release_slot(state.profile_name)
        return True

    def local_assignment(self, role: str) -> tuple[str, str] | None:
        """Return (provider, model) for a role only when that provider is local."""
        provider, _, model = self._role_assignments.get(role, "").partition(":")
        profile = self._profiles.get(provider)
        if not model or profile is None or not profile.enabled or not profile.is_local:
            return None
        return provider, model

    def embed(self, profile_name: str, model_id: str, texts: list[str]) -> list[list[float]]:
        """Embed text with a loopback provider. Remote providers are always refused."""
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled or not profile.is_local:
            raise PermissionError("embeddings require an enabled local provider")
        base = profile.resolved_base_url()
        decision = self.egress.evaluate(
            category=EgressCategory.MODEL_REQUEST,
            destination=base,
            classification=DataClassification.INTERNAL,
        )
        if not decision.allowed:
            raise PermissionError(decision.reason)
        ollama = profile.kind in {"ollama", "local_ollama"}
        response = self._http_json(
            url=f"{base}/api/embed" if ollama else f"{base}/embeddings",
            method="POST",
            payload={"model": model_id, "input": texts},
            timeout=profile.timeout_seconds,
        )
        try:
            if ollama:
                rows = response["embeddings"]
            else:
                rows = [
                    item["embedding"]
                    for item in sorted(response["data"], key=lambda item: item.get("index", 0))
                ]
            return [[float(value) for value in row] for row in rows]
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise RuntimeError("provider returned a malformed embedding response") from exc

    def acquire_slot(self, profile_name: str) -> bool:
        profile = self._profiles.get(profile_name)
        if profile is None or not profile.enabled:
            return False
        with self._state_lock:
            current = self._active_requests.get(profile_name, 0)
            if current >= profile.max_concurrent:
                return False
            self._active_requests[profile_name] = current + 1
            return True

    def release_slot(self, profile_name: str) -> None:
        with self._state_lock:
            current = self._active_requests.get(profile_name, 0)
            if current > 0:
                self._active_requests[profile_name] = current - 1

    def record_usage(
        self,
        profile_name: str,
        *,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: float = 0.0,
        stream_ttft_ms: float | None = None,
        stream_tokens_per_second: float | None = None,
    ) -> TokenUsageStats:
        with self._state_lock:
            stats = self._usage.setdefault(profile_name, TokenUsageStats())
            prompt_tokens = max(0, prompt_tokens)
            completion_tokens = max(0, completion_tokens)
            stats.prompt_tokens += prompt_tokens
            stats.completion_tokens += completion_tokens
            stats.total_requests += 1
            stats.last_latency_ms = max(0.0, latency_ms)
            if stream_ttft_ms is not None:
                stats.streamed_requests += 1
                stats.last_stream_ttft_ms = max(0.0, stream_ttft_ms)
                stats.last_stream_tokens_per_second = max(0.0, stream_tokens_per_second or 0.0)
            profile = self._profiles.get(profile_name)
            rate = profile.cost_per_1k_tokens_usd if profile else 0.0
            stats.estimated_cost_usd += ((prompt_tokens + completion_tokens) / 1000.0) * rate
            snapshot = {name: asdict(value) for name, value in self._usage.items()}
            sink = self._usage_sink
            result = TokenUsageStats(**asdict(stats))
            if sink is not None:
                sink(snapshot)
            return result

    def get_usage(self, profile_name: str) -> TokenUsageStats:
        with self._state_lock:
            stats = self._usage.get(profile_name, TokenUsageStats())
            return TokenUsageStats(**asdict(stats))

    @staticmethod
    def recommend_models(hw: HardwareInfo) -> list[dict[str, Any]]:
        if hw.dedicated_vram_mb >= 12000:
            return [
                {"model": "qwen2.5-coder:14b-instruct-q4_K_M", "role": "code_analysis"},
                {"model": "llama3.1:8b-instruct-q5_K_M", "role": "general_reasoning"},
            ]
        if hw.dedicated_vram_mb >= 6000:
            return [
                {"model": "qwen2.5-coder:7b-instruct-q4_K_M", "role": "code_analysis"},
                {"model": "llama3.1:8b-instruct-q4_K_M", "role": "general_reasoning"},
                {"model": "nomic-embed-text", "role": "embeddings"},
            ]
        return [
            {"model": "qwen2.5:3b-instruct-q4_K_M", "role": "general_reasoning"},
            {"model": "nomic-embed-text", "role": "embeddings"},
        ]
