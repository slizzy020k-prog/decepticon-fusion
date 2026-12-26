"""Loopback-only provider failure, recovery and no-fallback behaviour."""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from decepticon_fusion import FusionModelRouter, ProviderProfile


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _router(port: int, timeout: float = 5.0) -> FusionModelRouter:
    router = FusionModelRouter()
    router.register_profile(
        ProviderProfile(
            name="local",
            kind="openai_compatible",
            base_url=f"http://127.0.0.1:{port}/v1",
            timeout_seconds=timeout,
        )
    )
    # A cloud profile that must never be contacted when the local one fails.
    router.register_profile(ProviderProfile(name="cloud", kind="hosted"))
    return router


def _serve(port: int, delay: float = 0.0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(delay)
            body = json.dumps({"choices": [{"message": {"content": "not json"}}]}).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _infer(router: FusionModelRouter, **kwargs: object):
    return router.infer(profile_name="local", model_id="m", prompt="hello", **kwargs)


def test_unreachable_provider_fails_without_fallback_then_recovers() -> None:
    port = _free_port()
    router = _router(port)

    health = router.check_provider_health("local", probe_network=True)
    assert health["healthy"] is False
    with pytest.raises(OSError):
        _infer(router)
    assert "cloud" not in router.usage_snapshot()
    assert not [e for e in router.egress.audit_log if "openai.com" in str(e)]

    server = _serve(port)
    try:
        # The failed request must have released the single concurrency slot.
        result = _infer(router, require_json=True)
    finally:
        server.shutdown()
        server.server_close()
    assert result.provider_name == "local"
    assert result.structured_valid is False


def test_slow_provider_times_out_and_releases_slot() -> None:
    port = _free_port()
    router = _router(port, timeout=0.2)
    server = _serve(port, delay=1.0)
    try:
        started = time.monotonic()
        with pytest.raises(OSError):
            _infer(router)
        assert time.monotonic() - started < 0.9
    finally:
        server.shutdown()
        server.server_close()
    assert router.acquire_slot("local")


@pytest.mark.parametrize("url", ["ftp://127.0.0.1/v1", "http://user:pw@127.0.0.1/v1", "not a url"])
def test_invalid_endpoint_is_rejected_at_registration(url: str) -> None:
    with pytest.raises(ValueError):
        ProviderProfile(name="bad", kind="openai_compatible", base_url=url)
