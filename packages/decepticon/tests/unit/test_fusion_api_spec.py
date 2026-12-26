"""Offline API-specification inventory: library, CLI and dashboard wiring."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from decepticon_fusion import DecepticonFusionControlPlane, create_dashboard_app
from decepticon_fusion.api_spec import MAX_SPEC_CHARS, SpecParseError, analyze_spec
from decepticon_fusion.cli import main as fusion_cli_main

OPENAPI = """
openapi: 3.0.1
info: {title: Shop API, version: "1"}
servers:
  - url: http://{region}.api.shop.test/v1
    variables: {region: {default: eu}}
  - url: https://user:secret@private.shop.test
security: [{key: []}]
paths:
  /users/{id}:
    get: {summary: Get user}
  /health:
    get: {security: []}
  /optional:
    get: {security: [{}, {key: []}]}
"""


def test_openapi_inventory_and_review_notes() -> None:
    result = analyze_spec(OPENAPI)
    assert result["format"] == "openapi"
    assert result["base_urls"] == ["http://eu.api.shop.test/v1"]
    assert {(o["path"], o["auth_declared"]) for o in result["operations"]} == {
        ("/users/{id}", True),
        ("/health", False),
        ("/optional", False),
    }
    assert any("unencrypted HTTP" in note for note in result["review_notes"])
    assert "secret" not in json.dumps(result)


def test_swagger_and_postman_without_leaking_credentials() -> None:
    swagger = analyze_spec(
        json.dumps(
            {
                "swagger": "2.0",
                "host": "legacy.test",
                "basePath": "/api",
                "paths": {"/orders": {"post": {}}},
            }
        )
    )
    assert swagger["base_urls"] == ["https://legacy.test/api"]
    assert swagger["operation_count"] == 1

    postman = analyze_spec(
        json.dumps(
            {
                "info": {"_postman_id": "1", "name": "Pets"},
                "variable": [{"key": "base", "value": "https://pets.test"}],
                "auth": {"type": "bearer", "bearer": [{"value": "topsecret"}]},
                "item": [
                    {"name": "a", "request": {"method": "get", "url": "{{base}}/pets?key=hidden"}},
                    {
                        "name": "b",
                        "request": {
                            "auth": {"type": "noauth"},
                            "url": {"raw": "{{unknown}}/x?token=hidden"},
                        },
                    },
                ],
            }
        )
    )
    assert postman["base_urls"] == ["https://pets.test"]
    assert [o["auth_declared"] for o in postman["operations"]] == [True, False]
    assert "hidden" not in json.dumps(postman)
    assert "topsecret" not in json.dumps(postman)


@pytest.mark.parametrize(
    "text",
    [
        "just text",
        "{}",
        ": [",
        "a: &x [1]\nb: *x",
        "x" * (MAX_SPEC_CHARS + 1),
        "[" * 200_000,
    ],
    # Without ids pytest puts the whole input in the test name, which stalls CI logs.
    ids=["plain", "empty-object", "bad-yaml", "alias", "oversized", "deep-nesting"],
)
def test_rejects_unusable_or_hostile_input(text: str) -> None:
    with pytest.raises(SpecParseError):
        analyze_spec(text)


def test_analysis_opens_no_network_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("specification analysis must not use the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    assert analyze_spec(OPENAPI)["operation_count"] == 3


def test_cli_and_dashboard_use_the_analyzer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = tmp_path / "spec.yaml"
    spec.write_text(OPENAPI, encoding="utf-8")
    assert fusion_cli_main(["analyze-api-spec", str(spec)]) == 0
    assert json.loads(capsys.readouterr().out)["title"] == "Shop API"
    assert fusion_cli_main(["analyze-api-spec", str(tmp_path / "missing.yaml")]) == 2

    cp = DecepticonFusionControlPlane(tmp_path / "workspace")
    try:
        client = TestClient(create_dashboard_app(cp), base_url="http://127.0.0.1")
        ok = client.post("/api/api-spec/analyze", json={"content": OPENAPI})
        assert ok.status_code == 200
        assert ok.json()["operation_count"] == 3
        assert client.post("/api/api-spec/analyze", json={"content": "nope"}).status_code == 400
        cross = client.post(
            "/api/api-spec/analyze",
            json={"content": OPENAPI},
            headers={"origin": "https://evil.example"},
        )
        assert cross.status_code == 403
        page = client.get("/").text
        assert 'id="analyze-spec"' in page
    finally:
        cp.close()
