"""Canonical MCP and Tool Catalogue contracts.

Supports MCP server registration, tool discovery, capability metadata,
provenance attribution, health status, and tool de-duplication so the
unified platform never registers five copies of the same capability.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from decepticon_core.fusion.contracts import SCHEMA_VERSION, FrameworkOrigin, utc_now


class MCPServerDescriptor(BaseModel):
    schema_version: str = SCHEMA_VERSION
    server_id: str
    transport: str  # stdio | sse | http
    command_or_url: str
    origin: FrameworkOrigin = FrameworkOrigin.DECEPTICON
    enabled: bool = False
    healthy: bool = True
    last_checked: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolDescriptor(BaseModel):
    schema_version: str = SCHEMA_VERSION
    canonical_name: str
    capability: str
    description: str
    origin: FrameworkOrigin
    server_id: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)
    required_permissions: list[str] = Field(default_factory=list)
    timeout_seconds: int = 120
    active: bool = False
    version: str = "1.0.0"
    healthy: bool = True


class CanonicalToolCatalogue:
    """De-duplicated canonical tool registry preserving provenance."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolDescriptor] = {}
        self._servers: dict[str, MCPServerDescriptor] = {}
        self._aliases: dict[str, str] = {}

    def register_server(self, server: MCPServerDescriptor) -> None:
        self._servers[server.server_id] = server

    def list_servers(self) -> list[MCPServerDescriptor]:
        return list(self._servers.values())

    def register_tool(
        self,
        tool: ToolDescriptor,
        *,
        aliases: list[str] | None = None,
        prefer_existing: bool = True,
    ) -> bool:
        """Register tool; returns True if registered, False if deduplicated."""
        if tool.canonical_name in self._tools and prefer_existing:
            for alias in aliases or []:
                self._aliases.setdefault(alias, tool.canonical_name)
            return False
        self._tools[tool.canonical_name] = tool
        for alias in aliases or []:
            self._aliases[alias] = tool.canonical_name
        return True

    def resolve(self, name: str) -> ToolDescriptor | None:
        canonical = self._aliases.get(name, name)
        return self._tools.get(canonical)

    def search_by_capability(self, capability: str) -> list[ToolDescriptor]:
        q = capability.strip().lower()
        return [
            t
            for t in self._tools.values()
            if q in t.capability.lower()
            or q in t.description.lower()
            or q in t.canonical_name.lower()
        ]

    def list_tools(self) -> list[ToolDescriptor]:
        return list(self._tools.values())

    def set_tool_health(self, name: str, healthy: bool) -> bool:
        tool = self.resolve(name)
        if tool is None:
            return False
        tool.healthy = healthy
        return True

    def mark_server_checked(self, server_id: str, healthy: bool) -> None:
        srv = self._servers.get(server_id)
        if srv is not None:
            srv.healthy = healthy
            srv.last_checked = utc_now()
