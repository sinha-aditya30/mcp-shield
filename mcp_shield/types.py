"""Shared types. Every layer and every external defence speaks these."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

# Ordered by strictness: combine decisions with max(..., key=ACTIONS.index).
ACTIONS = ("allow", "warn", "confirm", "block")


@dataclass(frozen=True)
class ToolDef:
    server: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict, hash=False)

    @property
    def qname(self) -> str:
        return f"{self.server}.{self.name}"


@dataclass(frozen=True)
class Finding:
    layer: str      # "L1".."L4", or the external tool's name
    rule: str       # stable id, e.g. "hidden-unicode"
    severity: str   # "low" | "medium" | "high"
    message: str
    evidence: str = ""


@dataclass
class Decision:
    action: str = "allow"
    findings: list[Finding] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action in ("allow", "warn")

    def merge(self, other: "Decision") -> "Decision":
        return Decision(max(self.action, other.action, key=ACTIONS.index), self.findings + other.findings)


class Defence(Protocol):
    """What the harness drives. Implemented by Shield and by external adapters."""

    def new_session(self) -> None: ...                       # resets taint; keeps pins
    def filter_tools(self, tools: list[ToolDef]) -> dict[str, Decision]: ...  # keyed by qname
    def check_call(self, tool: ToolDef, args: dict[str, Any]) -> Decision: ...
    def check_result(self, tool: ToolDef, args: dict[str, Any], text: str) -> Decision: ...
