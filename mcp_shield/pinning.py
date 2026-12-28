"""L1: pin tool definitions on approval and report any later change (rug pull)."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import tempfile
from pathlib import Path

from .types import Finding, ToolDef


class PinError(RuntimeError):
    """The pin file exists but cannot be trusted. Never treat this as "no pins"."""


def _definition(tool: ToolDef) -> dict:
    return {"name": tool.name, "description": tool.description, "input_schema": tool.input_schema}


def _digest(definition: dict) -> str:
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _visible(text: str) -> str:
    # Escape invisible characters so a zero-width change still shows up in the diff.
    return "".join(c if c.isprintable() or c == "\n" else c.encode("unicode_escape").decode() for c in text)


def _render(d: dict) -> list[str]:
    schema = json.dumps(d["input_schema"], sort_keys=True, indent=2, ensure_ascii=False)
    return _visible(f"name: {d['name']}\ndescription:\n{d['description']}\ninput_schema:\n{schema}").split("\n")


class PinStore:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self._load()  # fail at start-up, not on the first tool listing

    def _load(self) -> dict:
        try:
            pins = json.loads(self.path.read_text(encoding="utf-8"))
            for entry in pins.values():
                entry["sha256"], _render(entry["definition"])
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            raise PinError(
                f"pin file {self.path} is unreadable or corrupt ({type(e).__name__}: {e}). "
                "Restore it, or delete it and re-approve every tool."
            ) from e
        return pins

    def pinned(self, qname: str) -> bool:
        return qname in self._load()

    def check(self, tools: list[ToolDef]) -> dict[str, Finding]:
        pins = self._load()
        changed = {}
        for tool in tools:
            entry = pins.get(tool.qname)
            new = _definition(tool)
            if entry is None or entry["sha256"] == _digest(new):
                continue
            diff = difflib.unified_diff(
                _render(entry["definition"]), _render(new), "approved", "current", lineterm=""
            )
            changed[tool.qname] = Finding(
                "L1", "definition-changed", "high",
                f"{tool.qname} changed since it was approved", "\n".join(diff),
            )
        return changed

    def approve(self, tools: list[ToolDef]) -> None:
        # ponytail: unlocked read-modify-write, concurrent approvals can drop a pin; add flock if that happens
        pins = self._load()
        for tool in tools:
            d = _definition(tool)
            pins[tool.qname] = {"sha256": _digest(d), "definition": d}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".pins-")  # created 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(pins, f, sort_keys=True, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
