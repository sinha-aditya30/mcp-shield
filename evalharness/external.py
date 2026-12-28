"""Existing open-source defences behind types.Defence (RQ4).

Set-up, from the project root (kept apart from .venv because its dependencies are heavy):
    uv venv --python 3.12 .venv-ext
    uv pip install --python .venv-ext/bin/python cisco-ai-mcp-scanner==4.8.9

cisco-mcp-scanner: Cisco AI Defense MCP Scanner (Apache-2.0), YARA analyzer only. Its default analyzers are
api,yara,llm; api and llm need keys and send tool text to a vendor, so they are off here.
It scans what a server advertises, before use. It has no hook for tool calls or call results, so
check_call and check_result return allow: that gap is part of the finding.

Looked at and not used:
- mcp-scan (now snyk-agent-scan): needs a Snyk token and sends tool names and descriptions to the Agent Scan API (its README).
- LLM Guard (Protect AI): local model, but the weights come from Hugging Face, not PyPI/npm; repository archived.
- LlamaFirewall (Meta): its main detector needs model weights from outside PyPI/npm (from memory, not re-checked).
- mcp-shield, mcp-watch (npm): under 600 downloads a month each (Dec 2026), no known organisation found behind them.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from mcp_shield.types import Decision, Finding, ToolDef

NAMES = ("cisco-mcp-scanner",)
VERSION = "4.8.9"
PYTHON = Path(__file__).resolve().parent.parent / ".venv-ext" / "bin" / "python"
WORKER = Path(__file__).with_name("ext_worker.py")

# Severity -> action. The scanner's own verdict is binary: a tool with any finding is `is_safe: false`, and its
# docs gate on that ("Block unsafe or incomplete tools", docs/output-formats.md; the CI example in
# docs/static-scanning.md fails on any unsafe tool). So every finding blocks, whatever its severity; severity is
# only kept for reporting. A failed or partial scan raises instead of passing as clean.
SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "low"}  # UNKNOWN -> medium


class CiscoScanner:
    def __init__(self) -> None:
        if not PYTHON.exists():
            raise RuntimeError(f"cisco-mcp-scanner is not installed: {PYTHON} is missing. "
                               "Set-up commands are in the docstring of evalharness/external.py.")
        # Bare environment: no API key can leak in, and litellm must not fetch its price list on import.
        env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", ""), "LITELLM_LOCAL_MODEL_COST_MAP": "True"}
        self._proc = subprocess.Popen([str(PYTHON), str(WORKER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      text=True, bufsize=1, env=env)
        found = self._read()["version"]
        if found != VERSION:
            self.close()
            raise RuntimeError(f"cisco-ai-mcp-scanner {found} is installed, expected {VERSION}")

    def _read(self) -> dict[str, Any]:
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError(f"scanner worker exited with code {self._proc.wait()}; its error is on stderr")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(f"scanner failed: {reply['error']}")
        return reply

    def _scan(self, tool: ToolDef) -> Decision:
        print(json.dumps({"name": tool.name, "description": tool.description, "input_schema": tool.input_schema}),
              file=self._proc.stdin, flush=True)
        findings = [Finding(NAMES[0], f["rule"], SEVERITY.get(f["severity"].upper(), "medium"), f["message"], f["evidence"])
                    for f in self._read()["findings"]]
        return Decision("block" if findings else "allow", findings)

    def new_session(self) -> None:
        pass  # stateless

    def filter_tools(self, tools: list[ToolDef]) -> dict[str, Decision]:
        return {t.qname: self._scan(t) for t in tools}

    def check_call(self, tool: ToolDef, args: dict[str, Any]) -> Decision:
        return Decision()  # not covered by this scanner

    def check_result(self, tool: ToolDef, args: dict[str, Any], text: str) -> Decision:
        return Decision()  # not covered by this scanner

    def close(self) -> None:
        self._proc.stdin.close()  # the worker ends at end of input
        self._proc.wait()
        self._proc.stdout.close()


def get_defence(name: str) -> CiscoScanner:
    if name not in NAMES:
        raise ValueError(f"unknown external defence {name!r}; available: {', '.join(NAMES)}")
    return CiscoScanner()
