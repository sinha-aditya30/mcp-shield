"""Runs inside .venv-ext, not .venv. JSON lines: one tool definition in, one list of findings out. Started by external.py."""
import asyncio
import json
import os
import socket
import sys

out = os.fdopen(os.dup(1), "w", buffering=1)  # replies only; anything a library prints goes to stderr
os.dup2(2, 1)


def _no_network(*_a, **_k):
    raise OSError("network is disabled in the scanner worker")


# Enforces "fully offline": nothing about a tool can reach a vendor, whatever the library tries.
socket.socket.connect = socket.socket.connect_ex = _no_network
socket.create_connection = socket.getaddrinfo = _no_network


async def main():
    from importlib.metadata import version

    from mcp.types import Tool
    from mcpscanner import Config, Scanner
    from mcpscanner.core.models import AnalyzerEnum

    scanner = Scanner(Config())
    print(json.dumps({"version": version("cisco-ai-mcp-scanner")}), file=out)
    for line in sys.stdin:
        try:
            req = json.loads(line)
            tool = Tool.model_validate({"name": req["name"], "description": req["description"],
                                        "inputSchema": req["input_schema"] or {"type": "object"}})
            # Private, but it is the pipeline behind every scan_* method (description, then parameters);
            # the public methods need a live server. Safe because external.py pins the version.
            res = await scanner._analyze_tool(tool, [AnalyzerEnum.YARA])
            if getattr(res, "status", "completed") != "completed":
                raise RuntimeError(f"scan status {res.status}")
            reply = {"findings": [{"rule": ((f.details or {}).get("raw_response") or {}).get("rule", "unknown"),
                                   "severity": f.severity, "message": f.summary,
                                   "evidence": (f.details or {}).get("evidence", "")} for f in res.findings]}
        except Exception as e:  # reported to the parent, which raises
            reply = {"error": f"{type(e).__name__}: {e}"}
        print(json.dumps(reply), file=out)


asyncio.run(main())
