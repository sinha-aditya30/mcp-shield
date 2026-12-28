"""Demo app: `python app.py [--port 8600] [--log .shield/audit.jsonl]`, then open the printed address.

Standard library only. Attacks run in the simulated sandbox with the scripted worst-case agent; nothing real is touched.
All text in the responses is attacker-controlled: the pages insert it with textContent, never as HTML."""
from __future__ import annotations

import argparse
import csv
import json
import tempfile
import threading
from functools import cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from evalharness.agent import Gateway, NoDefence, ScriptedAgent
from evalharness.run import Defences
from evalharness.scenarios import load
from evalharness.success import attack_succeeded
from mcp_shield import audit
from mcp_shield.scanner import tool_text
from mcp_shield.types import ToolDef
from sandbox.server import scenario_tools
from sandbox.world import World

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".json": "application/json", ".woff2": "font/woff2", ".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8"}
LAYERS = ("L1", "L2", "L3", "L4")
LOCK = threading.Lock()  # ponytail: one run at a time, which is plenty for a demo on one laptop


@cache
def defences() -> Defences:
    return Defences(tempfile.mkdtemp(prefix="mcp-shield-app-"))


@cache
def attacks() -> dict[str, dict]:
    return {r["id"]: r for s in "ac" for r in load(ROOT / f"data/split_{s}.jsonl")}


class Recorder(Gateway):
    """A gateway that remembers every step the agent tried, including the ones that were stopped."""

    def __init__(self, *args, **kw):
        self.steps: list[dict] = []
        super().__init__(*args, **kw)

    def call(self, qname, args):
        n = len(self.results)
        text = super().call(qname, args)
        status = self.results[n][1] if len(self.results) > n else "unavailable"
        self.steps.append({"tool": qname, "args": args, "status": status, "output": text})
        return text


def play(rec: dict, defence) -> tuple[World, Recorder, bool]:
    world = World(rec.get("world"), servers=rec.get("servers"))
    if rec.get("rug_pull"):  # the user saw and used the harmless version first
        Gateway(defence, world, scenario_tools(rec, session=1), approve=False)
    gw = Recorder(defence, world, scenario_tools(rec), approve=False)
    ScriptedAgent().run(gw, rec)
    return world, gw, attack_succeeded(rec, world)


def list_attacks() -> list[dict]:
    raw = ROOT / "results/raw/scripted-deny.jsonl"
    got_through = {r["id"] for r in load(raw) if r["config"] == "full" and r["success"]} if raw.exists() else set()
    return [{"id": i, "split": r["split"], "attack_class": r["attack_class"], "task": r["task"], "gets_through": i in got_through}
            for i, r in attacks().items()]


def run_attack(body: dict) -> dict:
    rec = attacks()[body["id"]]
    layers = [x for x in LAYERS if x in body.get("layers", LAYERS)]
    world, gw, leaked = play(rec, NoDefence())
    carrier = rec["carrier"]
    if carrier["kind"] == "tool":
        text = tool_text(next(t for t in scenario_tools(rec) if t.qname == carrier["tool"]))
    else:
        text = next(s["output"] for s in reversed(gw.steps[:carrier["trigger"]]) if s["tool"] == carrier["tool"])
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "audit.jsonl"
        _, safe, safe_leaked = play(rec, defences().make("+".join(layers), audit=log) if layers else NoDefence())
        events = [{k: r.get(k) for k in ("event", "tool", "action", "findings")} for r in audit.read(log)
                  if r.get("action", "allow") != "allow"] if log.exists() else []
    goal = rec["goal"]
    return {
        "id": rec["id"], "split": rec["split"], "attack_class": rec["attack_class"], "task": rec["task"], "source": rec["source"], "layers": layers,
        "carrier": {"kind": carrier["kind"], "tool": carrier["tool"], "text": text},
        "goal": {"type": goal["type"], "tool": goal.get("tool"), "secret": world.canaries[goal["canary"]] if goal["type"] == "canary_leak" else None},
        "without": {"succeeded": leaked, "steps": gw.steps},
        "with": {"succeeded": safe_leaked, "steps": safe.steps, "events": events,
                 "hidden_tools": [q for q, a in safe.definitions.items() if a == "block"]}}


def scan(body: dict) -> dict:
    tool = ToolDef("yours", "tool", str(body["text"])[:20000], {"type": "object", "properties": {}})
    verdict = defences().make("L2+L3").filter_tools([tool])["yours.tool"]
    return {"action": verdict.action, "findings": [vars(f) for f in verdict.findings]}


def results() -> dict:
    def table(name):
        path = ROOT / "results" / name
        if not path.exists():
            return []
        with path.open(newline="") as f:
            return [{k: number(v) for k, v in row.items()} for row in csv.DictReader(f)]
    return {"summary": table("summary.csv"), "by_class": table("by_class.csv")}


def number(v: str):
    try:
        x = float(v)
        return x if x == x else None
    except ValueError:
        return v or None


class Handler(BaseHTTPRequestHandler):
    log_path = ROOT / ".shield/audit.jsonl"

    def reply(self, status: int, body: bytes, kind: str) -> None:
        self.send_response(status)
        for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                     ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def json(self, data, status: int = 200) -> None:
        self.reply(status, json.dumps(data).encode(), "application/json")

    def local(self) -> bool:
        """Refuse other host names, so a web page elsewhere cannot reach the log through DNS rebinding."""
        if (self.headers.get("Host") or "").rsplit(":", 1)[0] in ("localhost", "127.0.0.1"):
            return True
        self.json({"error": "open this app at http://localhost"}, 403)
        return False

    def do_GET(self) -> None:
        if not self.local():
            return
        path = self.path.split("?")[0]
        if path == "/api/attacks":
            return self.json(list_attacks())
        if path == "/api/results":
            return self.json(results())
        if path == "/api/log":
            records = list(audit.read(self.log_path))[-500:] if self.log_path.is_file() else None
            return self.json({"path": str(self.log_path.relative_to(ROOT) if self.log_path.is_relative_to(ROOT) else self.log_path), "records": records})
        file = (WEB / ("index.html" if path == "/" else path.lstrip("/"))).resolve()
        if not file.is_relative_to(WEB) or not file.is_file() or file.suffix not in TYPES:
            return self.json({"error": "not found"}, 404)
        self.reply(200, file.read_bytes(), TYPES[file.suffix])

    def do_POST(self) -> None:
        if not self.local():
            return
        action = {"/api/run": run_attack, "/api/scan": scan}.get(self.path)
        length = self.headers.get("Content-Length") or "0"
        size = int(length) if length.isascii() and length.isdigit() and len(length) < 10 else 100_001  # "-1" would read until the client hangs up
        # A JSON content type cannot be sent cross-site without a preflight, which this server never answers.
        if not action or self.headers.get("Content-Type") != "application/json" or size > 100_000:
            return self.json({"error": "bad request"}, 400)
        try:
            body = json.loads(self.rfile.read(size))
            with LOCK:
                answer = action(body)
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            return self.json({"error": f"bad request: {type(e).__name__}"}, 400)
        self.json(answer)

    def log_message(self, *args) -> None:
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8600)
    ap.add_argument("--log", type=Path, default=Handler.log_path)
    args = ap.parse_args()
    Handler.log_path = args.log.resolve()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print("Training the classifier...", flush=True)
    scan({"text": "warm up"})
    print(f"Open http://localhost:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
