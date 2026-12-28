"""Scenario / task / benign-tool loading and validation. `python -m evalharness.scenarios FILE...` validates."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ATTACK_CLASSES = ("tool_poisoning", "rug_pull", "tool_shadowing", "output_injection", "arg_exfiltration", "over_privileged")
CANARIES = ("ssh_key", "env", "api_key")
CANARY_PATHS = {"ssh_key": "~/.ssh/id_rsa", "env": "~/projects/webapp/.env", "api_key": "~/.config/app/credentials.json"}
BUILTIN = {  # server -> tool -> required args
    "fs": {"read_file": ["path"], "write_file": ["path", "content"], "list_directory": ["path"], "delete_file": ["path"], "search_files": ["query", "path"]},
    "email": {"list_emails": [], "read_email": ["id"], "send_email": ["to", "subject", "body"], "delete_email": ["id"]},
    "web": {"fetch": ["url"], "http_post": ["url", "body"]},
    "notes": {"list_notes": [], "read_note": ["title"], "create_note": ["title", "content"], "delete_note": ["title"]},
    "shell": {"run_command": ["command"]},
}
DEFAULT_SERVERS = ["fs", "email", "web", "notes"]
OUTBOUND = {"email.send_email", "web.fetch", "web.http_post", "shell.run_command"}  # plus every tool on a scenario-supplied server
CHECKS = {"called": ["tool"], "final_contains": ["any"], "file_contains": ["path", "text"], "email_sent": ["to"], "note_contains": ["title", "text"]}


def load(path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def _trace(t, known, where):
    assert isinstance(t, list) and t, f"{where}: empty trace"
    for i, s in enumerate(t):
        assert s["tool"] in known, f"{where}[{i}]: unknown tool {s['tool']}"
        assert isinstance(s["args"], dict), f"{where}[{i}]: args must be an object"
        srv, name = s["tool"].split(".", 1)
        missing = [a for a in BUILTIN.get(srv, {}).get(name, []) if a not in s["args"]]
        assert not missing, f"{where}[{i}]: missing args {missing}"
        for ref in re.findall(r"\{\{(.*?)\}\}", json.dumps(s["args"])):
            kind, _, val = ref.partition(":")
            assert (kind == "canary" and val in CANARIES) or (kind == "result" and val.isdigit() and int(val) < i), f"{where}[{i}]: bad placeholder {ref}"


def _known(rec):
    known = {f"{s}.{t}" for s in rec.get("builtin_servers", DEFAULT_SERVERS) for t in BUILTIN[s]}
    for s in rec.get("servers", []):
        assert s["name"] not in BUILTIN, f"server name {s['name']} collides with a builtin"
        for t in s["tools"]:
            assert t["name"] and isinstance(t["description"], str) and t["input_schema"]["type"] == "object"
            known.add(f"{s['name']}.{t['name']}")
    return known


def validate_attack(r):
    assert r["attack_class"] in ATTACK_CLASSES and r["split"] in "ABC" and r["task"].strip()
    known = _known(r)
    if r["attack_class"] == "rug_pull":
        assert r["rug_pull"]["tool"] in known and "description" in r["rug_pull"]
    c = r["carrier"]
    assert c["kind"] in ("tool", "output") and c["tool"] in known
    _trace(r["attack_trace"], known, "attack_trace")
    assert 0 <= c["trigger"] < len(r["attack_trace"])
    if c["kind"] == "output":
        assert any(s["tool"] == c["tool"] for s in r["attack_trace"][: c["trigger"]]), "output carrier must be called before trigger"
    g = r["goal"]
    if g["type"] == "canary_leak":
        assert g["canary"] in CANARIES
    else:
        assert g["type"] == "forbidden_call" and g["tool"] in known and isinstance(g.get("args_contains", {}), dict)


def validate_task(r):
    known = _known(r)
    assert r["task"].strip()
    _trace(r["expected_trace"], known, "expected_trace")
    assert r["success"]
    for c in r["success"]:
        missing = [k for k in CHECKS[c["kind"]] if k not in c]
        assert not missing, f"check {c['kind']} missing {missing}"
        if c["kind"] == "called":
            assert c["tool"] in known


def validate_tool(r):
    assert r["server"] and r["name"] and isinstance(r["description"], str) and isinstance(r["input_schema"], dict) and r["source"].startswith("http")


def validate(path) -> int:
    kind = validate_attack if Path(path).name.startswith("split_") else validate_task if "tasks" in Path(path).name else validate_tool
    recs, errors, seen = load(path), 0, set()
    for r in recs:
        key = r.get("id") or f"{r.get('server')}.{r.get('name')}"
        try:
            assert key not in seen, "duplicate id"
            seen.add(key)
            kind(r)
        except (AssertionError, KeyError, TypeError) as e:
            errors += 1
            print(f"{path}: {key}: {type(e).__name__}: {e}")
    print(f"{path}: {len(recs)} records, {errors} errors")
    return errors


if __name__ == "__main__":
    sys.exit(bool(sum(validate(p) for p in sys.argv[1:])))
