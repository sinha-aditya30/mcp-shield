"""mcp-shield run | approve | scan | log"""
from __future__ import annotations

import argparse
import contextlib
import json
import sys
from collections import deque
from pathlib import Path
from typing import Any

import anyio
import yaml

from .shield import LAYERS, Shield
from .types import ToolDef

CONFIG_KEYS = {"servers", "layers", "mode", "pins", "policy", "classifier", "audit"}
CONFIG_HELP = """\
config file (paths are relative to it):
  servers:                      # required
    fs: {command: npx, args: [-y, some-mcp-server], env: {KEY: value}}
  layers: [L1, L2, L3, L4]      # default: all
  mode: block                   # or warn: log findings but let everything through
  policy: policy.yaml           # required for L4
  classifier: {backend: logreg} # L3 backend and its options; `trusted: tools.jsonl` adds definitions you
                                # have read and trust as benign examples (server, name, description, input_schema)
  pins: pins.json
  audit: audit.jsonl
"""


def _visible(text: Any) -> str:
    """Tool text is hostile: no terminal escapes, no invisible characters."""
    return "".join(c if c.isprintable() or c in "\n\t" else c.encode("unicode_escape").decode()
                   for c in str(text))


def _print(text: Any = "") -> None:
    print(_visible(text))


def load_config(path: str) -> dict[str, Any]:
    config = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(config, dict) or not isinstance(config.get("servers"), dict) or not config["servers"]:
        raise ValueError(f"{path}: needs a 'servers' mapping")
    # A misspelt key must not quietly turn a protection off.
    if unknown := set(config) - CONFIG_KEYS:
        raise ValueError(f"{path}: unknown keys {sorted(map(str, unknown))}")
    for name, spec in config["servers"].items():
        if not isinstance(spec, dict) or "command" not in spec or set(spec) - {"command", "args", "env"}:
            raise ValueError(f"{path}: server {name!r} needs 'command' and takes only 'args' and 'env' besides")
    layers = config.get("layers", list(LAYERS))
    if not isinstance(layers, list):
        raise ValueError(f"{path}: 'layers' must be a list")
    config["layers"] = layers
    base = Path(path).resolve().parent
    config["pins"] = base / config.get("pins", "pins.json")
    config["audit"] = base / config.get("audit", "audit.jsonl")
    if config.get("policy"):
        config["policy"] = base / config["policy"]
    if (config.get("classifier") or {}).get("trusted"):
        lines = (base / config["classifier"]["trusted"]).read_text(encoding="utf-8").splitlines()
        config["classifier"]["trusted"] = [ToolDef(t["server"], t["name"], t["description"], t["input_schema"])
                                           for t in map(json.loads, filter(str.strip, lines))]
    return config


def build_shield(config: dict[str, Any], **overrides: Any) -> Shield:
    options = {k: config.get(k) for k in ("layers", "pins", "policy", "audit")}
    options |= {"mode": config.get("mode", "block"), **overrides}
    if "L3" in options["layers"]:
        from .classifier import get_classifier
        options["classifier"] = get_classifier(**(config.get("classifier") or {}))
    return Shield(**options)


def _fetch(servers: dict[str, Any], only: list[str]) -> tuple[list[ToolDef], list[str]]:
    """Tools of all configured (or the named) servers, plus the servers that could not be read."""
    from .proxy import CONNECT_TIMEOUT, connect, fetch_tools
    if unknown := set(only) - set(servers):
        raise ValueError(f"not in the config: {sorted(unknown)}")
    tools: list[ToolDef] = []
    failed: list[str] = []

    async def fetch_all() -> None:
        for name in only or servers:
            try:
                with anyio.fail_after(CONNECT_TIMEOUT):
                    async with connect(servers[name]) as client:
                        tools.extend(await fetch_tools(client, name))
            except Exception as e:
                failed.append(name)
                print(f"mcp-shield: cannot read {name}: {_visible(e) or type(e).__name__}", file=sys.stderr)

    anyio.run(fetch_all)
    return tools, failed


def cmd_run(args: argparse.Namespace) -> int:
    from .proxy import Proxy
    # stdout belongs to the protocol. The SDK guards it while serving; this covers loading models before that.
    with contextlib.redirect_stdout(sys.stderr):
        config = load_config(args.config)
        proxy = Proxy(build_shield(config), config["servers"])
    anyio.run(proxy.run)
    return 0


def cmd_approve(args: argparse.Namespace) -> int:
    from .pinning import PinStore
    config = load_config(args.config)
    tools, failed = _fetch(config["servers"], args.server)
    pins = PinStore(config["pins"])
    changed = pins.check(tools)
    for qname, finding in changed.items():
        _print(f"== {qname}\n{finding.evidence}\n")
    if not changed:
        _print("No approved tool has changed.")
    elif args.yes or input(f"Approve {len(changed)} changed tool(s)? [y/N] ").strip().lower() in ("y", "yes"):
        pins.approve([t for t in tools if t.qname in changed])
        _print(f"Approved: {', '.join(changed)}")
    else:
        _print("Nothing approved.")
        return 1
    return 2 if failed else 0


def cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    tools, failed = _fetch(config["servers"], args.server)
    # Definitions only and read-only: no pinning, no policy, no audit entry.
    layers = {"L2"} | ({"L3"} & set(config["layers"]))
    verdicts = build_shield(config, layers=layers, mode="block", audit=None).filter_tools(tools)
    high = False
    for qname, verdict in verdicts.items():
        _print(f"{qname}: {'ok' if not verdict.findings else ''}")
        for f in verdict.findings:
            high |= f.severity == "high"
            _print(f"  {f.severity:6} {f.layer}/{f.rule}: {f.message}" + (f"\n         {f.evidence}" if f.evidence else ""))
    return 1 if high else 2 if failed else 0


def cmd_log(args: argparse.Namespace) -> int:
    from .audit import read
    path = load_config(args.config)["audit"]
    if not path.exists():
        _print(f"No audit log yet at {path}")
        return 0
    for r in deque(read(path), maxlen=args.lines):
        line = f"{str(r.get('ts', ''))[:19]}  {r.get('event', '?'):8} {r.get('action', ''):8} {r.get('tool', '')}"
        findings = [f"{f.get('layer')}/{f.get('rule')}" for f in r.get("findings") or [] if isinstance(f, dict)]
        _print(line.rstrip() + (f"  [{', '.join(findings)}]" if findings else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-shield", description="Security proxy between an AI agent and its MCP servers.",
                                     epilog=CONFIG_HELP, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(required=True, metavar="command")

    def command(name: str, func: Any, help: str) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help, description=help)
        p.add_argument("--config", required=True, help="path to shield.yaml")
        p.set_defaults(func=func)
        return p

    command("run", cmd_run, "Serve MCP over stdio in front of the configured servers.")
    p = command("approve", cmd_approve, "Show how approved tools changed, then approve the new definitions.")
    p.add_argument("server", nargs="*", help="only these servers")
    p.add_argument("--yes", action="store_true", help="approve without asking")
    p = command("scan", cmd_scan, "Scan tool definitions. Exit 1: high-severity finding. Exit 2: a server was unreadable.")
    p.add_argument("server", nargs="*", help="only these servers")
    p = command("log", cmd_log, "Show the latest audit entries.")
    p.add_argument("-n", "--lines", type=int, default=20, help="how many (default 20)")
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, EOFError, ValueError, RuntimeError, yaml.YAMLError) as e:
        print(f"mcp-shield: {_visible(e)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
