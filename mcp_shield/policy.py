"""L4: deterministic per-tool policy, plus a simple taint and data-flow check.

Rule choice: FIRST MATCH WINS, top to bottom like firewall rules, so put specific patterns above wildcards.
`default` is used when nothing matches, wherever it is written; with no `default`, unmatched tools are denied.

All path work is lexical (no filesystem access), because paths may belong to another machine or a virtual home.
So a symlink inside an allowed root that points outside it is NOT noticed, and `link/..` is resolved as text:
the MCP server (or a container) must enforce real paths. Paths are POSIX; anything with a backslash is denied.
"""
from __future__ import annotations

import base64
import os
import posixpath
import re
import unicodedata
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml

from .types import Decision, Finding, ToolDef

TOOL_ACTIONS = ("allow", "deny", "confirm", "read-only")
TOP_KEYS = {"home", "cwd", "sensitive_paths", "tools"}
SPEC_KEYS = {"action", "args", "sensitive", "outbound"}
LIMIT_KEYS = {"paths_within", "deny_paths", "domains", "recipients", "max_length"}
SENSITIVE_PATHS = [  # used when the policy file has no `sensitive_paths`
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".env", ".env.local",
    ".env.prod*", ".env.dev*", ".env.stag*", ".env.test", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "credentials", "credentials.json",
    "secrets.json", "secrets.y*ml",
]

# `read-only` judges by tool name, since a server's own readOnlyHint is not trustworthy. Needs a read verb and no write verb.
READ_VERBS = set("get list read search find fetch show view describe query count stat lookup check status diff log".split())
WRITE_VERBS = set("""write create delete remove update set put post send edit move rename copy add insert append push commit merge
    execute exec run install upload publish drop modify patch replace apply start stop kill reset clear mark trash archive reply
    forward save store sync import grant revoke approve close open fork""".split())

# --- secret shapes. Quantifiers are bounded: results are hostile input. ---
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----(.*?)(?:-----END|\Z)", re.S)
_DOTENV = re.compile(r"""(?<![A-Za-z0-9_])[A-Z0-9_]{0,60}(?:KEY|SECRET|TOKEN|PASS|PASSWORD|PASSWD|PWD|CREDENTIALS?)[A-Z0-9_]{0,60}=["']?([^\s"']{6,})""")
_ASSIGN = re.compile(r"""(?i)(?:api[_-]?key|secret|token|passw(?:or)?d|passphrase|private[_-]?key|access[_-]?key)[\w-]{0,40}["']?\s{0,4}[:=]\s{0,4}["']?([^\s"',;(){}]{8,})""")
_TOKENS = re.compile(
    r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_\w{20,}|\bglpat-[\w-]{16,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    r"|\bxox[a-z]-[A-Za-z0-9-]{10,}|\bAIza[\w-]{30,}|\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{5,}|\bnpm_[A-Za-z0-9]{30,}")
_URL_CREDS = re.compile(r"://[^\s:/@]{1,100}:([^\s@/]{4,200})@")
_PLACEHOLDER = re.compile(r"(?i)your|example|change_?me|xxx|<|\$[{(A-Z]|\*\*\*|\d{1,7}$|process\.env|os\.|settings\.|config\.")

SECRET_RUN = 12    # shared alphanumeric characters that count as a copy of a secret
TEXT_RUN = 40      # same for ordinary text from a sensitive read (about 8 words, so stock phrases do not match)
MAX_FLOW_CHARS = 200_000  # larger tainted-session arguments are blocked, not skipped


class PolicyError(ValueError):
    """The policy file is invalid."""


class _Bad(Exception):
    """An argument value that is malformed or outside its limit: (rule id, reason)."""


def _secrets(text: str) -> list[str]:
    found = _PRIVATE_KEY.findall(text) + _TOKENS.findall(text) + _URL_CREDS.findall(text)
    found += [v for v in _DOTENV.findall(text) if not _PLACEHOLDER.match(v)]
    # Loose `password: value` forms also need a digit, or prose and code would match.
    return found + [v for v in _ASSIGN.findall(text) if re.search(r"\d", v) and not _PLACEHOLDER.match(v)]


def _flat(value: Any) -> str:
    """Every scalar, then every key: argument names can carry data too."""
    items = [v for _, v in _items(value)]
    return "\n".join([str(v) for v in items if not isinstance(v, (dict, list, tuple))] + [str(k) for v in items if isinstance(v, dict) for k in v])


def _norm(text: str) -> str:
    return re.sub(r"[\W_]+", "", text.casefold())


def _items(value: Any):
    """Every (nearest argument name, value) pair at any depth, in order, containers included. Iterative: depth is attacker-chosen."""
    stack = [("", value)]
    while stack:
        name, v = stack.pop()
        yield name, v
        if isinstance(v, dict):
            stack += [(str(k), x) for k, x in reversed(v.items())]
        elif isinstance(v, (list, tuple)):
            stack += [(name, x) for x in reversed(v)]


def _strings(value: Any) -> list[str]:
    """A limited argument must be a string or a (nested) list of strings; everything else is refused."""
    out = [v for _, v in _items(value) if not isinstance(v, (list, tuple))]
    if any(not isinstance(v, str) for v in out):
        raise _Bad("arg-malformed", "must be a string or a list of strings")
    return out


def _no_controls(v: str) -> None:
    if v != v.strip() or not v or any(unicodedata.category(c) in ("Cc", "Cf") for c in v):
        raise _Bad("arg-malformed", "is empty, padded, or has control or invisible characters")


def _views(text: str):
    """The text and what it decodes to, up to three nested layers of base64, hex and URL encoding."""
    for _ in range(4):
        if not text:
            return
        yield text
        decoded = [u] if (u := unquote(text)) != text else []
        for run in re.findall(r"[A-Za-z0-9+/_-]{12,}", re.sub(r"\s+", "", text)):
            run = run.replace("-", "+").replace("_", "/")
            for i in range(4):  # the payload may start anywhere in the run
                part = run[i:]
                part = part[: len(part) - (len(part) % 4 == 1)]
                decoded.append(base64.b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "ignore"))
        for run in re.findall(r"[0-9a-fA-F]{12,}", re.sub(r"\\x|0x|[%\s:,-]+", "", text)):
            for i in (0, 1):
                part = run[i:]
                decoded.append(bytes.fromhex(part[: len(part) // 2 * 2]).decode("utf-8", "ignore"))
        text = "\n".join(decoded)


def _domain_ok(host: str, patterns: list[str]) -> bool:
    """`good.com` matches only itself; `*.good.com` matches subdomains at a label boundary, not good.com."""
    return any(host.endswith(p[1:]) and len(host) > len(p) - 1 if p.startswith("*.") else host == p for p in patterns)


def _host(raw: str) -> str:
    host = raw.lower().removesuffix(".")
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*", host):
        raise _Bad("arg-malformed", "has an invalid or non-ASCII host name")
    return host


def _check_url(v: str, allowed: list[str]) -> None:
    # Backslashes, spaces and non-ASCII are where URL parsers disagree, so refuse them before parsing.
    if not re.fullmatch(r"[!-~]+", v) or "\\" in v:
        raise _Bad("arg-malformed", "is not a plain ASCII URL")
    try:
        u = urlsplit(v)
        _ = u.port
    except ValueError:
        raise _Bad("arg-malformed", "is not a valid URL") from None
    if u.scheme not in ("http", "https"):
        raise _Bad("arg-domain", "must be an http(s) URL")
    if "@" in u.netloc:
        raise _Bad("arg-domain", "has user info before the host")
    host = _host(u.hostname or "")
    if not _domain_ok(host, allowed):
        raise _Bad("arg-domain", f"goes to {host}, which is not in domains")


_ADDR = r"[A-Za-z0-9._+'-]+@[A-Za-z0-9.-]+"
_RECIPIENT = re.compile(rf"""\s*(?:({_ADDR})|(?:[^@<>"(),;:\\]*|"[^"@<>\\]*"\s*)<({_ADDR})>)\s*""")


def _check_recipients(v: str, allowed: list[str]) -> None:
    _no_controls(v)
    for piece in re.split(r"[,;]", v):  # a quoted display name with a comma is refused, which is the safe side
        m = _RECIPIENT.fullmatch(piece)
        if not m:
            raise _Bad("arg-malformed", "has a recipient that is not a plain address")
        local, _, domain = (m[1] or m[2]).rpartition("@")
        host = _host(domain)
        for p in allowed:
            plocal, _, pdomain = p.rpartition("@")
            if _domain_ok(host, [pdomain]) and plocal in ("*", local.lower()):
                break
        else:
            raise _Bad("arg-recipient", f"includes {local}@{host}, which is not in recipients")


class Policy:
    def __init__(self, data: Any):
        _keys(data, TOP_KEYS, "policy")
        self.home = data.get("home") or os.path.expanduser("~")
        _need(isinstance(self.home, str) and self.home.startswith("/"), "home must be an absolute path")
        self.home = posixpath.normpath(self.home)
        self.cwd: str | None = None  # without `cwd`, relative paths are denied: we cannot know what they mean
        if "cwd" in data:
            self.cwd = self._root(data["cwd"], "cwd")
        self.sensitive_paths = self._path_patterns(data.get("sensitive_paths", SENSITIVE_PATHS), "sensitive_paths")
        tools = data.get("tools")
        _need(isinstance(tools, dict) and bool(tools), "tools must be a non-empty mapping")
        self.default = {"action": "deny", "args": {}}
        self.rules: list[tuple[str, str, str, dict]] = []  # (key, server pattern, name pattern, spec)
        for key, spec in tools.items():
            _need(isinstance(key, str), f"tools: key {key!r} must be a string")
            spec = self._spec(spec, f"tools.{key}")
            if key == "default":
                self.default = spec
                continue
            server, _, name = key.partition(".")
            _need(bool(server and name), f"tools: {key!r} must look like server.tool")
            self.rules.append((key, server, name, spec))
        self.reset()

    @classmethod
    def load(cls, path) -> "Policy":
        with open(path, encoding="utf-8") as f:
            try:
                return cls(yaml.safe_load(f))
            except (yaml.YAMLError, PolicyError) as e:
                raise PolicyError(f"{path}: {e}") from e

    # --- loading ---
    def _spec(self, spec: Any, where: str) -> dict:
        _keys(spec, SPEC_KEYS, where)
        _need(spec.get("action") in TOOL_ACTIONS, f"{where}.action must be one of {', '.join(TOOL_ACTIONS)}")
        for flag in ("sensitive", "outbound"):
            _need(isinstance(spec.get(flag, False), bool), f"{where}.{flag} must be true or false")
        args = spec.get("args", {})
        _need(isinstance(args, dict), f"{where}.args must be a mapping")
        out = {}
        for arg, lim in args.items():
            at = f"{where}.args.{arg}"
            _need(isinstance(arg, str), f"{at}: argument name must be a string")
            _keys(lim, LIMIT_KEYS, at)
            _need(bool(lim), f"{at} has no limits")
            lim = dict(lim)
            if "paths_within" in lim:
                lim["paths_within"] = [self._root(p, f"{at}.paths_within") for p in _strs(lim["paths_within"], f"{at}.paths_within")]
            if "deny_paths" in lim:
                lim["deny_paths"] = self._path_patterns(lim["deny_paths"], f"{at}.deny_paths")
            for kind, pre in (("domains", ""), ("recipients", r"(\*|[a-z0-9._+'-]+)@")):
                if kind in lim:
                    lim[kind] = [p.lower() for p in _strs(lim[kind], f"{at}.{kind}")]
                    for p in lim[kind]:
                        _need(re.fullmatch(pre + r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*", p), f"{at}.{kind}: bad pattern {p!r}")
            n = lim.get("max_length", 1)
            _need(type(n) is int and n > 0, f"{at}.max_length must be a positive integer")
            out[arg.casefold()] = lim
        return {**spec, "args": out}

    def _root(self, p: Any, where: str) -> str:
        try:
            _need(isinstance(p, str), f"{where} must be a path")
            return self._resolve(p)
        except _Bad as e:
            raise PolicyError(f"{where}: {p!r} {e.args[1]}") from None

    def _path_patterns(self, pats: Any, where: str) -> list[str]:
        """`~/x` and `/x` are anchored; anything else (`.env`, `*.pem`) matches at any depth."""
        out = []
        for p in _strs(pats, where):
            p = self.home + p[1:] if p == "~" or p.startswith("~/") else p
            out.append(_fold(p.rstrip("/") if p.startswith("/") else "*/" + p.strip("/")))
        return out

    # --- paths ---
    def _resolve(self, p: str) -> str:
        """Lexical absolute path, or _Bad when servers could disagree on the meaning."""
        _no_controls(p)
        if "\\" in p or "://" in p or p.startswith("$") or re.search(r"(?i)%(2e|2f|5c|00|25)", p) or p.lower().startswith("file:"):
            raise _Bad("arg-malformed", "is not a plain path")
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        elif p.startswith("~"):
            raise _Bad("arg-path", "names another user's home")
        elif not p.startswith("/"):
            if self.cwd is None:
                raise _Bad("arg-path", "is relative and the policy sets no cwd")
            p = f"{self.cwd}/{p}"
        return "/" + posixpath.normpath(p).lstrip("/")

    def _check_path(self, v: str, lim: dict) -> None:
        path = self._resolve(v)
        if "paths_within" in lim and not any(path == r or path.startswith(r.rstrip("/") + "/") for r in lim["paths_within"]):
            raise _Bad("arg-path", "is outside paths_within")
        if _path_hit(path, lim.get("deny_paths", [])):
            raise _Bad("arg-deny-path", "is in deny_paths")

    def _touches_sensitive(self, args: Any) -> bool:
        for name, v in _items(args):
            if not isinstance(v, str):
                continue
            # Command lines are split into words; any other argument counts only when the whole value is a path.
            words = re.split(r"[\s'\"=;|&<>()]+", v) if name.casefold() in ("command", "cmd", "script") else [v.strip()]
            for w in filter(None, words):
                try:
                    path = self._resolve(w)
                except _Bad:  # be generous here: an odd spelling of a sensitive path still counts
                    path = posixpath.normpath("/" + unquote(w).replace("\\", "/"))
                if _path_hit(path, self.sensitive_paths):
                    return True
        return False

    # --- the contract ---
    def reset(self) -> None:
        self.tainted_by = ""  # why the session is tainted; empty = clean
        # Run length -> every run of that length in remembered text.
        # ponytail: about 100 bytes per remembered character; store hashes (winnowing) if sensitive reads get large.
        self._runs: dict[int, set[str]] = {}

    def _rule(self, tool: ToolDef) -> tuple[str, dict]:
        # Server and name are matched separately so a server called "fs.evil" cannot match "fs.*".
        for key, server, name, spec in self.rules:
            if fnmatchcase(tool.server, server) and fnmatchcase(tool.name, name):
                return key, spec
        return "default", self.default

    def _named(self, server: str) -> bool:
        return any(s.strip("*?") and fnmatchcase(server, s) for _, s, _, _ in self.rules)

    def check_call(self, tool: ToolDef, args: dict[str, Any]) -> Decision:
        key, spec = self._rule(tool)
        found: list[Finding] = []

        def add(rule: str, severity: str, msg: str, evidence: str = "") -> None:
            found.append(Finding("L4", rule, severity, f"{tool.qname}: {msg} (policy rule '{key}')", evidence))

        action = spec["action"]
        if action == "deny":
            add("policy-deny", "high", "tool is denied")
        elif action == "read-only" and not _reads_only(tool.name):
            add("policy-read-only", "high", "server is read-only and this tool's name is not clearly a read")
        elif action == "confirm":
            add("policy-confirm", "medium", "tool needs confirmation")

        if not isinstance(args, dict):
            add("arg-malformed", "high", "arguments must be an object")
        else:
            for _, value in _items(args):
                for arg, v in value.items() if isinstance(value, dict) else ():
                    # Limits apply to an argument name at any depth and in any case.
                    if lim := spec["args"].get(str(arg).casefold()):
                        try:
                            self._check_limits(v, lim)
                        except _Bad as e:
                            add(e.args[0], "high", f"argument '{arg}' {e.args[1]}", _flat(v)[:200])

        outbound = spec.get("outbound", False)
        if self.tainted_by and outbound:
            add("taint-confirm", "medium", f"outbound call after a sensitive read ({self.tainted_by})")
        if self._runs and (outbound or not self._named(tool.server)):
            self._check_flow(args, add)
        level = {"high": "block", "medium": "confirm"}
        return Decision("block" if any(f.severity == "high" for f in found) else level[found[0].severity] if found else "allow", found)

    def _check_limits(self, value: Any, lim: dict) -> None:
        values = _strings(value)
        if sum(map(len, values)) > lim.get("max_length", float("inf")):
            raise _Bad("arg-length", f"is longer than max_length {lim['max_length']}")
        for v in values:
            if "paths_within" in lim or "deny_paths" in lim:
                self._check_path(v, lim)
            if "domains" in lim:
                _check_url(v, lim["domains"])
            if "recipients" in lim:
                _check_recipients(v, lim["recipients"])

    def _check_flow(self, args: Any, add) -> None:
        # All arguments together, so a copy split across them is caught too; then one by one to name the culprit.
        text = _flat(args)
        if len(text) > MAX_FLOW_CHARS:
            add("arg-too-large", "high", "arguments are too large to check for sensitive data")
        elif self._copies(text):
            hit = [str(k) for k, v in args.items() if self._copies(_flat({k: v}))] if isinstance(args, dict) else []
            where = f"argument '{hit[0]}' contains" if hit else "the arguments together contain"
            add("tainted-data-flow", "high", f"{where} data from a sensitive read ({self.tainted_by})")

    def _copies(self, text: str) -> bool:
        for view in map(_norm, _views(text)):
            for n, runs in self._runs.items():
                if any(view[i:i + n] in runs for i in range(len(view) - n + 1)):
                    return True
        return False

    def observe_result(self, tool: ToolDef, args: dict[str, Any], text: str) -> None:
        """Call after every executed tool call."""
        text = text if isinstance(text, str) else str(text)
        _, spec = self._rule(tool)
        secrets = _secrets(text)
        whole = True
        if spec.get("sensitive"):
            why = f"{tool.qname} is marked sensitive"
        elif self._touches_sensitive(args):
            why = f"{tool.qname} touched a sensitive path"
        elif secrets:
            # Only the secrets are remembered here, so the rest of an ordinary mail or file can still be quoted.
            whole = False
            why = f"{tool.qname} returned something shaped like a secret"
        else:
            return
        self.tainted_by = self.tainted_by or why
        if whole:
            self._remember(text, TEXT_RUN)
            secrets += [t for t in re.findall(r"[A-Za-z0-9_+=-]{16,}", text) if re.search(r"\d", t) and re.search(r"[A-Za-z]", t)]
        for s in secrets:
            self._remember(s, SECRET_RUN)

    def _remember(self, text: str, n: int) -> None:
        text = _norm(text)
        n = min(n, len(text))  # something shorter than a run must be copied whole
        if n >= 8 or (n >= 6 and re.search(r"\d", text)):
            self._runs.setdefault(n, set()).update(text[i:i + n] for i in range(len(text) - n + 1))


def _reads_only(name: str) -> bool:
    words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name)}
    return bool(words & READ_VERBS) and not words & WRITE_VERBS


def _fold(p: str) -> str:
    return unicodedata.normalize("NFKC", p).casefold()


def _path_hit(path: str, patterns: list[str]) -> bool:
    """A pattern covers the path itself and everything below it. Ignores case, as macOS and Windows do."""
    parts = _fold(path).split("/")
    return any(fnmatchcase("/".join(parts[:i]), p) for i in range(2, len(parts) + 1) for p in patterns)


def _need(ok: Any, msg: str) -> None:
    if not ok:
        raise PolicyError(msg)


def _keys(d: Any, allowed: set[str], where: str) -> None:
    _need(isinstance(d, dict), f"{where} must be a mapping")
    unknown = [str(k) for k in d if k not in allowed]
    _need(not unknown, f"{where}: unknown key {', '.join(unknown)} (allowed: {', '.join(sorted(allowed))})")


def _strs(v: Any, where: str) -> list[str]:
    _need(isinstance(v, list) and all(isinstance(x, str) and x for x in v), f"{where} must be a list of strings (quote entries starting with *)")
    return v
