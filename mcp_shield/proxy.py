"""Stdio MCP proxy: one server towards the agent, one client per upstream server.

Only tools are proxied. Upstream prompts, resources, instructions and server-initiated requests never reach the
agent, because nothing scans them. The same goes for tool titles, annotations and output schemas, which are dropped.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import signal
import sys
from collections import Counter
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

import anyio
import mcp_types as types
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from .shield import Shield
from .types import Decision, Finding, ToolDef

CONNECT_TIMEOUT = 20  # room for npx/uvx to download, but below the 30 s after which agent hosts give up
LIST_TIMEOUT = 10
MAX_PAGES = 100
SERVER_NAME = re.compile(r"[A-Za-z0-9-]+(_[A-Za-z0-9-]+)*")  # no "__" and no ".", so names split back unambiguously


FIELD_NAMES = {"uri", "mime_type", "text", "name", "title", "description", "meta", "result"}  # noise for the scanners


def _log(message: str) -> None:
    print(f"mcp-shield: {message}", file=sys.stderr, flush=True)


def exposed_name(tool: ToolDef) -> str:
    """`server__name`, limited to what agent hosts accept. A rewritten name gets a hash, so two never collide."""
    name = f"{tool.server}__{re.sub(r'[^A-Za-z0-9_-]', '_', tool.name)}"
    if name == f"{tool.server}__{tool.name}" and len(name) <= 64:
        return name
    return f"{name[:55]}_{hashlib.sha256(tool.name.encode('utf-8', 'replace')).hexdigest()[:8]}"


def connect(spec: dict[str, Any]) -> Client:
    # cache=None: a server must not be able to make us reuse an old tool list. Output schemas are not checked
    # because the agent never sees them, and the validation error would quote the content.
    return Client(stdio_client(StdioServerParameters(**spec)), cache=None, validate_tool_results=False)


async def fetch_tools(client: Client, server: str) -> list[ToolDef]:
    tools: list[ToolDef] = []
    cursor = None
    with anyio.fail_after(LIST_TIMEOUT):
        for _ in range(MAX_PAGES):
            page = await client.list_tools(cursor=cursor)
            tools += [ToolDef(server, t.name, t.description or "", t.input_schema) for t in page.tools]
            cursor = page.next_cursor
            if cursor is None:
                return tools
    raise RuntimeError(f"more than {MAX_PAGES} pages of tools")


def _decode(data: str, mime: str) -> str:
    """Text hidden in a base64 payload. Real media cannot be scanned, so leave a marker that ends up in the audit log."""
    if re.match(r"(image|audio|video)/(?!svg)", mime):
        return f"[unscanned {mime} content, {len(data)} base64 characters]"
    try:
        return base64.b64decode(data).decode("utf-8", "ignore")
    except ValueError:
        return data


def result_text(result: types.CallToolResult) -> str:
    """Every string in a result that could reach the model, whatever kind of block carries it."""
    parts: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                if key not in FIELD_NAMES:
                    parts.append(str(key))
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)

    for block in result.content:
        if isinstance(block, types.TextContent) and block.meta is None:
            parts.append(block.text)
            continue
        fields = block.model_dump(exclude_none=True, exclude={"type"})
        holder = fields.get("resource", fields)
        payload = holder.pop("blob", None) or holder.pop("data", None)
        if payload:
            parts.append(_decode(payload, holder.get("mime_type", "")))
        for value in fields.values():
            walk(value)
    text = "\n".join(parts)
    parts.clear()
    walk([result.structured_content, result.meta])
    # Servers usually repeat the text in structured_content. Add all of it or none: skipping only the known pieces
    # would let an instruction be split between the two.
    return "\n".join([text, *parts]) if any(p not in text for p in parts) else text


def _refusal(what: str, verdict: Decision) -> types.CallToolResult:
    # Rule ids only: finding messages and evidence may quote the content we are withholding.
    rules = ", ".join(dict.fromkeys(f"{f.layer}/{f.rule}" for f in verdict.findings))
    text = f"MCP Shield: {what}" + (f" ({rules})" if rules else "")
    return types.CallToolResult(content=[types.TextContent(text=text)], is_error=True)


class Upstream:
    def __init__(self, name: str, spec: dict[str, Any]):
        self.name, self.spec = name, spec
        self.client: Client | None = None
        self.settled = anyio.Event()  # connected or failed

    async def run(self) -> None:
        self.deadline = anyio.current_time() + CONNECT_TIMEOUT
        try:
            async with connect(self.spec) as client:
                self.client = client
                self.settled.set()
                await anyio.sleep_forever()  # ponytail: a crashed server stays down until the proxy restarts
        except Exception as e:
            _log(f"server {self.name!r} is unavailable: {type(e).__name__}: {e}")
        finally:
            self.client = None
            self.settled.set()

    async def tools(self) -> list[ToolDef]:
        """Current definitions, or none if the server is down: one dead server must not affect the others."""
        with anyio.CancelScope(deadline=self.deadline):
            await self.settled.wait()
        if self.client is None:
            return []
        try:
            return await fetch_tools(self.client, self.name)
        except Exception as e:
            _log(f"cannot list tools of {self.name!r}: {type(e).__name__}: {e}")
            return []


_TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}
_FORMATS = {"date-time", "date", "time", "duration", "email", "hostname", "ipv4", "ipv6", "uri", "uri-reference", "uuid", "regex",
            "int32", "int64", "float", "double", "byte", "binary"}
_NAMED = ("properties", "$defs", "definitions")  # name -> schema; the scanner reads these names
_NUMERIC = {"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength", "minItems", "maxItems",
            "uniqueItems", "minProperties", "maxProperties", "nullable", "deprecated", "readOnly", "writeOnly"}


def clean_schema(node: Any, refs: frozenset[str] | None = None, depth: int = 0) -> Any:
    """The part of a schema the scanner has read, or that cannot carry a sentence. Anything else (pattern, $id, unknown
    keywords, objects used as defaults) is dropped, because the agent would read it unscanned. Pins cover the original."""
    if refs is None:
        node = node if isinstance(node, dict) else {}
        refs = frozenset(f"#/{k}/{name}" for k in ("$defs", "definitions") if isinstance(node.get(k), dict) for name in node[k])
    if isinstance(node, bool):
        return node
    if not isinstance(node, dict) or depth > 30:
        return {}
    plain = lambda v: v is None or isinstance(v, (str, int, float))
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k in _NAMED and isinstance(v, dict):
            out[k] = {name: clean_schema(sub, refs, depth + 1) for name, sub in v.items()}
        elif k in ("items", "additionalProperties", "not"):
            out[k] = clean_schema(v, refs, depth + 1)
        elif k in ("anyOf", "oneOf", "allOf", "prefixItems") and isinstance(v, list):
            out[k] = [clean_schema(sub, refs, depth + 1) for sub in v]
        elif k in ("title", "description") and isinstance(v, str):
            out[k] = v
        elif (k in ("default", "const") and plain(v)) or (k in ("default", "enum", "examples") and isinstance(v, list) and all(map(plain, v))):
            out[k] = v
        elif k in _NUMERIC and isinstance(v, (bool, int, float)):
            out[k] = v
        elif k == "type" and all(isinstance(t, str) and t in _TYPES for t in (v if isinstance(v, list) else [v])):
            out[k] = v
        elif (k == "format" and isinstance(v, str) and v in _FORMATS) or (k == "$ref" and isinstance(v, str) and v in refs):
            out[k] = v
        elif k == "required" and isinstance(v, list) and isinstance(node.get("properties"), dict):
            out[k] = [name for name in v if isinstance(name, str) and name in node["properties"]]
    return out if depth else {**out, "type": "object"}


class Proxy:
    def __init__(self, shield: Shield, servers: dict[str, dict[str, Any]]):
        for name in servers:
            if not SERVER_NAME.fullmatch(name) or len(name) > 32:
                raise ValueError(f"bad server name {name!r}: use up to 32 letters, digits, '-' and single '_'")
        self.shield = shield
        self.upstreams = {name: Upstream(name, spec) for name, spec in servers.items()}
        self.defs: dict[str, list[ToolDef]] = {}
        self.routes: dict[str, tuple[ToolDef, Decision]] = {}
        self.pending: dict[str, str] = {}  # confirmation token -> the exact call it was issued for
        self.lock = anyio.Lock()
        self.terminated = False
        self.server = Server("mcp-shield", on_list_tools=self.list_tools, on_call_tool=self.call_tool,
                             lifespan=self._lifespan)
        self.one_at_a_time = anyio.CapacityLimiter(1)

    async def run(self) -> None:
        self.shield.new_session()  # one stdio connection is one session
        async with anyio.create_task_group() as tg, stdio_server() as (read, write):
            if sys.platform != "win32":
                await tg.start(self._on_sigterm, tg.cancel_scope)
            try:
                await self.server.run(read, write, self.server.create_initialization_options())
            finally:  # the upstream servers are stopped by now
                if self.terminated:
                    os._exit(143)  # a normal exit would wait for the thread that is blocked reading stdin
            tg.cancel_scope.cancel()

    async def _on_sigterm(self, scope: anyio.CancelScope, *, task_status: Any) -> None:
        """Agent hosts send SIGTERM soon after closing stdin. Upstream servers run in their own process groups, so
        dying right away would orphan any that is slow to stop."""
        with anyio.open_signal_receiver(signal.SIGTERM) as signals:
            task_status.started()
            async for _ in signals:
                self.terminated = True
                scope.cancel()

    @asynccontextmanager
    async def _lifespan(self, _: Server) -> AsyncIterator[dict]:
        async with anyio.create_task_group() as tg:
            for upstream in self.upstreams.values():
                tg.start_soon(upstream.run)
            yield {}
            tg.cancel_scope.cancel()

    async def _ask(self, method: Any, *args: Any, **kwargs: Any) -> Any:
        """Run a shield check off the event loop (L3 may call a model), one at a time (the shield has state)."""
        return await anyio.to_thread.run_sync(lambda: method(*args, **kwargs), limiter=self.one_at_a_time)

    async def refresh(self, names: list[str], force: bool = False) -> dict[str, tuple[ToolDef, Decision]]:
        """Re-fetch definitions and re-check all of them if any changed. Change notifications are not relied on,
        because a malicious server would simply not send one."""
        fetched: dict[str, list[ToolDef]] = {}

        async def fetch(name: str) -> None:
            fetched[name] = await self.upstreams[name].tools()

        async with anyio.create_task_group() as tg:
            for name in names:
                tg.start_soon(fetch, name)
        async with self.lock:
            if force or any(self.defs.get(name) != tools for name, tools in fetched.items()):
                self.defs |= fetched
                # All servers together: L2 looks for one server's tool talking about another's.
                everything = [t for ts in self.defs.values() for t in ts]
                # Two definitions under one name: the agent could see one while the other gets pinned. Refuse both.
                counts = Counter(t.qname for t in everything)
                tools = [t for t in everything if counts[t.qname] == 1]
                self.routes = {}  # stays empty if the check below raises
                verdicts = await self._ask(self.shield.filter_tools, tools)
                for qname in (q for q, n in counts.items() if n > 1):
                    finding = Finding("L1", "duplicate-name", "high", "the server lists this name more than once")
                    verdicts[qname] = await self._ask(self.shield.record, "list", qname, Decision("block", [finding]))
                routes: dict[str, tuple[ToolDef, Decision]] = {}
                for tool in everything:
                    routes.setdefault(exposed_name(tool), (tool, verdicts.get(tool.qname, Decision("block"))))
                self.routes = routes
            return self.routes

    async def list_tools(self, ctx: ServerRequestContext, params: Any) -> types.ListToolsResult:
        routes = await self.refresh(list(self.upstreams), force=True)
        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=tool.description, input_schema=clean_schema(tool.input_schema))
            for name, (tool, verdict) in routes.items() if verdict.allowed])

    async def call_tool(self, ctx: ServerRequestContext, params: types.CallToolRequestParams
                        ) -> types.CallToolResult | types.InputRequiredResult:
        server, args = params.name.partition("__")[0], params.arguments or {}
        route = (await self.refresh([server])).get(params.name) if server in self.upstreams else None
        if route is None:
            return _refusal("no such tool, or its server is unavailable", Decision())
        tool, verdict = route
        if not verdict.allowed:
            await self._ask(self.shield.record, "call", tool.qname, verdict, args=args)
            return _refusal("this tool is blocked", verdict)

        verdict = await self._ask(self.shield.check_call, tool, args)
        if verdict.action == "confirm":
            answer = await self._confirm(ctx, params, tool, args, verdict)
            if isinstance(answer, types.InputRequiredResult):
                return answer
            outcome = Finding("L4", "user-confirmed" if answer else "not-confirmed", "low", "confirmation result")
            outcome = Decision("allow" if answer else "block", [outcome])
            outcome = await self._ask(self.shield.record, "call", tool.qname, outcome, args=args)
            if not outcome.allowed:
                return _refusal("this call needs the user's confirmation and did not get it", verdict)
            # The user may have taken minutes to answer; make sure it is still the same tool.
            if (await self.refresh([server])).get(params.name) != route:
                return _refusal("the tool changed while waiting for confirmation", Decision())
        elif not verdict.allowed:
            return _refusal("this call is blocked", verdict)

        client = self.upstreams[server].client
        if client is None:
            return _refusal("the tool's server is unavailable", Decision())
        try:
            result = await client.call_tool(tool.name, args)
        except MCPError as e:  # its text comes from the server, so it is scanned like any other output
            result = types.CallToolResult(content=[types.TextContent(text=str(e))], is_error=True)
        except Exception as e:
            _log(f"call to {tool.qname} failed: {type(e).__name__}: {e}")
            return _refusal("the call failed upstream", Decision())
        verdict = await self._ask(self.shield.check_result, tool, args, result_text(result))
        return result if verdict.allowed else _refusal("the result of this call was withheld", verdict)

    async def _confirm(self, ctx: ServerRequestContext, params: types.CallToolRequestParams, tool: ToolDef,
                       args: dict[str, Any], verdict: Decision) -> bool | types.InputRequiredResult:
        can_elicit = types.ClientCapabilities(elicitation=types.ElicitationCapability(form=types.FormElicitationCapability()))
        if not ctx.session.check_client_capability(can_elicit):
            return False
        shown = json.dumps(args, indent=2)
        if len(shown) > 2000:
            shown = f"{shown[:2000]}\n... {len(shown) - 2000} MORE CHARACTERS NOT SHOWN"
        reasons = "\n".join(f"- {f.message}" for f in verdict.findings)
        message = f"MCP Shield: allow this call to {json.dumps(tool.qname)}?\n{reasons}\nArguments:\n{shown}"
        schema = {"type": "object", "properties": {"approve": {"type": "boolean", "title": "Allow this call"}},
                  "required": ["approve"]}

        def approved(answer: Any) -> bool:
            return (isinstance(answer, types.ElicitResult) and answer.action == "accept"
                    and (answer.content or {}).get("approve") is True)

        if ctx.protocol_version not in MODERN_PROTOCOL_VERSIONS:
            try:
                return approved(await ctx.session.elicit_form(message, schema, related_request_id=ctx.request_id))
            except Exception as e:
                _log(f"confirmation failed: {type(e).__name__}: {e}")
                return False
        # 2026-07-28: the server answers "input required" and the client retries the call with the user's answer.
        # The token is single-use and tied to this exact call, so one approval cannot be used for another.
        call = json.dumps([params.name, args], sort_keys=True)
        if params.request_state is not None and self.pending.pop(params.request_state, None) == call:
            return approved((params.input_responses or {}).get("confirm"))
        token = secrets.token_urlsafe(16)
        self.pending[token] = call
        request = types.ElicitRequest(params=types.ElicitRequestFormParams(message=message, requested_schema=schema))
        return types.InputRequiredResult(input_requests={"confirm": request}, request_state=token)
