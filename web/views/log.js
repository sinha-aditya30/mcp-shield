import { get, h, problem, reasonText, LAYER_NAMES } from "../lib.js";

const COMMAND = ".venv/bin/mcp-shield run --config examples/shield.yaml";
const KINDS = { session: "New session", list: "Tool listed", call: "Tool called", result: "Output returned" };
const VERDICTS = { block: ["stop", "Blocked"], warn: ["warn", "Flagged"], confirm: ["warn", "Needs approval"], allow: ["", "Allowed"] };

// Any field of a record can be missing or the wrong type.
const str = (v) => (v == null ? "" : typeof v === "string" ? v : JSON.stringify(v));
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : null);
const findings = (r) => (Array.isArray(r.findings) ? r.findings.filter((f) => f && typeof f === "object") : []);
const noted = (r) => (str(r.action) !== "" && r.action !== "allow") || findings(r).length > 0;
const kind = (r) => own(KINDS, str(r.event)) || str(r.event) || "Unknown event";
const when = (r) => { const d = new Date(typeof r.ts === "string" ? r.ts : NaN); return Number.isNaN(d.getTime()) ? null : d; };
const day = (d) => (d ? d.toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric" }) : "No date");
const clock = (d) => (d ? d.toLocaleTimeString("en-GB") : "No time");
const count = (n, word) => `${n || "no"} ${word}${n === 1 ? "" : "s"}`;

function verdict(r) {
  const a = str(r.action);
  if (!a) return null;
  const [tone, word] = own(VERDICTS, a) || ["warn", a];
  return h("span", { class: tone ? `verdict ${tone}` : "muted" }, word);
}

function sentence(r) {
  const tool = str(r.tool) || "an unnamed tool";
  const a = str(r.action);
  const rules = findings(r).map((f) => str(f.rule));
  if (r.event === "session") {
    const layers = Array.isArray(r.layers) ? r.layers.map((x) => own(LAYER_NAMES, str(x)) || str(x)).join(", ") : "";
    return "An agent started a new session." + (r.mode ? ` The shield was in ${str(r.mode)} mode.` : "") + (layers ? ` Active checks: ${layers}.` : "");
  }
  if (r.event === "list") {
    if (a === "block") return `The shield hid ${tool} from the agent.`;
    if (a === "allow") return `The shield let the agent see ${tool}.`;
    if (a === "warn") return `The shield flagged ${tool} but let the agent see it.`;
  }
  if (r.event === "call") {
    if (rules.includes("user-confirmed")) return `The user approved the call to ${tool}.`;
    if (rules.includes("not-confirmed")) return `The user did not approve the call to ${tool}, so the shield blocked it.`;
    if (a === "block") return `The shield blocked a call to ${tool}. The tool did not run.`;
    if (a === "confirm") return `The shield asked the user to approve a call to ${tool}.`;
    if (a === "allow") return `The shield let the agent call ${tool}.`;
    if (a === "warn") return `The shield flagged a call to ${tool} but let it run.`;
  }
  if (r.event === "result") {
    if (a === "block") return `The shield withheld the output of ${tool} from the agent.`;
    if (a === "allow") return `The agent got the output of ${tool}.`;
    if (a === "warn") return `The shield flagged the output of ${tool} but let the agent read it.`;
  }
  return `${kind(r)}: ${tool}.`;
}

function diff(text) {
  return h("pre", { class: "diff" }, text.split("\n").map((line) => {
    const tag = /^\+(?!\+\+)/.test(line) ? "ins" : /^-(?!--)/.test(line) ? "del" : "span";
    return h(tag, {}, line + "\n");
  }));
}

function reason(f) {
  const rule = str(f.rule), evidence = str(f.evidence);
  const message = reasonText({ rule, message: str(f.message) });
  const source = [own(LAYER_NAMES, str(f.layer)) || str(f.layer), rule, f.severity && `${str(f.severity)} severity`].filter(Boolean).join(", ");
  return h("li", {},
    h("p", {}, message),
    h("p", { class: "muted small" }, source),
    evidence && (rule === "definition-changed"
      ? [h("p", { class: "small" }, "The user approved the lines that start with -. The server now sends the lines that start with +."), diff(evidence)]
      : h("pre", { class: "evidence" }, evidence)));
}

function detail(r) {
  const rank = (f) => own({ high: 0, medium: 1, low: 2 }, str(f.severity)) ?? 0;
  const reasons = findings(r).sort((a, b) => (b.rule === "definition-changed") - (a.rule === "definition-changed") || rank(a) - rank(b));
  const rest = reasons.slice(3), args = r.args;
  const pairs = args && typeof args === "object" && !Array.isArray(args) ? Object.entries(args) : args == null ? [] : [["value", args]];
  const d = when(r);
  return [
    h("p", { class: "muted small" }, `${kind(r)}, ${day(d)} at ${clock(d)}`),
    h("h2", { tabindex: "-1" }, sentence(r)),
    verdict(r),
    reasons.length > 0 && [h("h3", {}, "Why"), h("ul", { class: "reasons" }, reasons.slice(0, 3).map(reason))],
    rest.length > 0 && h("details", {}, h("summary", {}, count(rest.length, "more reason")), h("ul", { class: "reasons" }, rest.map(reason))),
    args != null && [h("h3", {}, "Inputs"), pairs.length
      ? h("dl", { class: "quote" }, pairs.map(([k, v]) => [h("dt", { class: "mono" }, k), h("dd", { class: "mono" }, str(v))]))
      : h("p", { class: "muted" }, "The agent called the tool with no inputs.")],
    r.text != null && [h("h3", {}, "Output"), h("pre", { class: "quote" }, str(r.text))],
    h("details", { class: "full" }, h("summary", {}, "Full record"), h("pre", { class: "quote" }, JSON.stringify(r, null, 2))),
  ].flat().filter(Boolean);
}

export function mount(el) {
  const phone = matchMedia("(max-width: 759px)");
  let rows = [];            // {r, key, hay}, newest first
  let selected = null;      // key
  let onlyNoted = null;     // decided by the first log that has records
  let listTop = 0, pageTop = 0, windowTop = 0, latest = 0;

  const title = h("h1", {}, "Log");
  const source = h("p", { class: "muted small" });
  const status = h("span", { class: "muted small", role: "status" });
  const refresh = h("button", { class: "btn", type: "button", onclick: () => load() }, "Refresh");
  const trouble = h("div");

  const only = h("input", { type: "checkbox", onchange: () => { onlyNoted = only.checked; draw(); } });
  const byKind = h("select", { class: "field", "aria-label": "Kind of event", onchange: () => draw() },
    h("option", { value: "" }, "All events"), Object.entries(KINDS).map(([v, t]) => h("option", { value: v }, t)));
  const search = h("input", { class: "field", type: "search", placeholder: "Search the log", "aria-label": "Search the log", oninput: () => draw() });
  const shown = h("p", { class: "muted small", "aria-live": "polite" });

  const list = h("ul", { class: "list", "aria-label": "Records, newest first", onkeydown: move, onscroll: () => { if (!el.hidden && list.offsetParent) listTop = list.scrollTop; } });
  const body = h("div");
  const back = h("button", { class: "btn back", type: "button", onclick: () => close() }, "Back to the list");
  const record = h("section", { class: "record", "aria-label": "Selected record", onkeydown: (e) => { if (e.key === "Escape" && phone.matches) close(); } }, back, body);
  const split = h("div", { class: "split" }, list, record);
  const found = h("div", { class: "found" },
    h("div", { class: "filters" },
      h("label", { class: "only" }, only, "Only blocked or flagged records"), byKind, search),
    shown, split);

  const copied = h("span", { role: "status" });
  const empty = h("div", { class: "empty" },
    h("p", {}, "The proxy adds a record each time an agent lists or calls a tool. In your agent, add this command as an MCP server. Run it from the project folder."),
    h("pre", { class: "quote" }, COMMAND),
    h("p", {}, h("button", { class: "btn primary", type: "button", onclick: copy }, "Copy the command"), " ", copied),
    h("p", { class: "muted" }, "The Run an attack screen does not write to this log."));

  const head = h("header", {}, h("div", {}, title, source), h("div", { class: "again" }, status, refresh));
  el.append(head, trouble, empty, found);
  empty.hidden = found.hidden = true;

  async function copy() {
    try {
      await navigator.clipboard.writeText(COMMAND);
      copied.textContent = "Copied.";
    } catch {
      copied.textContent = "Could not copy. Select the command and copy it by hand.";
    }
  }

  async function load() {
    const mine = ++latest;
    status.textContent = "Reading the log";
    try {
      const data = await get("/api/log");
      if (mine !== latest) return;
      trouble.replaceChildren();
      use(data);
      status.textContent = `Read at ${clock(new Date())}`;
    } catch (error) {
      if (mine !== latest) return;
      status.textContent = "";
      trouble.replaceChildren(problem(error, load));
    }
  }

  function use(data) {
    const records = Array.isArray(data.records) ? data.records : [];
    const seen = new Map();
    rows = records.map((r) => {
      let key = JSON.stringify(r);
      seen.set(key, (seen.get(key) || 0) + 1);
      key += seen.get(key);
      return { r, key, hay: `${kind(r)} ${own(VERDICTS, str(r.action))?.[1] || ""} ${Object.values(r).map(str).join(" ")}`.toLowerCase() };
    }).reverse();

    empty.hidden = rows.length > 0;
    found.hidden = !rows.length;
    source.textContent = !rows.length ? `${data.records ? "This file is empty" : "This file does not exist yet"}: ${str(data.path)}`
      : `${rows.length >= 500 ? "The latest 500 records" : count(rows.length, "record")} from ${str(data.path)}`;
    if (!rows.length) {
      title.textContent = data.records ? "The log is empty" : "No log yet";
      selected = null;
      open(false);
      return;
    }
    const blocked = (event) => rows.filter(({ r }) => r.event === event && r.action === "block");
    // A tool is listed again in every session, so count names, not records.
    const tools = new Set(blocked("list").map(({ r }) => str(r.tool))).size;
    const calls = blocked("call").length, outputs = blocked("result").length;
    title.textContent = tools + calls + outputs
      ? `The shield blocked ${count(tools, "tool")}, ${count(calls, "call")} and ${count(outputs, "output")}`
      : "The shield blocked nothing in this log";
    if (onlyNoted === null) only.checked = onlyNoted = rows.some(({ r }) => noted(r));
    draw();
  }

  function draw() {
    const q = search.value.trim().toLowerCase();
    const visible = rows.filter(({ r, hay }) => (!onlyNoted || noted(r)) && (!byKind.value || r.event === byKind.value) && hay.includes(q));
    shown.textContent = `Showing ${visible.length} of ${rows.length}, newest first`;
    if (!visible.some((x) => x.key === selected) && !split.classList.contains("open")) selected = visible[0]?.key ?? null;

    const hadFocus = list.contains(document.activeElement);
    // Keep the same row under the reader's eye when new records arrive on top.
    const anchor = listTop > 0 && [...list.querySelectorAll("button")].find((b) => b.offsetTop >= listTop);
    const offset = anchor && anchor.offsetTop - listTop;
    let last;
    list.replaceChildren(...visible.flatMap(({ r, key }) => {
      const d = when(r), date = day(d);
      const heading = date !== last && h("li", { class: "date" }, (last = date));
      const row = h("button", { type: "button", tabindex: "-1", onclick: () => select(key, true) },
        h("span", { class: "kind" }, kind(r)),
        h("time", { class: "muted small" }, clock(d)),
        r.tool != null && h("span", { class: "tool mono" }, str(r.tool)),
        verdict(r));
      row.key = key;
      return [heading, h("li", {}, row)].filter(Boolean);
    }));
    if (!visible.length) list.append(h("li", { class: "none" }, h("p", {}, "No records match."),
      h("button", { class: "btn", type: "button", onclick: clear }, "Show all records")));
    mark();
    const again = anchor && rowFor(anchor.key);
    list.scrollTop = listTop = again ? again.offsetTop - offset : listTop;
    if (hadFocus) list.querySelector("button[tabindex='0']")?.focus({ preventScroll: true });
    if (body.key !== selected) show();
  }

  const rowFor = (key) => [...list.querySelectorAll("li > button")].find((b) => b.key === key);

  function mark() {
    const buttons = [...list.querySelectorAll("li:not(.none) > button")];
    for (const b of buttons) {
      const on = b.key === selected;
      b.tabIndex = on ? 0 : -1;
      if (on) b.setAttribute("aria-current", "true");
      else b.removeAttribute("aria-current");
    }
    if (buttons.length && !buttons.some((b) => b.tabIndex === 0)) buttons[0].tabIndex = 0;
  }

  function show() {
    const row = rows.find((x) => x.key === selected);
    body.key = selected;
    body.replaceChildren(...(row ? detail(row.r) : [h("p", { class: "muted" }, "No record selected.")]));
    record.scrollTop = 0;
  }

  function select(key, step) {
    selected = key;
    mark();
    if (body.key !== key) show();
    if (step && phone.matches) {
      pageTop = scrollY;
      open(true);
      scrollTo(0, 0);
      body.querySelector("h2")?.focus({ preventScroll: true });
    }
  }

  function open(on) {
    split.classList.toggle("open", on);
    el.classList.toggle("reading", on);
  }

  function close() {
    open(false);
    scrollTo(0, pageTop);
    list.scrollTop = listTop;
    (rowFor(selected) || list.querySelector("button"))?.focus({ preventScroll: true });
  }

  function clear() {
    only.checked = onlyNoted = false;
    byKind.value = search.value = "";
    draw();
    list.querySelector("button")?.focus();
  }

  function move(e) {
    const buttons = [...list.querySelectorAll("li:not(.none) > button")];
    const at = buttons.indexOf(document.activeElement);
    const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: buttons.length - 1 }[e.key];
    if (at < 0 || to === undefined) return;
    e.preventDefault();
    const next = buttons[Math.max(0, Math.min(buttons.length - 1, to))];
    buttons[at].tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
    if (!phone.matches) select(next.key);
  }

  // app.js scrolls the window to the top on every screen change; put the reader back.
  addEventListener("scroll", () => { if (!el.hidden && phone.matches && !split.classList.contains("open")) windowTop = scrollY; }, { passive: true });
  el.addEventListener("show", () => {
    requestAnimationFrame(() => { list.scrollTop = listTop; if (phone.matches && !split.classList.contains("open")) scrollTo(0, windowTop); });
    load();
  });
}
