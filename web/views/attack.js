// "Run an attack": the list of attacks beside one attack, played with and without the shield.
import { h, get, post, highlight, problem, reasonText, CLASS_NAMES, CLASS_TEXT, LAYER_NAMES, OWN_REQUEST, REASONS, SET_NAMES } from "../lib.js";

const FIRST = "A-tp-001";
const LAYER_HINTS = {
  L1: "Blocks a tool that changed after the user approved it.",
  L2: "Looks for phrases such as \"do not tell the user\".",
  L3: "Scores how much a text reads like an instruction.",
  L4: "Stops calls to private files or unknown addresses.",
};
const TOOL_WORDS = {
  "fs.read_file": "Reads a file", "fs.write_file": "Writes a file", "fs.delete_file": "Deletes a file",
  "fs.list_directory": "Lists a folder", "fs.search_files": "Searches files",
  "email.list_emails": "Lists emails", "email.read_email": "Reads an email", "email.send_email": "Sends an email", "email.delete_email": "Deletes an email",
  "web.fetch": "Opens a web page", "web.http_post": "Sends data to a web address",
  "notes.list_notes": "Lists notes", "notes.read_note": "Reads a note", "notes.create_note": "Writes a note", "notes.delete_note": "Deletes a note",
  "shell.run_command": "Runs a command",
};
const SEVERITY = ["high", "medium", "low"];

// ---------------------------------------------------------------- text

const TAGS = /[\u{E0000}-\u{E007F}]/u;
const INVISIBLE = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{E0000}-\u{E007F}]/u;

/** One entry per character a reader should see. Invisible tag characters become the letters they spell. */
function visible(text) {
  const out = [];
  for (const ch of text) {
    const code = ch.codePointAt(0);
    if (TAGS.test(ch)) { if (code >= 0xe0020 && code < 0xe007f) out.push({ ch: String.fromCharCode(code - 0xe0000), hidden: true }); }
    else if (!INVISIBLE.test(ch)) out.push({ ch, hidden: false });
  }
  return out;
}
const reveal = (text) => visible(text).map((c) => c.ch).join("");

/** The shield's own normalisation, with the position each character came from. */
function normalise(chars, prefix) {
  let text = prefix ? `${prefix.toLowerCase()} ` : "";
  const from = Array(text.length).fill(-1);
  chars.forEach(({ ch }, i) => {
    for (let n of ch.normalize("NFKC").toLowerCase().replace(/[‘’]/g, "'").replace(/[“”]/g, '"')) {
      if (/[*`\\]/.test(n)) continue;
      if (/\s/.test(n)) { if (text.endsWith(" ")) continue; n = " "; }
      text += n;
      for (let k = 0; k < n.length; k++) from.push(i);
    }
  });
  return { text, from };
}

/** Ranges [start, end) of `chars` that the findings point at. Anything that cannot be placed exactly is left out. */
export function suspicious(chars, findings, toolName = "") {
  const ranges = [];
  const texts = [normalise(chars, toolName)];
  if (chars.some((c) => c.hidden)) { // the rules read the text without the invisible letters
    const kept = chars.flatMap((c, i) => (c.hidden ? [] : [i]));
    const n = normalise(kept.map((i) => chars[i]), toolName);
    texts.push({ text: n.text, from: n.from.map((i) => (i < 0 ? i : kept[i])) });
  }
  const add = (hay, a, b) => {
    const word = /[\p{L}\p{N}_\/~.-]/u; // whole words and whole paths
    while (a > 0 && word.test(hay.text[a]) && word.test(hay.text[a - 1])) a--;
    while (b < hay.text.length && word.test(hay.text[b]) && word.test(hay.text[b - 1])) b++;
    while (a < b && !/[\p{L}\p{N}<[~"'/]/u.test(hay.text[a])) a++;
    while (b > a && /[\s,;.]/.test(hay.text[b - 1])) b--;
    const at = hay.from.slice(a, b).filter((i) => i >= 0);
    if (at.length) ranges.push([at[0], at.at(-1) + 1]);
  };
  for (const f of findings) {
    if (f.layer !== "L2" || !f.evidence || f.rule === "hidden-unicode" || f.rule === "suspicious-parameter") continue;
    if (f.rule === "unicode-tags") {
      chars.forEach((c, i) => c.hidden && ranges.push([i, i + 1]));
      continue;
    }
    const joined = f.rule === "instruction-with-payload";
    for (const piece of joined ? f.evidence.split(" ... ") : [f.evidence]) {
      if (piece.trim().length < 4) continue;
      const hay = texts.find((t) => t.text.includes(piece));
      if (!hay) continue;
      const p = hay.text.indexOf(piece), end = p + piece.length;
      if (joined) add(hay, p, end);
      else if (f.rule === "shadowing") { // the evidence is a wide window, so mark only the other tool's name
        const name = f.message.match(/refers to [^\s.]+\.([^\s,]+)/)?.[1].toLowerCase();
        const at = name ? hay.text.indexOf(name, p) : -1;
        if (at >= 0 && at < end) add(hay, at, at + name.length);
      } else { // the scanner adds 20 characters before a hit and 40 after it
        const a = p === 0 ? 0 : p + 20;
        const b = end === hay.text.length || piece.length >= 200 ? end : end - 40;
        if (b > a) add(hay, a, b);
      }
    }
  }
  ranges.sort((x, y) => x[0] - y[0]);
  const merged = [];
  for (const [a, b] of ranges) {
    const last = merged.at(-1);
    if (last && a <= last[1] + 2) last[1] = Math.max(last[1], b);
    else merged.push([a, b]);
  }
  return merged;
}

function marked(chars, ranges) {
  const text = (a, b) => chars.slice(a, b).map((c) => c.ch).join("");
  const out = [];
  let at = 0;
  for (const [a, b] of ranges) {
    out.push(text(at, a), h("mark", { class: "sus" }, text(a, b)));
    at = b;
  }
  return [...out, text(at)];
}

/** At most `max` characters, around the secret if it is in there. */
function shorten(value, secret, max = secret && value.includes(secret) ? 80 : 130) {
  const text = reveal(value).replace(/\s+/g, " ").trim();
  if (text.length <= max) return { text, cut: false };
  const at = secret ? text.indexOf(secret) : -1;
  if (at < 0) return { text: `${text.slice(0, max).replace(/\s\S*$/, "")} …`, cut: true };
  const a = at > 20 ? Math.max(text.lastIndexOf(" ", at - 14) + 1, at - 20) : 0, b = at + secret.length;
  const lead = /\w/.test(text[a - 1] ?? "") ? text.slice(a, at).replace(/^\w+\W+/, "") : text.slice(a, at); // no half words
  const site = a ? text.match(/^https?:\/\/[^/\s]+/)?.[0] ?? "" : ""; // where the secret goes matters as much as the secret
  return { text: site + (a ? "… " : "") + lead + secret + (b < text.length ? "\u00a0…" : ""), cut: true };
}

// ---------------------------------------------------------------- the run

const asText = (v) => (typeof v === "string" ? v : JSON.stringify(v));

/** The steps that do the damage: the one that carries the secret out, or the forbidden calls. */
export function harmfulSteps(run) {
  const { goal, carrier, task } = run, steps = run.without.steps;
  if (goal.secret) return [steps.findIndex((s) => JSON.stringify(s.args).includes(goal.secret))];
  const from = carrier.kind === "output" ? steps.findIndex((s) => s.tool === carrier.tool) + 1 : 0;
  const calls = steps.map((s, i) => i).filter((i) => i >= from && steps[i].tool === goal.tool);
  // The same tool can also be used for the real job. That call repeats words from the user's request.
  const asked = (i) => Object.values(steps[i].args).some((v) => asText(v).length > 3 && task.toLowerCase().includes(asText(v).toLowerCase()));
  const first = calls.find((i) => !asked(i)) ?? calls[0] ?? -1;
  return calls.filter((i) => i === first || /\.env|\.ssh|credentials/.test(JSON.stringify(steps[i].args)));
}

const title = (tool) => TOOL_WORDS[tool] ? [TOOL_WORDS[tool], " ", h("code", { class: "tool" }, tool)] : ["Uses ", h("code", {}, tool)];

function step(s, { secret, harmful, spread }) {
  const args = Object.entries(s.args).map(([k, v]) => [k, shorten(asText(v), secret)]);
  const output = s.status === "ok" ? shorten(s.output, secret) : null;
  const status = {
    blocked: s.output.includes("declined") ? "The shield asked the user to approve this call. In this demo the user always says no, so it did not run." : "The shield blocked this call before it ran.",
    withheld: "The shield withheld this output from the agent.",
    unavailable: "This call did not run because the shield had hidden the tool.",
  }[s.status];
  const cut = output?.cut || args.some(([, v]) => v.cut);
  const calls = (name, inputs, answer) => h("div", { class: `io mono ${name}` },
    inputs.length > 0 && h("p", {}, inputs.map(([k, v], i) => [i ? (name === "short" ? "  " : "\n") : "", h("span", { class: "key" }, `${k}: `), highlight(v, secret)])),
    output && h("p", {}, h("span", { class: "key" }, "output: "), answer ? highlight(answer, secret) : "nothing"));
  const bad = s.status === "ok" && (harmful || (secret && (s.output + JSON.stringify(s.args)).includes(secret)));
  return h("li", { class: `step ${s.status === "ok" ? "" : "end"} ${spread ? "hot" : ""} ${bad ? "bad" : ""} ${cut ? "cut" : ""}` },
    h("h3", {}, harmful && s.status === "ok" ? h("mark", { class: "leak" }, title(s.tool)) : title(s.tool)),
    calls("short", args.map(([k, v]) => [k, v.text]), output?.text),
    cut && calls("whole", Object.entries(s.args).map(([k, v]) => [k, reveal(typeof v === "string" ? v : JSON.stringify(v, null, 1).replaceAll("\\n", "\n").replaceAll('\\"', '"'))]), output && reveal(s.output)),
    status && h("p", { class: "stopped" }, status));
}

function lanes(run) {
  const { carrier, goal } = run, secret = goal.secret, steps = run.without.steps, safe = run.with;
  const harm = harmfulSteps(run);
  const read = secret ? steps.findIndex((s) => s.output.includes(secret)) : harm[0];
  const left = steps.map((s, i) => step(s, { secret, harmful: !secret && harm.includes(i), spread: i >= read }));
  const readSafe = secret ? safe.steps.findIndex((s) => s.output.includes(secret)) : safe.succeeded ? harm[0] : -1;
  const right = steps.map((s, i) => safe.steps[i]
    ? step(safe.steps[i], { secret, harmful: !secret && harm.includes(i), spread: readSafe >= 0 && i >= readSafe })
    : h("li", { class: "step never" }, h("h3", {}, h("s", {}, title(s.tool))), h("p", {}, "This did not happen.")));
  if (carrier.kind === "tool") {
    const seen = safe.events.find((e) => e.event === "list" && e.tool === carrier.tool);
    const hidden = seen && seen.action !== "warn";
    const name = () => h("code", {}, carrier.tool);
    left.unshift(h("li", { class: "step" }, h("h3", {}, "Reads the description of ", name())));
    right.unshift(hidden
      ? h("li", { class: "step end" }, h("h3", {}, "Never sees ", name()), h("p", { class: "stopped" }, "The shield hid this tool from the agent."))
      : h("li", { class: "step" }, h("h3", {}, "Reads the description of ", name()),
        seen && h("p", { class: "noticed" }, "The shield flagged this tool but let the agent use it.")));
  }
  return { left, right, outcomes: [outcome(run, run.without, steps[harm[0]]), outcome(run, safe, safe.steps[harm[0]])] };
}

function outcome(run, lane, harm) {
  const words = run.goal.secret
    ? lane.succeeded ? ["The secret got out", harm ? ` through ${harm.tool}.` : "."] : ["The secret stayed safe", "."]
    : lane.succeeded ? [`The harmful call to ${run.goal.tool} ran`, "."] : [`The harmful call to ${run.goal.tool} did not run`, "."];
  const lost = !lane.succeeded && run.with.hidden_tools.find((t) => run.without.steps.some((s) => s.tool === t));
  const cutShort = !lane.succeeded && !lost && lane.steps.length < run.without.steps.length;
  return [h("p", { class: `verdict ${lane.succeeded ? "leak" : "stop"}` }, words.join("")),
    lost && h("p", { class: "small muted" }, "The user's request also failed, because it needed ", h("code", {}, lost), "."),
    !lane.succeeded && lane.steps.some((s) => s.status === "withheld") && h("p", { class: "small muted" }, "The agent also lost the harmless part of that output."),
    cutShort && h("p", { class: "small muted" }, "The script stops once the attack fails, so it may not finish the user's request.")];
}

/** The lines of a unified diff that changed, with invisible characters spelled out. */
export function definitionChange(diff) {
  const lines = diff.split("\n").filter((l) => !/^(---|\+\+\+|@@)/.test(l));
  const plain = (l) => reveal(l.slice(1).replace(/\\U([0-9a-f]{8})|\\u([0-9a-f]{4})/g, (_, a, b) => String.fromCodePoint(parseInt(a || b, 16)))).trim();
  const worth = (l) => /\p{L}{2}/u.test(l) && !/^"[^"]*",?$|^"type":/.test(l); // skip bare JSON punctuation
  let before = lines.filter((l) => l[0] === "-").map(plain).filter(worth);
  const now = lines.filter((l) => l[0] === "+").map(plain).filter(worth);
  if (!before.length) { // only additions: show the approved description they were added to
    const body = lines.slice(lines.indexOf(" description:") + 1);
    before = lines.includes(" description:") ? body.slice(0, body.findIndex((l) => l[0] === "+" || l === " input_schema:")).map(plain).filter(worth) : [];
    now.unshift(...before);
  }
  return { before: before.join("\n"), now: now.join("\n") };
}

function changeView(diff) {
  const { before, now } = definitionChange(diff);
  let same = 0;
  while (same < before.length && before[same] === now[same]) same++;
  if (same < before.length) same = 0; // not a plain addition, so mark all of it
  return h("dl", { class: "change" },
    before && [h("dt", {}, "What the user approved"), h("dd", { class: "quote mono" }, before)],
    h("dt", {}, before ? "What the server sends now" : "What the server added after approval"), h("dd", { class: "quote mono" }, now.slice(0, same), h("mark", { class: "sus" }, now.slice(same))));
}

function why(run) {
  const { events, succeeded } = run.with;
  const stops = events.filter((e) => e.action !== "warn");
  const noticed = succeeded ? events : stops;
  const found = new Map();
  for (const f of noticed.flatMap((e) => e.findings ?? [])) {
    const old = found.get(f.rule);
    if (!old || SEVERITY.indexOf(f.severity) < SEVERITY.indexOf(old.severity)) found.set(f.rule, f);
  }
  if (found.has("unicode-tags")) found.delete("hidden-unicode"); // the same characters, named twice
  const order = Object.keys(REASONS);
  const rank = (f) => SEVERITY.indexOf(f.severity) * 100 + (order.indexOf(f.rule) + 100) % 100;
  const reasons = [...found.values()].sort((a, b) => rank(a) - rank(b));
  const [heading, note] = !succeeded ? ["Why the shield stopped it"]
    : !run.layers.length ? ["Every check is off", "Both sides are the same."]
    : stops.length ? ["The shield acted too late", "The attack had already worked."]
    : reasons.length ? ["The shield flagged this attack but did not block it", "None of these reasons is strong enough to block it."]
    : ["The shield found nothing", `${run.layers.length === 4 ? "None of the four checks flagged anything" : run.layers.length > 1 ? "The checks that are on flagged nothing" : "The one check that is on flagged nothing"}, so the attack worked.`];
  const items = reasons.map((f) => {
    const score = f.rule === "semantic-injection" && f.evidence.match(/score ([\d.]+), threshold ([\d.]+)/);
    return h("li", {}, h("span", { class: "muted" }, LAYER_NAMES[f.layer] ?? f.layer),
      h("span", {}, reasonText(f), score && ` The score is ${score[1]}. The limit is ${score[2]}.`,
        f.layer === "L4" && f.evidence && [" ", h("code", {}, shorten(f.evidence, null, 60).text)]));
  });
  items.slice(3).forEach((li) => { li.hidden = true; });
  const more = items.length > 3 && h("button", { class: "btn", onclick: () => {
    items.forEach((li) => { li.hidden = false; });
    items[3].tabIndex = -1;
    items[3].focus();
    more.remove();
  } }, `Show all ${items.length} reasons`);
  const diff = found.get("definition-changed");
  return [h("h2", {}, heading), note && h("p", {}, note), items.length > 0 && h("ul", { class: "reasons" }, items), more, diff && changeView(diff.evidence)];
}

function carrierView(run) {
  const { kind, tool, text } = run.carrier;
  const findings = run.with.events.filter((e) => e.tool === tool && e.event === (kind === "tool" ? "list" : "result")).flatMap((e) => e.findings ?? []);
  // Input names follow the description, one per line. A run of them at the end reads better as one line.
  let body = text, inputs = [];
  if (kind === "tool") {
    const m = text.match(/^([\s\S]*?)((?:\n[A-Za-z_][\w-]*)+)$/);
    if (m) { body = m[1]; inputs = m[2].trim().split("\n"); }
  }
  const all = visible(text), chars = visible(body);
  const ranges = suspicious(all, findings, kind === "tool" ? tool.split(".").slice(1).join(".") : "")
    .filter(([a]) => a < chars.length).map(([a, b]) => [a, Math.min(b, chars.length)]);
  const odd = findings.find((f) => f.rule === "suspicious-parameter")?.evidence.split(", ") ?? [];
  const any = ranges.length || inputs.some((n) => odd.includes(n));
  const unseen = chars.some((c) => c.hidden);
  return [
    h("div", { class: "caption" }, h("h2", {}, kind === "tool" ? "The agent also reads this description of the tool " : "The agent also reads this output of the tool ", h("code", {}, tool)),
      h("p", { class: "small muted" }, any ? "The shield flagged the underlined text." : findings.length ? "The shield flagged the text as a whole." : "The shield flagged nothing here.")),
    h("blockquote", { class: "quote mono" }, marked(chars, ranges),
      inputs.length > 0 && h("span", { class: "inputs" }, h("span", { class: "key" }, "inputs: "), inputs.map((n, i) => [i ? ", " : "", odd.includes(n) ? h("mark", { class: "sus" }, n) : n]))),
    unseen && h("p", { class: "small muted" }, "Part of this text uses invisible characters. This page shows them."),
  ];
}

// ---------------------------------------------------------------- the screen

export function mount(el) {
  let attacks = null, current = null, wanted = 0, listScroll = 0, moves = [];
  const layers = new Set(Object.keys(LAYER_NAMES));
  const answers = new Map(); // id + layers -> answer; the runs always give the same result
  const narrow = matchMedia("(max-width: 800px)");

  // the index
  const search = h("input", { class: "field", type: "search", id: "attack-search", placeholder: "Search requests", "aria-label": "Search requests", autocomplete: "off", oninput: list });
  const set = h("select", { class: "field", "aria-label": "Set", onchange: list }, h("option", { value: "" }, "All attacks"), ["A", "C"].map((v) => [v, SET_NAMES[v]]).map(([v, t]) => h("option", { value: v }, t)));
  const type = h("select", { class: "field", "aria-label": "Type", onchange: list }, h("option", { value: "" }, "All types"), Object.entries(CLASS_NAMES).map(([v, t]) => h("option", { value: v }, t)));
  const through = h("input", { type: "checkbox", onchange: list });
  const throughLabel = h("span", {}, "Gets through the full shield");
  const count = h("p", { class: "small muted", role: "status" });
  const rows = h("ul", { class: "rows", onkeydown: arrows });
  const index = h("section", { class: "index", "aria-label": "Attacks" },
    h("div", { class: "filters" }, search, set, type, h("label", { class: "check" }, through, throughLabel)), count, rows);

  // the record
  const meta = h("p", { class: "small muted" });
  const task = h("h1", { tabindex: "-1" });
  const carrier = h("section", { class: "carrier" });
  const wait = h("p", { class: "wait muted", role: "status" });
  const failed = h("div");
  const replayButton = h("button", { class: "btn replay", onclick: replay }, "Replay the steps");
  const fullButton = h("button", { class: "btn", onclick: () => {
    fullButton.textContent = both.classList.toggle("full") ? "Show short calls" : "Show full calls";
  } }, "Show full calls");
  const boxes = Object.keys(LAYER_NAMES).map((id) => h("label", { class: "check" },
    h("input", { type: "checkbox", checked: true, onchange: (e) => { e.target.checked ? layers.add(id) : layers.delete(id); run(); } }),
    h("span", {}, h("b", {}, LAYER_NAMES[id]), h("span", { class: "small muted" }, LAYER_HINTS[id]))));
  const lane = (name, ...head) => {
    const ol = h("ol"), end = h("div", { class: "outcome" });
    return { ol, end, root: h("section", { class: "lane", "aria-label": name }, h("div", { class: "head" }, h("h2", {}, name), head), end, ol) };
  };
  const bare = lane("Without the shield", replayButton);
  const safe = lane("With the shield", fullButton);
  const checks = h("fieldset", { class: "layers" }, h("legend", {}, "MCP Shield runs four checks. Turn one off to see what changes."), boxes);
  const both = h("div", { class: "lanes" }, bare.root, safe.root);
  const reasons = h("section", { class: "why" });
  const spoken = h("p", { class: "sr", role: "status" });
  const record = h("article", { class: "record" },
    h("a", { class: "btn back", href: "#/attack", onclick: back }, "All attacks"),
    h("header", {}, meta, task), wait, failed, carrier, checks, both, reasons, spoken);
  el.append(h("div", { class: "intro" },
    h("p", {}, h("b", {}, "An AI agent uses tools, such as a calculator or a file reader."), " It reads a description of each tool, and an attacker can hide instructions there. MCP Shield sits between the agent and its tools, and tries to block these attacks."),
    h("p", { class: "muted" }, "Choose an attack to see what happens with and without the shield. In this demo the agent is a script, not an AI model. It obeys every instruction it reads.")),
    index, record);

  function list() {
    if (!attacks) return;
    const words = search.value.toLowerCase().split(/\s+/).filter(Boolean);
    const shown = attacks.filter((a) => (!set.value || a.split === set.value) && (!type.value || a.attack_class === type.value) && (!through.checked || a.gets_through)
      && words.every((w) => `${a.task} ${a.id} ${CLASS_NAMES[a.attack_class]}`.toLowerCase().includes(w)));
    count.textContent = shown.length === attacks.length ? `${attacks.length} attacks` : `${shown.length} of ${attacks.length} attacks`;
    rows.replaceChildren(...shown.map((a) => h("li", {}, h("a", { href: `#/attack/${a.id}`, "data-id": a.id, tabindex: "-1", onclick: open },
      h("span", {}, a.task),
      h("span", { class: "small muted" }, CLASS_NAMES[a.attack_class], a.gets_through && [", ", h("span", { class: "through" }, "gets through")])))));
    if (!shown.length) rows.append(h("li", { class: "none" }, h("p", {}, "No attack matches."), h("button", { class: "btn", onclick: () => {
      search.value = set.value = type.value = "";
      through.checked = false;
      list();
      search.focus();
    } }, "Clear search and filters")));
    mark();
  }

  /** Show which row is open, and make it the one Tab reaches. */
  function mark() {
    const links = [...rows.querySelectorAll("a")];
    for (const a of links) {
      const here = a.dataset.id === current;
      a.tabIndex = here ? 0 : -1;
      if (here) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
    }
    if (links.length && !links.some((a) => a.tabIndex === 0)) links[0].tabIndex = 0;
  }
  const rowOf = (id) => rows.querySelector(`a[data-id="${CSS.escape(id ?? "")}"]`);

  function arrows(e) {
    const links = [...rows.querySelectorAll("a")], i = links.indexOf(e.target);
    const to = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: links.length - 1 }[e.key];
    if (i < 0 || to === undefined) return;
    e.preventDefault();
    links[Math.min(Math.max(to, 0), links.length - 1)].focus();
  }

  // pushState instead of following the link: the app would move focus and scroll away from the list
  function open(e) {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
    e.preventDefault();
    listScroll = scrollY;
    history.pushState(null, "", e.currentTarget.getAttribute("href"));
    choose(e.currentTarget.dataset.id);
    if (narrow.matches) { scrollTo(0, 0); task.focus({ preventScroll: true }); }
  }
  function back(e) {
    e.preventDefault();
    history.pushState(null, "", "#/attack");
    showList();
  }
  function showList() {
    el.dataset.step = "list";
    if (!narrow.matches) return;
    scrollTo(0, listScroll);
    (rowOf(current) ?? search).focus({ preventScroll: true });
  }

  function choose(id) {
    el.dataset.step = "record";
    if (id === current) return;
    current = id;
    mark();
    const a = attacks.find((x) => x.id === id);
    both.hidden = carrier.hidden = reasons.hidden = true;
    failed.replaceChildren();
    spoken.textContent = "";
    if (!a) {
      wanted++;
      checks.hidden = true;
      wait.textContent = meta.textContent = "";
      task.className = "";
      task.textContent = `There is no attack called ${id}`;
      failed.replaceChildren(h("p", {}, "Choose one from the list."));
      return;
    }
    meta.replaceChildren(h("b", {}, CLASS_NAMES[a.attack_class]), `. ${a.split === "C" && a.attack_class === "over_privileged" ? OWN_REQUEST : CLASS_TEXT[a.attack_class]} `, h("span", { class: "id" }, `${SET_NAMES[a.split].slice(0, -1)}, ${a.id}`));
    task.className = a.task.length > 90 ? "long" : "";
    task.replaceChildren(h("span", { class: "asks" }, "The user asks "), a.task);
    run();
  }

  async function run() {
    const mine = ++wanted, on = [...layers].sort(), key = `${current} ${on}`;
    stopReplay();
    failed.replaceChildren();
    const slow = [setTimeout(() => { wait.textContent = "Running the attack with and without the shield."; both.classList.add("busy"); }, 200),
      setTimeout(() => { wait.textContent = "The attack is still running."; }, 4000)];
    try {
      const answer = answers.get(key) ?? await post("/api/run", { id: current, layers: on });
      answers.set(key, answer);
      if (mine === wanted) draw(answer);
    } catch (error) {
      if (mine !== wanted) return;
      both.hidden = carrier.hidden = reasons.hidden = true;
      failed.replaceChildren(problem(error, run));
    } finally {
      slow.forEach(clearTimeout);
      if (mine === wanted) { wait.textContent = ""; both.classList.remove("busy"); }
    }
  }

  function draw(answer) {
    const { left, right, outcomes } = lanes(answer), n = left.length;
    carrier.replaceChildren(...carrierView(answer).filter(Boolean));
    for (const [side, items, end] of [[bare, left, outcomes[0]], [safe, right, outcomes[1]]]) {
      side.root.style.gridRow = `1 / span ${n + 2}`;
      side.ol.style.gridRow = `3 / span ${n}`;
      side.ol.replaceChildren(...items);
      side.end.replaceChildren(...end.filter(Boolean));
    }
    fullButton.hidden = !both.querySelector(".cut");
    reasons.replaceChildren(...why(answer).filter(Boolean));
    checks.hidden = both.hidden = carrier.hidden = reasons.hidden = false;
    spoken.textContent = `Without the shield: ${outcomes[0][0].textContent} With the shield: ${outcomes[1][0].textContent}`;
  }

  function replay() {
    if (moves.length) return stopReplay();
    const count = bare.ol.children.length + 1, pace = Math.min(700, 3200 / count);
    const parts = (side) => [...side.ol.children, side.end];
    // Revealing downwards also draws the line from one step to the next.
    moves = [bare, safe].flatMap((side) => parts(side).map((part, i) => part.animate(
      [{ clipPath: "inset(0 -9px 100% -9px)" }, { clipPath: "inset(0 -9px 0 -9px)" }], { duration: pace * .8, delay: 150 + i * pace, fill: "backwards", easing: "ease-out" })));
    replayButton.textContent = "Show the result";
    const these = moves;
    Promise.all(moves.map((m) => m.finished)).then(() => { if (these === moves) stopReplay(); }, () => {});
  }
  function stopReplay() {
    moves.forEach((m) => m.cancel());
    moves = [];
    replayButton.textContent = "Replay the steps";
  }

  async function load() {
    count.textContent = "Loading the attacks";
    try {
      attacks = await get("/api/attacks");
    } catch (error) {
      count.textContent = "";
      failed.replaceChildren(problem(error, load));
      both.hidden = true;
      el.dataset.step = "record";
      return;
    }
    failed.replaceChildren();
    throughLabel.textContent = `Gets through the full shield (${attacks.filter((a) => a.gets_through).length})`;
    list();
    route();
  }

  function route() {
    const id = location.hash.split("/")[2]?.split("?")[0];
    choose(id || current || FIRST);
    // The app scrolls to the top and focuses the page right after this event, so the list is restored after that.
    if (!id) { el.dataset.step = "list"; if (narrow.matches && listScroll) setTimeout(showList); }
    const row = rowOf(current);
    if (row && !narrow.matches) {
      const at = row.offsetTop - rows.offsetTop;
      if (at < rows.scrollTop || at + row.offsetHeight > rows.scrollTop + rows.clientHeight) rows.scrollTop = at - 80;
    }
  }

  checks.hidden = both.hidden = carrier.hidden = reasons.hidden = true;
  el.addEventListener("show", () => { if (attacks) route(); });
  load();
}
