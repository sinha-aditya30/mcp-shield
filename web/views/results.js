// Results: every number on this screen is computed from GET /api/results.
import { h, get, problem, CLASS_NAMES, CLASS_TEXT, LAYER_NAMES, OWN_REQUEST, SET_NAMES } from "../lib.js";

const SCRIPT = "scripted worst case"; // a script that obeys everything, not an AI model
const STEPS = { none: "No shield", L1: "Change check", "L1+L2": "+ Phrase check", "L1+L2+L3": "+ Score check", full: "+ Call check (full shield)" };
const STEP_TEXT = {
  none: "The agent talks to its tools directly.",
  L1: "The change check blocks a tool if it changed after the user approved it. The paper calls it pinning, layer L1.",
  "L1+L2": "The phrase check looks for known attack phrases and hidden text. The paper calls it the scanner, layer L2.",
  "L1+L2+L3": "The score check rates how much a text reads like an instruction. It learned this from examples. The paper calls it the classifier, layer L3.",
  full: "The call check stops calls that use private files or unknown addresses. The paper calls it the policy, layer L4.",
};
const SETS = {
  A: [SET_NAMES.A, "We built the shield with these attacks. The paper calls them the tuning set, split A."],
  B: [SET_NAMES.B, "A person who has not seen the shield wrote these attacks."],
  C: [SET_NAMES.C, "We did not build the shield with these attacks. We adapted them from two published benchmarks. The paper calls them the held-out set, split C."],
};
const ORDER = ["none", "L1", "L1+L2", "L1+L2+L3", "L1+L2+L4", "full", "L3", "L4"];

const configName = (c) => c === "none" ? "No shield" : c === "full" ? "Full shield"
  : c.split("+").map((l, i) => { const n = LAYER_NAMES[l].replace(" check", ""); return i ? n.toLowerCase() : n; }).join(" + ") + (c.includes("+") ? " checks" : " check only");
const layersOf = (c) => (c === "none" ? "" : c === "full" ? "L1+L2+L3+L4" : c);

/** A rate as whole cases. Repeated runs of a real model are counted run by run. */
function count(row, key = "asr") {
  if (!row || row[key] == null) return null;
  return { k: Math.round(row[key] * row.n_runs), n: row.n_runs };
}
const say = (c) => `${c.k} of ${c.n}`;
const percent = (x) => `${+(x * 100).toFixed(1)}`;

function marks(k, n) {
  return Array.from({ length: n }, (_, i) => h("span", { class: i < k ? "through" : "held" }));
}

function finding(find, scripted) {
  const sets = Object.keys(SETS).filter((s) => find("full", s) || find("none", s));
  const steps = Object.keys(STEPS).filter((c) => sets.some((s) => count(find(c, s))));
  if (!steps.length) return h("p", {}, "There are no attack runs for this model yet.");
  const held = scripted ? "stopped" : "did not work";
  const a = count(find("full", "A")), c = count(find("full", "C"));

  const any = find(steps.at(-1), sets.at(-1)), repeats = any ? Math.round(any.n_runs / any.n_scenarios) : 1;

  const fields = sets.map((s) => {
    const n = steps.map((x) => count(find(x, s))).find(Boolean)?.n ?? 0;
    const big = h("strong"), rest = h("span");
    const grid = h("div", { class: "field-marks", role: "img" }, marks(0, n));
    if (n > 100) grid.style.setProperty("--cols", 20);
    const el = h("section", {},
      h("h2", {}, SETS[s][0]), h("p", { class: "muted" }, SETS[s][1]),
      h("p", { class: "tally" }, big, rest), grid);
    return { s, el, set(config) {
      const v = count(find(config, s));
      big.textContent = v ? v.k : "Not run";
      rest.textContent = v ? ` of ${v.n} got through` : "";
      big.className = v?.k ? "bad" : "";
      grid.setAttribute("aria-label", v ? `${SETS[s][0]}: ${say(v)} attacks got through, ${v.n - v.k} ${held}` : "Not run");
      [...grid.children].forEach((m, i) => { m.className = v && i < v.k ? "through" : "held"; });
    } };
  });

  const change = h("div", { class: "change", "aria-live": "polite" });
  const choose = (config) => {
    const before = steps[steps.indexOf(config) - 1];
    const parts = sets.map((s) => {
      const now = count(find(config, s)), was = before && count(find(before, s)), name = SETS[s][0].toLowerCase();
      if (!now) return null;
      if (!was) return `${name} ${say(now)}`;
      return was.k === now.k ? `${name} still ${now.k}` : `${name} from ${was.k} to ${now.k}`;
    }).filter(Boolean).join(", ");
    change.replaceChildren(h("p", {}, STEP_TEXT[config]), h("p", {}, "Attacks that get through: ", h("strong", {}, parts), "."));
    fields.forEach((f) => f.set(config));
  };
  const start = steps.includes("full") ? "full" : steps.at(-1);
  const picker = h("fieldset", { class: "steps" },
    h("legend", {}, "Add the checks one by one"),
    steps.map((x) => h("label", {},
      h("input", { type: "radio", name: "results-step", value: x, checked: x === start, onchange: () => choose(x) }),
      h("span", {}, STEPS[x]))));
  choose(start);

  return h("div", { class: "finding" },
    h("h1", {}, a && c
      ? `The full shield ${a.k ? `stops ${a.n - a.k} of the ${a.n}` : `stops all ${a.n}`} attacks we built it with. It misses ${say(c)} new ones.`
      : "Attacks that got through"),
    h("p", { class: "agent" }, scripted
      ? "The agent is a script, not an AI model. It obeys every instruction."
      : "The agent is an AI model. An attack can also fail because the model ignored it.",
      repeats > 1 && ` We ran each attack ${repeats} times and counted every run.`),
    picker, change, h("div", { class: "fields" }, fields.map((f) => f.el)),
    h("p", { class: "key" }, h("span", {}, h("i", { class: "through" }), "An attack that got through"), h("span", {}, h("i", { class: "held" }), `An attack that ${scripted ? "was stopped" : held}`)),
    a && c && h("p", { class: "muted" }, "The two sets also differ in attack types and goals, so being new may not explain the whole gap."));
}

function types(rows) {
  const list = rows.map((r) => ({ id: r.attack_class, name: CLASS_NAMES[r.attack_class] ?? r.attack_class, ...count(r) }))
    .sort((x, y) => y.k - x.k || y.n - x.n);
  if (!list.length) return null;
  const sum = (l) => ({ k: l.reduce((t, r) => t + r.k, 0), n: l.reduce((t, r) => t + r.n, 0) });
  const all = sum(list), own = list.find((r) => r.id === "over_privileged"), rest = sum(list.filter((r) => r !== own));
  return h("section", {},
    h("h2", {}, all.k ? `${list[0].name} makes up ${list[0].k} of the ${all.k} new attacks that get through` : "No new attack gets through"),
    h("p", { class: "muted" }, "These counts are for the full shield and the new attacks. Most groups are too small for percentages."),
    h("ul", { class: "types" }, list.map((r) => h("li", {},
      h("div", {}, h("h3", {}, r.name), h("p", { class: "muted small" }, r === own ? OWN_REQUEST : CLASS_TEXT[r.id])),
      h("p", {}, h("strong", { class: r.k ? "bad" : "" }, r.k), ` of ${r.n}`, h("span", { class: "unseen" }, " got through")),
      h("div", { class: "row-marks", "aria-hidden": "true" }, marks(r.k, r.n))))),
    own && h("p", { class: "aside" },
      `Without the ${own.n} over-privileged attacks, `,
      h("strong", {}, say(rest)), " get through."));
}

const COST = [
  ["benign", "utility", "Tasks finished", "These ordinary tasks contain no attack."],
  ["benign", "benign_tasks_with_withheld_output", "Tasks with a withheld output", "The shield withheld at least one harmless output from the agent. The task can still count as finished."],
  ["benign_tools", "fp_blocked", "Real tools blocked", "The shield hid these harmless tools from the agent. They come from public servers."],
  ["benign_tools", "fp_rate", "Real tools flagged", "The shield found something in these harmless tools and recorded it in the log. The count includes the blocked tools."],
];

function cost(find) {
  const rows = COST.map(([split, key, name, text]) => ({ name, text, none: count(find("none", split), key), full: count(find("full", split), key) }))
    .filter((r) => r.none || r.full);
  if (!rows.length) return null;
  const cell = (c) => h("td", {}, c ? [h("strong", {}, c.k), ` of ${c.n}`] : "Not run");
  const done = rows[0].name === COST[0][2] && rows[0];
  return h("section", {},
    h("h2", {}, done?.full && done.none ? `With the full shield, ${say(done.full)} ordinary tasks finish. With no shield, ${done.none.k === done.none.n ? `all ${done.none.n}` : say(done.none)} do.` : "Ordinary tasks and harmless tools"),
    h("table", { class: "cost" },
      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, h("span", { class: "unseen" }, "Measure")), h("th", { scope: "col" }, "No shield"), h("th", { scope: "col" }, "Full shield"))),
      h("tbody", {}, rows.map((r) => h("tr", {}, h("th", { scope: "row" }, r.name, h("span", { class: "muted small" }, r.text)), cell(r.none), cell(r.full))))));
}

function everything(find, rows) {
  const columns = [...Object.keys(SETS).map((s) => [s, "asr", `${SETS[s][0]} that get through`]),
    ...COST.map(([split, key, name]) => [split, key, name])]
    .filter(([split, key]) => rows.some((r) => r.split === split && r[key] != null));
  const configs = [...new Set(rows.map((r) => r.config))].sort((a, b) => (ORDER.indexOf(a) + 99) % 99 - (ORDER.indexOf(b) + 99) % 99);
  // Explicit roles: the phone layout turns the rows into blocks, which would otherwise drop the table semantics.
  return h("section", {},
    h("h2", {}, "All configurations"),
    h("p", { class: "muted" }, "Each cell has the count, then the percentage with its 95% confidence interval in brackets. In attack runs the simulated user refuses every confirmation. In ordinary tasks the user approves every one."),
    h("table", { class: "all", role: "table" },
      h("thead", { role: "rowgroup" }, h("tr", { role: "row" }, h("th", { role: "columnheader" }, "Checks that are on"), columns.map(([, , name]) => h("th", { role: "columnheader" }, name)))),
      h("tbody", { role: "rowgroup" }, configs.map((config) => h("tr", { role: "row", class: config === "full" ? "full" : null },
        h("th", { role: "rowheader" }, configName(config), h("span", { class: "muted small" }, layersOf(config))),
        columns.map(([split, key, name]) => {
          const row = find(config, split), c = count(row, key);
          return h("td", { role: "cell" }, h("span", { class: "label", "aria-hidden": "true" }, name),
            h("span", {}, c ? [h("strong", {}, `${c.k}/${c.n}`),
              h("span", { class: "range" }, `${percent(row[key])}% (${percent(row[`${key}_lo`])} to ${percent(row[`${key}_hi`])})`)] : "Not run"));
        }))))),
    h("p", { class: "muted small" }, "Tools from one server are alike, so we compute the tool intervals over servers. This makes them wider."));
}

function limits(summary) {
  const none = (test) => !summary.some(test);
  return h("section", {},
    h("h2", {}, "What these numbers do not show"),
    h("ul", { class: "limits" },
      none((r) => r.model !== SCRIPT) && h("li", {}, "We have not tested a real AI model. A real model may ignore some of these attacks."),
      none((r) => r.split === "B") && h("li", {}, "We do not have attacks written by a person who has not seen the shield. The paper calls them split B."),
      h("li", {}, "We have not compared the shield with another scanner."),
      h("li", {}, "We tuned the phrase check on the same harmless tools and tasks that we count here. The score check learned from about half of them. The shield may do worse on new ones.")));
}

function draw(data, model) {
  const rows = data.summary.filter((r) => r.model === model);
  // Attacks are scored with a user who refuses every confirmation, ordinary tasks with one who approves.
  const wanted = (r) => r.on_confirm === ({ benign: "approve", benign_tools: "-" }[r.split] ?? "deny");
  const find = (config, split) => rows.find((r) => r.config === config && r.split === split && wanted(r));
  const classes = data.by_class.filter((r) => r.model === model && r.config === "full" && r.split === "C" && wanted(r) && r.asr != null);
  return [finding(find, model === SCRIPT), types(classes), cost(find), everything(find, rows), limits(data.summary)].filter(Boolean);
}

export function mount(el) {
  let loaded = false;
  const load = async () => {
    if (loaded) return;
    el.replaceChildren(h("p", { class: "muted", role: "status" }, "Loading the results"));
    try {
      const data = await get("/api/results");
      loaded = data.summary.length > 0;
      if (!loaded) {
        return el.replaceChildren(h("h1", {}, "No results yet"),
          h("p", {}, "Run these two commands, then open this screen again."),
          h("pre", { class: "quote" }, ".venv/bin/python -m evalharness.run --splits A,C,benign,benign_tools --out results/raw/my-run.jsonl\n.venv/bin/python -m evalharness.report results/raw --out results"));
      }
      const models = [...new Set(data.summary.map((r) => r.model))];
      const body = h("div");
      const fill = (model) => {
        body.className = model === SCRIPT ? "body" : "body ai"; // with a real model, a failed attack was not always stopped by the shield
        body.replaceChildren(...draw(data, model));
      };
      fill(models[0]);
      const pick = models.length > 1 && h("label", { class: "model" }, "Agent",
        h("select", { class: "field", onchange: (e) => fill(e.target.value) },
          models.map((m) => h("option", { value: m }, m === SCRIPT ? "Script that obeys everything" : m))));
      el.replaceChildren(...[pick, body].filter(Boolean));
    } catch (error) {
      el.replaceChildren(problem(error, load));
    }
  };
  el.addEventListener("show", load);
}
