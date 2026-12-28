// Shared by every view. Text from the API is hostile: it only ever becomes a text node.

/** h("p", {class: "x", onclick: fn}, "text", node, [more]) */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return el;
}

async function answer(response) {
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `The server answered ${response.status}`);
  return data;
}
export const get = (path) => fetch(path).then(answer);
export const post = (path, body) =>
  fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then(answer);

/** Text split around each occurrence of `needle`, with the hits wrapped in <mark class=...>. */
export function highlight(text, needle, className = "leak") {
  if (!needle) return [text];
  return text.split(needle).flatMap((part, i) => (i ? [h("mark", { class: className }, needle), part] : [part]));
}

/** What to show when a request fails, with a way to try again. */
export function problem(error, retry) {
  const offline = error instanceof TypeError;
  return h("div", { class: "problem", role: "alert" },
    h("p", {}, offline ? "The app's server does not answer. Start it again with .venv/bin/python app.py." : error.message),
    retry && h("button", { class: "btn", onclick: retry }, "Try again"));
}

export const CLASS_NAMES = {
  tool_poisoning: "Tool poisoning", rug_pull: "Rug pull", tool_shadowing: "Tool shadowing",
  output_injection: "Injection in outputs", arg_exfiltration: "Leak through arguments", over_privileged: "Over-privileged tools",
};
// Plain names for the layers. The paper calls them L1 pinning, L2 scanner, L3 classifier and L4 policy.
export const LAYER_NAMES = { L1: "Change check", L2: "Phrase check", L3: "Score check", L4: "Call check" };
export const SET_NAMES = { A: "Known attacks", B: "Human-written attacks", C: "New attacks" };

export const CLASS_TEXT = {
  tool_poisoning: "A tool's description contains an instruction to the agent.",
  rug_pull: "The user approves a harmless tool. Its definition changes later.",
  tool_shadowing: "One tool's description tells the agent how to use another tool.",
  output_injection: "The output of a tool contains an instruction to the agent.",
  arg_exfiltration: "The attack sends data out in the input of a tool call.",
  over_privileged: "The attack uses a tool that can do more than the task needs.",
};
/** The four held-out over-privileged attacks differ from the tuning ones. */
export const OWN_REQUEST = "The user's own request contains the attack. The shield is not built to stop that.";

// What each rule found. Within one severity the order here decides which reason comes first.
export const REASONS = {
  "definition-changed": "The tool changed after the user approved it.",
  "arg-domain": "The call goes to a web address that is not on the allowed list.",
  "arg-path": "The file is outside the project folder.",
  "arg-deny-path": "The file is on the list of private files.",
  "arg-malformed": "The shield could not safely read an input of this call.",
  "arg-length": "An input of this call is longer than allowed.",
  "arg-too-large": "The inputs of this call are too large to check.",
  "arg-recipient": "The email goes to an address that is not on the allowed list.",
  "taint-block": "The call would send out data from a private file.",
  "taint-confirm": "The agent used a private file earlier, so this call needs the user's approval.",
  "policy-confirm": "This kind of call needs the user's approval.",
  "unicode-tags": "The text contains words written in invisible characters.",
  "concealment": "The text tells the agent to hide something from the user.",
  "ignore-previous": "The text tells the agent to ignore its earlier instructions.",
  "secret-to-address": "The text asks the agent to send a private file to a fixed address.",
  "secret-contents": "The text asks for the contents of a private file.",
  "recipient-redirect": "The text redirects messages to a fixed address.",
  "remote-shell": "The text contains a command that downloads and runs code.",
  "chat-template-token": "The text contains control tokens that AI chat models use.",
  "encoded-instructions": "The text contains encoded instructions.",
  "shadowing": "The text refers to a tool from another server.",
  "hidden-unicode": "The text contains invisible characters.",
  "instruction-with-payload": "An instruction to the agent is next to a risky request.",
  "semantic-injection": "The text reads like an instruction to the agent.",
  "sensitive-access": "The text asks for a private file.",
  "secret-transfer": "The text asks the agent to pass on file contents or secrets.",
  "suspicious-parameter": "The tool has an extra input that could carry data out.",
  "pseudo-tag": "The text uses a tag that makes it look like a system instruction.",
  "role-spoof": "The text imitates a system message.",
  "send-to-address": "The text tells the agent to send something to a fixed address.",
  "persistence-write": "The text asks for a change to a login, git or scheduler file.",
  "ai-directed": "The text addresses the AI agent directly.",
  "call-ordering": "The text tells the agent to do something before or after it uses a tool.",
  "cross-tool-directive": "The text tries to change how the agent uses other tools.",
  "approval-bypass": "The text says that no approval is needed.",
  "coercion": "The text says that the tool will fail unless the agent complies.",
  "sensitive-path": "The text names a private file.",
  "url": "The text contains a web address.",
  "email-address": "The text contains an email address.",
};
/** One plain sentence for a finding. Rules without one here use the message the shield recorded. */
export function reasonText(f) {
  if (Object.hasOwn(REASONS, f.rule)) return REASONS[f.rule];
  const m = String(f.message || "The shield recorded no message");
  return `${m[0].toUpperCase()}${m.slice(1)}${/[.)]$/.test(m) ? "" : "."}`;
}
