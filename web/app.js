import { problem } from "./lib.js";

const TITLES = { attack: "Run an attack", scan: "Test a description", results: "Results", log: "Log" };
const main = document.getElementById("main");
const mounted = {}; // name -> element; views stay alive, so choices and scroll survive switching
const failed = main.appendChild(document.createElement("div"));
let latest = 0, failures = 0;

async function show() {
  const name = location.hash.split("/")[1]?.split("?")[0];
  const view = TITLES[name] ? name : "attack";
  document.title = `${TITLES[view]} | MCP Shield`;
  for (const a of document.querySelectorAll(".top nav a")) {
    if (a.getAttribute("href") === `#/${view}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const mine = ++latest;
  if (!mounted[view]) {
    const el = document.createElement("div");
    el.className = `view-${view}`;
    try {
      // A failed import is remembered by the browser, so a second try needs a new address.
      const { mount } = await import(`./views/${view}.js${failures ? `?${failures}` : ""}`);
      if (!mounted[view]) { // it can be opened twice while it loads
        mount(el);
        mounted[view] = el;
        main.append(el);
      }
    } catch {
      failures++;
      if (mine !== latest) return;
      for (const other of Object.values(mounted)) other.hidden = true;
      failed.replaceChildren(problem(new TypeError(), show));
      return;
    }
  }
  if (mine !== latest) { mounted[view].hidden = true; return; } // the visitor has moved on
  failed.replaceChildren();
  for (const [n, el] of Object.entries(mounted)) el.hidden = n !== view;
  mounted[view].dispatchEvent(new Event("show"));
}

window.addEventListener("hashchange", () => { show(); window.scrollTo(0, 0); main.focus({ preventScroll: true }); });
show();
