"""streamlit run dashboard.py -- --log PATH --results results/

Everything read from the log is attacker-controlled: it only goes into st.dataframe,
st.text and st.code, never into anything that renders markdown or HTML.
"""
import argparse
import json
from pathlib import Path

import pandas as pd
import streamlit as st

from mcp_shield import audit


def findings_of(record: dict) -> list[dict]:
    found = record.get("findings")
    return [f for f in found if isinstance(f, dict)] if isinstance(found, list) else []


def row(i: int, r: dict) -> dict:
    return {
        "#": i,
        **{k: str(r.get(k, "")) for k in ("ts", "event", "action", "server", "tool")},
        "rules": ", ".join(str(f.get("rule", "")) for f in findings_of(r)),
    }


def log_page(path: Path) -> None:
    st.header("Audit log")
    st.text(f"Log file: {path}")
    if not path.is_file():
        st.info("No log file yet. Run the proxy, or pass another file with --log.")
        return
    try:
        # ponytail: whole log loaded on every rerun; tail it if logs reach hundreds of MB
        records = list(audit.read(path))
    except OSError as e:
        st.error("Could not read the log file.")
        st.text(str(e))
        return
    if not records:
        st.info("The log is empty. Events appear here once an agent uses the proxy.")
        return

    blocked = [r for r in records if r.get("action") == "block"]
    tools = {(str(r.get("server")), str(r.get("tool"))) for r in blocked if r.get("event") == "list"}
    a, b, c = st.columns(3)
    a.metric("Blocked tools", len(tools))
    b.metric("Blocked calls", sum(r.get("event") == "call" for r in blocked))
    c.metric("Blocked results", sum(r.get("event") == "result" for r in blocked))

    table = pd.DataFrame([row(i, r) for i, r in enumerate(records)])
    a, b, c = st.columns(3)
    events = a.multiselect("Event", sorted(set(table["event"])))
    actions = b.multiselect("Action", sorted(set(table["action"]) - {""}))
    search = c.text_input("Search (tool, server, rule)")
    if events:
        table = table[table["event"].isin(events)]
    if actions:
        table = table[table["action"].isin(actions)]
    if search:
        text = table["server"] + " " + table["tool"] + " " + table["rules"]
        table = table[text.str.contains(search, case=False, regex=False)]
    if table.empty:
        st.info("No events match these filters.")
        return
    st.dataframe(table, hide_index=True)

    st.subheader("Event detail")
    ids = table["#"].tolist()
    # Start on the newest event that has findings, which is usually what needs looking at.
    default = next((n for n in reversed(range(len(ids))) if findings_of(records[ids[n]])), len(ids) - 1)
    record = records[st.selectbox("Event number", ids, index=default)]
    if not findings_of(record):
        st.text("No findings for this event.")
    for f in findings_of(record):
        st.text(f"[{f.get('severity')}] {f.get('layer')} {f.get('rule')}: {f.get('message')}")
        if f.get("evidence"):
            is_diff = f.get("rule") == "definition-changed"
            st.code(str(f["evidence"]), language="diff" if is_diff else None, wrap_lines=True)
    st.text("Full record")
    st.code(json.dumps(record, indent=2), language="json", wrap_lines=True)


def results_page(folder: Path) -> None:
    st.header("Evaluation results")
    st.text(f"Results folder: {folder}")
    csvs = sorted(folder.glob("*.csv"), key=lambda p: (p.name != "summary.csv", p.name))
    plots = sorted(folder.rglob("*.png"))
    if not csvs and not plots:
        st.info("No results yet. Run the evaluation harness, or pass another folder with --results.")
        return
    for path in csvs:
        st.text(path.name)
        try:
            st.dataframe(pd.read_csv(path), hide_index=True)
        except (OSError, ValueError) as e:
            st.warning("Could not read this CSV.")
            st.text(str(e))
    for path in plots:
        st.text(path.name)
        try:
            st.image(str(path))
        except Exception as e:  # a half-written plot must not take the page down
            st.warning("Could not show this image.")
            st.text(str(e))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", default=".shield/audit.jsonl")
    parser.add_argument("--results", default="results")
    args, _ = parser.parse_known_args()

    st.set_page_config(page_title="MCP Shield", layout="wide")
    page = st.sidebar.radio("Page", ["Audit log", "Evaluation results"])
    if page == "Audit log":
        log_page(Path(args.log))
    else:
        results_page(Path(args.results))


main()
