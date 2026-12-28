import stat
import sys
from datetime import datetime
from pathlib import Path

import pytest

from mcp_shield import audit
from mcp_shield.types import Finding

DASHBOARD = str(Path(__file__).parent.parent / "dashboard.py")
EVIL = "<script>alert(1)</script> **bold** ![x](http://evil.test/p)\n```\nbreak"


def test_one_safe_line_per_record(tmp_path):
    path = tmp_path / "a" / "audit.jsonl"
    log = audit.AuditLog(path)
    cycle = []
    cycle.append(cycle)
    log.log(
        "call", tool="calc.add", text="x\ny\r\u2028z" + "A" * 2000, ts="forged",
        findings=[Finding("L2", "r", "high", "m", "e" * 9000)],
        args={1: b"\x00", "nan": float("nan"), "s": {"\ud800"}, "o": object(), "c": cycle},
    )
    log.log("session")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert len(path.read_bytes().splitlines()) == 2
    first, second = audit.read(path)
    assert datetime.fromisoformat(first["ts"]).utcoffset().total_seconds() == 0
    assert first["text"].startswith("x\ny") and len(first["text"]) < 600
    assert first["findings"][0]["rule"] == "r" and 4000 <= len(first["findings"][0]["evidence"]) < 4100
    assert first["args"]["nan"] == "nan" and second["event"] == "session"


def test_torn_line_is_skipped_and_does_not_eat_the_next_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit.AuditLog(path).log("session")
    with path.open("a") as f:
        f.write('{"event": "ca')
    assert [r["event"] for r in audit.read(path)] == ["session"]
    audit.AuditLog(path).log("call")
    assert [r["event"] for r in audit.read(path)] == ["session", "call"]


def run_dashboard(monkeypatch, log, results):
    testing = pytest.importorskip("streamlit.testing.v1")
    monkeypatch.setattr(sys, "argv", ["dashboard.py", "--log", str(log), "--results", str(results)])
    return testing.AppTest.from_file(DASHBOARD, default_timeout=60).run()


def test_dashboard_with_log_and_results(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    log = audit.AuditLog(path)
    diff = Finding("L1", "definition-changed", "high", EVIL, "--- approved\n+++ current\n-a\n+" + EVIL)
    log.log("session")
    log.log("list", server="calc", tool="add", action="block", findings=[diff])
    log.log("list", server="calc", tool="add", action="block", findings=[diff])
    log.log("call", tool=EVIL, args={"a": EVIL}, action="block", findings=[])
    log.log("result", tool="web.fetch", action="allow", findings=None, text=EVIL)
    (tmp_path / "summary.csv").write_text("config,asr\nfull,0.1\n")
    (tmp_path / "empty.csv").write_text("")
    (tmp_path / "bad.png").write_bytes(b"nope")

    at = run_dashboard(monkeypatch, path, tmp_path)
    assert not at.exception
    assert [m.value for m in at.metric] == ["1", "1", "0"]
    at.selectbox[0].set_value(1).run()
    assert not at.exception
    assert any("+<script>" in c.value for c in at.code)
    assert not any("<script>" in m.value for m in at.markdown)
    at.multiselect[0].set_value(["call"]).run()
    assert not at.exception and len(at.dataframe[0].value) == 1
    at.sidebar.radio[0].set_value("Evaluation results").run()
    assert not at.exception and len(at.dataframe) == 1


def test_dashboard_empty_states(tmp_path, monkeypatch):
    at = run_dashboard(monkeypatch, tmp_path / "none.jsonl", tmp_path)
    assert not at.exception and at.info
    at.sidebar.radio[0].set_value("Evaluation results").run()
    assert not at.exception and at.info
