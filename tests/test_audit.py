import stat
from datetime import datetime

from mcp_shield import audit
from mcp_shield.types import Finding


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
