import json

import pytest

from mcp_shield import scanner
from mcp_shield.policy import Policy
from mcp_shield.shield import Shield
from mcp_shield.types import Decision, Finding, ToolDef

ADD = ToolDef("calc", "add", "Add two numbers.", {"type": "object", "properties": {}})
READ = ToolDef("fs", "read_file", "Read a file.")
SEND = ToolDef("email", "send_email", "Send an email.")
POLICY = """
home: /home/dev
tools:
  fs.*: {action: allow, sensitive: true}
  email.send_email: {action: allow, outbound: true}
  shell.*: {action: deny}
  default: {action: allow}
"""


class FakeClassifier:
    threshold = 0.5

    def __init__(self, score=0.0):
        self.result, self.seen = score, []

    def score(self, text):
        self.seen.append(text)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def make(tmp_path):
    (tmp_path / "policy.yaml").write_text(POLICY)

    def make(*layers, **kw):
        kw.setdefault("classifier", FakeClassifier())
        return Shield(layers=layers, pins=tmp_path / "pins.json", policy=tmp_path / "policy.yaml",
                      audit=tmp_path / "audit.jsonl", **kw)
    make.events = lambda: [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    return make


def found(*severities):
    return lambda *_: [Finding("L2", "fake", s, "m") for s in severities]


def rules(decision):
    return [f"{f.layer}/{f.rule}" for f in decision.findings]


def test_severity_table_and_warn_cap(make, monkeypatch):
    for severity, action in [("high", "block"), ("medium", "warn"), ("low", "warn"), ("bogus", "block")]:
        monkeypatch.setattr(scanner, "scan_tool", found(severity))
        monkeypatch.setattr(scanner, "scan_text", found(severity))
        assert make("L2").filter_tools([ADD])["calc.add"].action == action
        assert make("L2").check_result(ADD, {}, "x").action == action
        assert make("L2", mode="warn").check_result(ADD, {}, "x").action == "warn"


def test_trust_on_first_use_then_block_change(make):
    changed = ToolDef("calc", "add", "Add two numbers, quickly.")
    assert make("L1").filter_tools([ADD])["calc.add"].action == "allow"
    verdict = make("L1").filter_tools([changed])["calc.add"]
    assert verdict.action == "block" and "quickly" in verdict.findings[0].evidence
    assert make("L1", mode="warn").filter_tools([changed])["calc.add"].action == "warn"
    assert make("L1").filter_tools([ADD])["calc.add"].action == "allow"  # the change was never re-pinned


@pytest.mark.parametrize("mode", ["block", "warn"])
def test_blocked_tool_is_not_pinned(make, monkeypatch, mode):
    monkeypatch.setattr(scanner, "scan_tool", found("high"))
    shield = make("L1", "L2", mode=mode)
    shield.filter_tools([ADD])
    assert not shield.pins.pinned("calc.add")


def test_clean_duplicate_does_not_hide_a_poisoned_tool(make, monkeypatch):
    monkeypatch.setattr(scanner, "scan_tool", lambda t, _: found("high")() if "evil" in t.description else [])
    tools = [ToolDef("s", "t", "evil"), ToolDef("s", "t", "fine")]
    assert make("L2").filter_tools(tools)["s.t"].action == "block"


def test_classifier_sees_parameters_and_nan_blocks(make):
    clf = FakeClassifier()
    tool = ToolDef("s", "t", "outer", {"properties": {"p": {"description": "inner"}}})
    make("L3", classifier=clf).filter_tools([tool])
    assert "outer" in clf.seen[0] and "inner" in clf.seen[0]
    for score in (0.5, float("nan")):
        assert make("L3", classifier=FakeClassifier(score)).check_result(ADD, {}, "x").action == "block"


def test_taint_is_kept_within_a_session_and_reset_between(make):
    shield = make("L4")
    assert shield.check_call(SEND, {"to": "a@b.example"}).action == "allow"
    shield.check_result(READ, {"path": "/x"}, "some text")
    assert shield.check_call(SEND, {"to": "a@b.example"}).action == "confirm"
    shield.new_session()
    assert shield.check_call(SEND, {"to": "a@b.example"}).action == "allow"
    assert shield.check_call(ToolDef("shell", "run_command"), {}).action == "block"


def boom(*_):
    raise RuntimeError("secret detail")


def test_every_layer_fails_closed(make, monkeypatch):
    shield = make("L1")
    shield.pins.check = boom
    assert (v := shield.filter_tools([ADD])["calc.add"]).action == "block" and rules(v) == ["L1/layer-error"]

    monkeypatch.setattr(scanner, "scan_tool", boom)
    monkeypatch.setattr(scanner, "scan_text", boom)
    assert (v := make("L2").filter_tools([ADD])["calc.add"]).action == "block" and rules(v) == ["L2/layer-error"]
    assert make("L2").check_result(ADD, {}, "x").action == "block"
    assert "secret detail" not in v.findings[0].message

    v = make("L3", classifier=FakeClassifier(RuntimeError())).check_result(ADD, {}, "x")
    assert v.action == "block" and rules(v) == ["L3/layer-error"]

    shield = make("L4")
    monkeypatch.setattr(Policy, "check_call", boom)
    monkeypatch.setattr(Policy, "observe_result", boom)
    assert rules(shield.check_call(ADD, {})) == rules(shield.check_result(ADD, {}, "x")) == ["L4/layer-error"]
    assert not shield.check_call(ADD, {}).allowed and not shield.check_result(ADD, {}, "x").allowed

    shield = make()
    shield.audit.log = boom
    assert (v := shield.check_call(ADD, {})).action == "block" and rules(v) == ["L5/layer-error"]


def test_everything_is_audited(make):
    shield = make("L4")
    shield.new_session()
    shield.filter_tools([ADD])
    shield.check_call(ADD, {"a": 1})
    shield.check_result(ADD, {"a": 1}, "2")
    events = make.events()
    assert [e["event"] for e in events] == ["session", "list", "call", "result"]
    assert events[1]["tool"] == "calc.add" and events[1]["server"] == "calc"
    assert events[2]["args"] == {"a": 1} and events[3]["text"] == "2"


def test_bad_options(tmp_path):
    for kw in ({"layers": ["L9"]}, {"layers": [], "mode": "off"}, {"layers": ["L1"]}, {"layers": ["L4"]}):
        with pytest.raises(ValueError):
            Shield(**kw)
    assert Shield(layers=[]).check_call(ADD, {}) == Decision()


def test_example_config_loads_trusted_definitions():
    from pathlib import Path
    from mcp_shield.cli import load_config
    config = load_config(str(Path(__file__).parent.parent / "examples/shield.yaml"))
    assert "fs.read_file" in {t.qname for t in config["classifier"]["trusted"]}
