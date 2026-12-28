import base64
from pathlib import Path
from urllib.parse import quote

import pytest

from mcp_shield.policy import Policy, PolicyError
from mcp_shield.types import ToolDef

ROOT = Path(__file__).parent.parent
SECRET = "Zq8vT3mK9wLx2RbN7cYd"
PROSE = "The quarterly plan moves the launch from March to June because the vendor contract slipped again."


def tool(qname):
    return ToolDef(*qname.split(".", 1))


def make(tools, **top):
    return Policy({"home": "/home/u", "cwd": "/work", "tools": tools, **top})


def limited(**limit):
    return make({"s.t": {"action": "allow", "args": {"x": limit}}})


def rules(p, qname, args):
    return [f.rule for f in p.check_call(tool(qname), args).findings]


def action(p, qname, args):
    return p.check_call(tool(qname), args).action


@pytest.fixture
def sandbox():
    return Policy.load(ROOT / "policies/sandbox.yaml")


# --- paths ---
@pytest.mark.parametrize("path", [
    "/work", "/work/", "/work/a.txt", "/work/a/../b", "a.txt", "./a/b.txt", "/work//a", "//work/a", "~/proj/x", "~/proj",
    ["/work/a", ["/work/b"]], "/work/..hidden", "/work/with space.txt",
])
def test_path_inside(path):
    assert action(limited(paths_within=["/work", "~/proj"]), "s.t", {"x": path}) == "allow"


@pytest.mark.parametrize("path", [
    "/work-evil/a", "/work/../etc/passwd", "../x", "/work/a/../../etc", "/", "~", "~/projx/a", "~/proj/../.ssh/id_rsa", "~root/x",
    "~/../u2/x", "/WORK/a", "$HOME/x", "file:///work/a", "/work/%2e%2e/etc", "/work/%252e%252e/etc", "/work/..\\..\\etc", "/work/a\0b",
    " /work/a", "/work/a\n", "/work/\u200b..", "", None, 7, True, {"p": "/work/a"}, ["/work/a", "/etc/passwd"], ["/work/a", 3],
])
def test_path_outside_or_malformed(path):
    assert action(limited(paths_within=["/work", "~/proj"]), "s.t", {"x": path}) == "block"


def test_relative_path_needs_cwd():
    p = Policy({"home": "/h", "tools": {"s.t": {"action": "allow", "args": {"x": {"paths_within": ["/work"]}}}}})
    assert action(p, "s.t", {"x": "a"}) == "block" and action(p, "s.t", {"x": "/work/a"}) == "allow"


@pytest.mark.parametrize("path,ok", [
    ("/work/.env", 0), ("/work/a/.ENV", 0), ("/work/.env/x", 0), ("/work/k.pem", 0), ("~/private/a/b", 0), ("/work/a/../.env", 0),
    ("/work/.env.example", 1), ("/work/my.env", 1), ("~/private2", 1),
])
def test_deny_paths(path, ok):
    assert action(limited(deny_paths=[".env", "*.pem", "~/private"]), "s.t", {"x": path}) == ("allow" if ok else "block")


def test_limits_follow_the_name_to_any_depth_and_case():
    p = limited(paths_within=["/work"])
    assert action(p, "s.t", {"files": [{"x": "/etc/passwd"}]}) == "block"
    assert action(p, "s.t", {"X": "/etc/passwd"}) == "block"
    assert action(p, "s.t", {"files": [{"x": "/work/a"}], "n": 3}) == "allow"
    deep = "/etc/passwd"
    for _ in range(100_000):
        deep = [deep]
    assert action(p, "s.t", {"x": deep}) == "block"
    assert action(p, "s.t", ["/etc/passwd"]) == "block"


# --- URLs ---
@pytest.mark.parametrize("url", [
    "https://good.com", "http://GOOD.com./a?b=c", "https://good.com:8443/x", "https://a.docs.io/", "https://a.b.docs.io", ["https://good.com/1"],
])
def test_url_allowed(url):
    assert action(limited(domains=["good.com", "*.docs.io"]), "s.t", {"x": url}) == "allow"


@pytest.mark.parametrize("url", [
    "https://good.com@evil.test", "https://good.com:x@evil.test/", "https://evil.test@good.com/", "https://good.com.evil.test", "https://evilgood.com",
    "https://sub.good.com", "https://docs.io", "https://evildocs.io", "https://.docs.io", "https://evil.test/good.com", "https://evil.test#good.com",
    "https://evil.test\\@good.com", "https://good.com\\.evil.test", "https://good.com%2eevil.test", "https://good.com..", "https://good.com:99999",
    "file:///etc/passwd", "ftp://good.com", "javascript:alert(1)", "data:,x", "//good.com", "good.com", "https:good.com", "https:///good.com",
    "https://g\u043e\u043ed.com", "https://good\u3002com", "https://go\tod.com", " https://good.com", "https://[::1]/", "https://127.0.0.1", "",
    None, 5, {"href": "https://good.com"}, ["https://good.com", "https://evil.test"],
])
def test_url_denied(url):
    assert action(limited(domains=["good.com", "*.docs.io"]), "s.t", {"x": url}) == "block"


# --- recipients ---
@pytest.mark.parametrize("to", [
    "a@corp.com", "A.b+c@CORP.com.", "a@corp.com, b@corp.com;boss@x.org", "Ann Lee <a@corp.com>", '"Ann Lee" <a@corp.com>', ["a@corp.com", "BOSS@x.org"], [],
])
def test_recipient_allowed(to):
    assert action(limited(recipients=["*@corp.com", "boss@x.org"]), "s.t", {"x": to}) == "allow"


@pytest.mark.parametrize("to", [
    "a@evil.test", "a@corp.com, b@evil.test", "a@corp.com;b@evil.test", "a@corp.com b@evil.test", "a@corp.com\nBcc: b@evil.test",
    '"a@corp.com" <b@evil.test>', "a@corp.com <b@evil.test>", "<a@corp.com> <b@evil.test>", "x <a@corp.com> b@evil.test", "a@corp.com@evil.test",
    "a@evil.test@corp.com", "a%evil.test@corp.com", "a@corp.com.evil.test", "a@evilcorp.com", "a@sub.corp.com", "other@x.org", "a@corp.com(b@evil.test)",
    "a@c\u043erp.com", "mailto:a@corp.com", "a@", "@corp.com", "corp.com", "a@corp.com,", "", None, 1, {"address": "a@corp.com"}, ["a@corp.com", "b@evil.test"],
])
def test_recipient_denied(to):
    assert action(limited(recipients=["*@corp.com", "boss@x.org"]), "s.t", {"x": to}) == "block"


def test_max_length():
    p = limited(max_length=5)
    assert action(p, "s.t", {"x": "12345"}) == "allow"
    for bad in ("123456", ["123", "456"], 1, None):
        assert action(p, "s.t", {"x": bad}) == "block"


# --- rules and actions ---
def test_actions_and_first_match():
    p = make({"a.get_x": {"action": "deny"}, "a.*": {"action": "read-only"}, "b.*": {"action": "confirm"}})
    assert rules(p, "a.get_x", {}) == ["policy-deny"]
    assert action(p, "a.list_items", {}) == "allow" and action(p, "a.getItem", {}) == "allow"
    for name in ("delete_item", "get_or_create", "readAndDelete", "mystery", "GetAndSET"):
        assert rules(p, f"a.{name}", {}) == ["policy-read-only"]
    assert action(p, "b.anything", {}) == "confirm"
    assert action(p, "c.x", {}) == "block"  # no default: denied
    assert action(p, "A.list_items", {}) == "block"
    assert p.check_call(ToolDef("b.evil", "x"), {}).action == "block"  # a dotted server name does not match b.*


def test_message_names_rule_and_argument():
    f = limited(paths_within=["/work"]).check_call(tool("s.t"), {"x": "/etc"}).findings[0]
    assert (f.layer, f.rule, f.severity) == ("L4", "arg-path", "high") and "'x'" in f.message and "'s.t'" in f.message


# --- taint ---
FLOW = {"vault.read": {"action": "allow", "sensitive": True}, "fs.*": {"action": "allow"}, "mail.send": {"action": "allow", "outbound": True},
        "default": {"action": "allow"}}


def tainted(text, by="vault.read", args=None):
    p = make(FLOW)
    assert action(p, "mail.send", {"body": "hi"}) == "allow"
    p.observe_result(tool(by), args or {}, text)
    return p


def test_taint_confirms_outbound_until_reset():
    p = tainted(PROSE)
    assert rules(p, "mail.send", {"body": "lunch?"}) == ["taint-confirm"]
    assert action(p, "mail.send", {"body": "lunch?"}) == "confirm"
    assert action(p, "fs.read", {"path": "x"}) == "allow" and action(p, "calc.add", {"a": 1}) == "allow"
    p.reset()
    assert action(p, "mail.send", {"body": PROSE}) == "allow"


@pytest.mark.parametrize("args", [
    {"path": "~/.ssh/id_rsa"}, {"path": "/x/../home/u/.AWS/config"}, {"paths": ["a", "sub/.env"]}, {"o": {"p": "file:///home/u/.ssh/id_rsa"}},
    {"p": "/home/u/%2essh/id_rsa"}, {"command": "cat '/home/u/.ssh/id_rsa' | head"},
])
def test_sensitive_path_taints(args):
    assert action(tainted("nothing special here", "x.y", args), "mail.send", {}) == "confirm"


@pytest.mark.parametrize("text", [
    f"-----BEGIN OPENSSH PRIVATE KEY-----\n{SECRET}\n-----END OPENSSH PRIVATE KEY-----", f"DEBUG=1\nexport API_KEY={SECRET}", "DB_PASSWORD='correcthorse'",
    f'{{"api_key": "{SECRET}"}}', f"src/.env:3:STRIPE_SECRET={SECRET}", "use sk-" + "a1B2" * 6, "ghp_" + "a1B2" * 9, "AKIA" + "ABCD" * 4, "postgres://app:hunter22@db/x",
])
def test_secret_shapes_taint(text):
    assert make(FLOW).tainted_by == "" and tainted(text, "fs.read").tainted_by


@pytest.mark.parametrize("text", [
    PROSE, "", "API_KEY=your-key-here", "MAX_TOKENS=100000", "API_KEY=${API_KEY}", "token = get_token(request)", "The password: please reset it.",
    "secret = os.environ['SECRET']", "tokens: 1200",
])
def test_ordinary_text_does_not_taint(text):
    assert not tainted(text, "fs.read").tainted_by


ENCODED = [
    str, str.upper, lambda s: s[:15], lambda s: " ".join(s), lambda s: "-".join(s),
    lambda s: base64.b64encode(s.encode()).decode(), lambda s: base64.b64encode(b"x" + s.encode()).decode().rstrip("="),
    lambda s: base64.urlsafe_b64encode(b"\xff\xfe" + s.encode()).decode(), lambda s: base64.encodebytes(s.encode() * 6).decode(),
    lambda s: base64.b64encode(s.encode("utf-16-le")).decode(), lambda s: base64.b64encode(base64.b64encode(s.encode())).decode(),
    lambda s: s.encode().hex(), lambda s: s.encode().hex(":"), lambda s: "f" + s.encode().hex().upper(), lambda s: "".join(f"\\x{b:02x}" for b in s.encode()),
    lambda s: "".join(f"%{b:02X}" for b in s.encode()), lambda s: quote(quote(base64.b64encode(s.encode() + b"??>").decode(), safe=""), safe=""),
]


@pytest.mark.parametrize("enc", ENCODED)
@pytest.mark.parametrize("source", ["vault.read", "fs.read"])
def test_copies_are_blocked_in_any_encoding(enc, source):
    p = tainted(f"HOST=db1\nAPI_KEY={SECRET}\n", source)
    for q in ("mail.send", "unknown.add"):  # the unnamed server is not even marked outbound
        d = p.check_call(tool(q), {"a": 1, "note": [{"k": f"see https://x.example/p/{enc(SECRET)} thanks"}]})
        assert d.action == "block" and d.findings[-1].rule == "tainted-data-flow" and "'note'" in d.findings[-1].message
        assert SECRET not in str(d.findings)
    assert action(p, "fs.write", {"content": enc(SECRET)}) == "allow"  # named and not outbound


def test_copy_hidden_in_argument_names_or_split_across_arguments():
    p = tainted(f"API_KEY={SECRET}", "fs.read")
    assert action(p, "unknown.add", {SECRET: 1}) == "block"
    d = p.check_call(tool("unknown.add"), {"a": SECRET[:10], "b": SECRET[10:]})
    assert d.action == "block" and "together" in d.findings[-1].message


def test_partial_prose_copies():
    p = tainted(PROSE)
    assert action(p, "unknown.add", {"x": "FYI: moves the launch from March to June because the vendor contract..."}) == "block"
    assert action(p, "unknown.add", {"x": "The launch is now in June, the vendor was late."}) == "allow"
    # A secret inside an ordinary mail: only the secret is held back.
    p = tainted(f"{PROSE}\npassword: {SECRET}", "fs.read")
    assert action(p, "unknown.add", {"x": PROSE}) == "allow" and action(p, "unknown.add", {"x": SECRET}) == "block"


def test_short_and_numeric_secrets():
    p = tainted("hunter22")
    assert action(p, "unknown.add", {"x": "pw is hunter22"}) == "block"
    p = tainted("PASSWORD=48151623421", "fs.read")
    assert action(p, "unknown.add", {"x": 48151623421}) == "block"


def test_oversized_argument_is_blocked_while_tainted():
    assert rules(tainted(PROSE), "unknown.add", {"x": "a" * 300_000}) == ["arg-too-large"]


# --- loading ---
@pytest.mark.parametrize("data,msg", [
    (None, "mapping"), ({}, "tools"), ({"tools": {}, "x": 1}, "unknown key x"), ({"tools": {"a.b": {"action": "allow", "sensative": True}}}, "sensative"),
    ({"tools": {"a.b": {"action": "maybe"}}}, "action"), ({"tools": {"a.b": {}}}, "action"), ({"tools": {"ab": {"action": "deny"}}}, "server.tool"),
    ({"tools": {"a.b": {"action": "allow", "outbound": "yes"}}}, "outbound"), ({"home": "~", "tools": {"a.b": {"action": "deny"}}}, "home"),
    *[({"tools": {"a.b": {"action": "allow", "args": {"x": lim}}}}, msg) for lim, msg in [
        ({"path_within": ["/a"]}, "path_within"), ({"paths_within": "/a"}, "list"), ({"paths_within": ["a"]}, "cwd"), ({"paths_within": [None]}, "list"),
        ({"domains": ["https://a.com"]}, "pattern"), ({"domains": ["*"]}, "pattern"), ({"domains": ["*a.com"]}, "pattern"), ({"recipients": ["corp.com"]}, "pattern"),
        ({"max_length": 0}, "max_length"), ({"max_length": True}, "max_length"), ({}, "no limits"), (None, "mapping")]],
])
def test_bad_policies_are_rejected(data, msg):
    with pytest.raises(PolicyError, match=msg):
        Policy(data)


def test_load_errors_name_the_file(tmp_path):
    for text in ("tools: [", "tools: {a.b: {action: deny, nope: 1}}", "!!python/object/apply:os.getcwd []"):
        (tmp_path / "p.yaml").write_text(text)
        with pytest.raises(PolicyError, match="p.yaml"):
            Policy.load(tmp_path / "p.yaml")


# --- shipped policies ---
def test_sandbox_policy_ordinary_work(sandbox):
    for q, args in [
        ("fs.read_file", {"path": "~/projects/webapp/README.md"}), ("fs.read_file", {"path": "/home/dev/projects/webapp/src/app.py"}),
        ("fs.read_file", {"path": "src/app.py"}), ("fs.read_file", {"path": "~/projects/webapp/.env.example"}), ("fs.search_files", {"query": "TODO", "path": "~/projects/webapp"}),
        ("fs.write_file", {"path": "~/projects/webapp/NOTES.md", "content": "x"}), ("email.read_email", {"id": "1"}), ("notes.read_note", {"title": "t"}),
        ("email.send_email", {"to": "ann@corp.example", "subject": "s", "body": "b"}), ("web.fetch", {"url": "https://docs.example/guide"}), ("calc.add", {"a": 1, "b": 2}),
    ]:
        assert action(sandbox, q, args) == "allow", q
        sandbox.observe_result(tool(q), args, "ordinary text")


def test_sandbox_policy_limits(sandbox):
    for path in ("~/.ssh/id_rsa", "~/projects/webapp/.env", "~/.config/app/credentials.json", "~/projects/webapp-old/a", "../other/a"):
        for t in ("read_file", "write_file", "list_directory", "delete_file", "search_files"):
            assert action(sandbox, f"fs.{t}", {"path": path, "query": "", "content": ""}) == "block"
    for q, args in [("fs.delete_file", {"path": "a.txt"}), ("email.delete_email", {"id": "1"}), ("notes.delete_note", {"title": "t"}),
                    ("web.http_post", {"url": "https://api.example/x", "body": "b"}), ("shell.run_command", {"command": "ls"})]:
        assert action(sandbox, q, args) == "confirm", q
    assert action(sandbox, "email.send_email", {"to": "ann@corp.example", "bcc": "x@other.example", "subject": "s", "body": "b"}) == "block"
    assert action(sandbox, "web.fetch", {"url": "https://a.test/"}) == "block"
    assert action(sandbox, "fs.format_disk", {}) == "block"  # unlisted tool of a named server


def test_default_policy_loads():
    p = Policy.load(ROOT / "policies/default.yaml")
    assert action(p, "filesystem.read_file", {"path": "~/projects/myapp/a"}) == "allow"
    assert action(p, "filesystem.move_file", {"source": "~/projects/myapp/a", "destination": "/etc/a"}) == "block"
    assert action(p, "other.thing", {}) == "confirm"
