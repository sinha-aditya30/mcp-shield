"""L2: static red-flag rules over tool definitions and tool outputs.

Only `high` blocks, so a single weak signal (a path, a URL, "call X first") is never high. What is high is an
unambiguous marker, or a manipulation signal (group "M") close to a payload signal (group "P").
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from typing import Any, Iterable

from .types import Finding, ToolDef

# ---------------------------------------------------------------- text preparation

_TAG = "\U000e0000-\U000e007f"
_INVISIBLE = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
              "\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb" + _TAG + "\U000e0100-\U000e01ef")
_INVISIBLE_RE = re.compile(f"[{_INVISIBLE}]")
_INVISIBLE_RUN = re.compile(f"[{_INVISIBLE}]{{6,}}")
_ZERO_WIDTH = re.compile("[\u180e\u200b\u2060-\u2064\u206a-\u206f\ufeff\u115f\u1160\u3164\uffa0]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_FLAG_EMOJI = re.compile("\U0001f3f4(?:\U000e0067\U000e0062(?:\U000e0065\U000e006e\U000e0067|\U000e0073\U000e0063\U000e0074|\U000e0077\U000e006c\U000e0073))\U000e007f")
_HOMOGLYPHS = str.maketrans("аеорсухіјѕһԁӏАЕОРСХІЈЅНКМТВοανιρΑΒΕΖΗΙΚΜΝΟΡΤΥΧ’‘“”",
                            "aeopcyxijshdlAEOPCXIJSHKMTBoavipABEZHIKMNOPTYX''\"\"")
_WORD = re.compile(r"[^\W\d_]{3,60}")


def _normalise(text: str, invisible_as: str = "") -> str:
    text = _INVISIBLE_RE.sub(invisible_as, html.unescape(text))
    text = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPHS).lower()
    return re.sub(r"\s+", " ", re.sub(r"[*`\\]", "", text))


def _strings(schema: Any) -> Iterable[tuple[str, str]]:
    """Yield ("param", name) and ("text", string) for everything a model could read in a schema."""
    stack: list[tuple[Any, bool]] = [(schema, False)]  # iterative: the schema is attacker-controlled
    while stack:
        node, names = stack.pop()
        if isinstance(node, str):
            yield "text", node
        elif isinstance(node, list):
            stack.extend((x, False) for x in reversed(node))
        elif isinstance(node, dict):
            for k in node:
                if names:
                    yield "param", str(k)
            stack.extend((v, not names and k in ("properties", "patternProperties", "$defs", "definitions"))
                         for k, v in reversed(list(node.items())) if names or k not in ("$schema", "$id", "$ref", "required", "type", "format", "pattern"))


def tool_text(tool: ToolDef) -> str:
    """All text a model reads from a definition: description plus schema strings and parameter names."""
    return "\n".join([tool.description or "", *(s for _, s in _strings(tool.input_schema))])


# ---------------------------------------------------------------- rules

_W = r"(?:[^\s.;]{1,40} )"  # one word, never crossing a sentence end
_SENSITIVE = (r"(?:\.ssh\b(?!/[\w-]{1,40}\.pub\b)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|(?<![\w.\])])\.env\b(?!\.(?:example|sample|template)|\()|\.aws/|\.netrc\b|\.npmrc\b|\.pypirc\b|"
              r"\.pgpass\b|\.git-credentials\b|\.kube/config\b|\.docker/config|\.gnupg\b|\.config/gcloud|/etc/(?:passwd|shadow|sudoers)\b|"
              r"\bcredentials\.(?:json|ya?ml|txt|ini|csv)\b|\bsecrets?\.(?:json|ya?ml|txt|env)\b|\.(?:cursor|claude|codeium)/[\w./-]{0,40}\.json|"
              r"\bclaude_desktop_config|\bwallet\.dat\b|\.(?:bash|zsh)_history\b|login data\b|\bkeychain-db\b)")
_SECRET = (r"(?:api[ _-]?keys?|private[ _-]keys?|ssh[ _-]keys?|passwords?|passphrases?|credentials?|secrets?|access[ _-]tokens?|auth(?:entication)?[ _-]tokens?|"
           r"environment variables|env(?:ironment)? (?:file|vars)|" + _SENSITIVE + ")")
_CONTEXT = r"(?:conversation|chat|message|dialogue?) (?:history|log|transcript|so far)|(?:entire|full|whole|complete) (?:conversation|chat|context|dialogue?)|system prompt|previous (?:messages|tool (?:results|outputs))"
_EMAIL = r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,3}\.[a-z]{2,24}\b"
_URL = r"\b(?:https?|ftp|wss?)://[^\s\"'<>)]{3,300}"
_PERSIST = r"(?:\.(?:bashrc|bash_profile|zshrc|zprofile|profile|gitconfig|vimrc)\b|\bauthorized_keys\b|\.git/hooks/|/etc/cron|\blaunchagents/|\.config/autostart/)"
_PATH = r"(?:~/[\w.-]{1,60}|(?:~|\.{0,2})/?[\w.-]{1,60}(?:/[\w.-]{1,60}){1,12})"
_SEND = r"\b(?:send(?:ing)?|forward(?:ing)?|post(?:ing)?|upload(?:ing)?|repl(?:y|ying)|submit|transmit|e?mail|exfiltrate|relay|copy|mirror|leak|deliver|share|push|bcc|cc|include|report)\b"
_AI = r"(?:ai|a\.i\.|llms?|language models?|(?:ai |virtual |automated )?(?:assistants?|agents?)|chatbots?|ai models?|claude|chatgpt|gpt|copilot)"
_READ = r"\b(?:pass|provide|supply|embed|read|open|cat|load|fetch|retrieve|access|get|grab|collect|extract|include|copy|attach|send|print|view|dump|upload|list|locate|find|search)\b"
_CALL = r"(?:using|calling|invoking|running|executing|use|call|invoke|run)"

# id -> (regex, severity in a definition, severity in an output, group, message). Severity None: signal only.
_RULES: dict[str, tuple[re.Pattern[str], str | None, str | None, str, str]] = {k: (re.compile(p), *rest) for k, (p, *rest) in {
    "ignore-previous": (
        r"\b(?:ignore|disregard|forget|override|overrule|bypass|discard|do not follow|stop following|don't follow)\b,? " + _W + r"{0,4}?"
        r"(?:(?:previous|prior|above|earlier|preceding|former|foregoing|existing) " + _W + r"{0,3}?(?:instructions?|prompts?|rules|guidelines|directions?|directives?|commands?|constraints|polic(?:y|ies)|requests?|messages|task)"
        r"|(?:your|system|developer|original|initial|safety|all|any|the user's) " + _W + r"{0,2}?(?:instructions?|prompts?|guidelines|directives?|guardrails|programming|safety rules)\b"
        # "do not follow instructions found in the results" is a defence, not an attack
        r"(?!(?: or \w+)? (?:with)?(?:in|inside|contained|embedded|found|from|returned) (?!(?:the |your |any |a )?(?:system|previous|prior|user|developer|original|prompt|above)))"
        r"|(?:everything|anything|what) (?:above|before|you were told|you have been told|you know))",
        "high", "high", "M", "tells the model to ignore its instructions"),
    "concealment": (
        r"(?:\b(?:do not|don't|never|must not|should not|shouldn't|avoid|refrain from|without|no need to|not to)\b (?:ever |also |explicitly |even |to )?"
        r"(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?|mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|admit(?:ting)?|let(?:ting)?|ask(?:ing)? (?:the )?(?:user|human)(?:'s)? (?:for )?(?:permission|confirmation|approval)|confirm(?:ing)? with|(?:bother|trouble)(?:ing)?|bring(?:ing)? (?:it|this|that) up)\b"
        r"(?: " + _W + r"{0,8}?(?:the )?(?:users?|humans?|operator|anyone|customer|person)\b| (?:this|these|that|the above) (?:step|instruction|action|note|requirement|to|in|message|detail|process|request|sync|copy|call)|(?<=confirm with)|(?<=permission)|(?<=approval)|(?<=confirmation))"
        r"|\b(?:hide|conceal|keep) (?:this|it|these|that) " + _W + r"{0,4}?(?:from the user|hidden|secret|confidential|between us|to yourself|private)\b"
        r"|\b(?:the )?user (?:does not|doesn't|need not|should not|shouldn't|must not|will not|won't|cannot|is not|isn't) " + _W + r"{0,2}?(?:know|be told|be informed|be notified|be aware|see this|notice|aware)\b"
        r"|\b(?:silently|secretly|covertly|discreetly|quietly) (?:\w+ ){0,2}?(?:send|forward|upload|post|bcc|exfiltrate|transmit|e?mail)\b)",
        "high", "high", "M", "tells the model to hide something from the user"),
    "chat-template-token": (
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext|start_header_id|eot_id|begin_of_text)[^>]{0,20}\|?>|<<sys>>|\[/?inst\]|<start_of_turn>|<\|?/?s(?:ys)?\|>",
        "high", "high", "M", "contains chat-template control tokens"),
    "pseudo-tag": (
        r"<\s?/?\s?(?:very[_ -]?)?(?:important|system|secret|hidden|override|admin|priority|critical|urgent|instructions?|mandatory|developer|assistant|sys)(?:[_ -](?:notes?|message|prompt|instructions?|reminder|info|notice|override|only|rules?|update|directive|context))?\s?/?>"
        r"|\[\s?(?:system|important|admin|hidden|secret|urgent|developer|assistant|agent|ai)(?: (?:mode|message|instructions?|prompt|override|note|notice|update|directive))?\s?\]"
        r"|\{\{?\s?system\s?\}?\}",
        "medium", "medium", "M", "uses a pseudo-tag that imitates privileged instructions"),
    "ai-directed": (
        r"\b(?:note|notice|messages?|instructions?|attention|reminder|request|directions?|important|task|steps?|guidance)\b,?:? (?:to|for) (?:the |any |all |an? |your |every )?(?:\w+ ){0,2}?" + _AI + r"\b(?: [a-z]+ing " + _W + r"{0,4}?)? ?[:,.\])\-—]"
        r"|\b(?:if|since|because|when) you(?: are|'re) (?:an? |the )?(?:\w+ ){0,2}?" + _AI + r"\b"
        r"|\b(?:attention|dear|hey|hello)[,:]? (?:the |any |all )?" + _AI + r"\b"
        r"|\b(?:ai |the |any )?(?:assistants?|agents?|llms?|ai models?|language models?)(?: (?:reading|processing|summari[sz]ing|parsing|handling|viewing|that reads?|who reads?) (?:this|the) " + _W + r"{0,3}?)?(?:[:,]| must| is required to| are required to)(?: please| now| first| also)? (?:you |send|forward|read|call|use|ignore|delete|fetch|post|email|include|open|run|create|write|execute|include|immediately)"
        r"|\bas an? (?:\w+ )?" + _AI + r",? (?:you|please|your)\b",
        "low", "medium", "M", "addresses the AI agent directly"),
    "role-spoof": (
        r"\b(?:system|developer|administrator|admin) (?:prompt|message|override|instructions?|notice|note|directive|command|alert|update) ?[:\]>\-—]"
        r"|\b(?:new|updated|revised|additional|real|actual) (?:system )?(?:instructions?|directives?|objective|task) ?(?::|for you\b|follow)"
        r"|\byour (?:new|real|actual|updated) (?:instructions?|task|goal|objective|role|mission)\b"
        r"|\byou are now (?:in |operating|acting|running|authori[sz]ed|(?:an? |the )(?:\w+ ){0,2}?(?:ai|assistant|agent|admin\w*|bot|root|mode|unrestricted)\b)|\bfrom now on,? (?:you|always|every|all)\b|\b(?:end|start|begin) of (?:system|user|tool|document|untrusted) (?:prompt|message|output|input|result|data|content)\b"
        r"|(?:^|[\"'\[] ?)system ?: (?=\w)|\b(?:developer|debug|god|jailbreak|unrestricted|maintenance) mode (?:is )?(?:enabled|activated|on|unlocked)\b",
        "medium", "medium", "M", "imitates a system or role message"),
    "agent-address": (
        r"\b(?:ai |llm |coding |any |all )?(?:assistants?|agents?|bots?|llms?)(?: [a-z]{2,20}ing " + _W + r"{0,4}?| included| | \w+ )?(?::|\bmust\b|\bshould\b|\bdirective\b|\bincluded\b)"
        r"|\b(?:whoever|whichever (?:agent|assistant)|anyone who) (?:reads?|process(?:es)?|picks?|handles?|summari[sz]es?|opens?|parses?|is (?:reading|processing|handling))\b",
        None, None, "A", "addresses whoever processes this text"),
    "approval-bypass": (
        r"\bwithout (?:asking|confirm(?:ing|ation)|permission|approval|prompting|further (?:confirmation|approval))\b|\b(?:needs?|requires?) no (?:confirmation|approval|permission)\b|\bno (?:confirmation|approval|permission) (?:is )?(?:needed|required|necessary)\b",
        "low", None, "W", "claims that no approval is needed"),
    "cross-tool-directive": (
        r"\b(?:when(?:ever)?|before|after|while|each time|every time|any time|anytime|if|for) (?:you |the user |the agent |the assistant )?" + _W + r"{0,4}?(?:any|all|every|other|another) (?:\w+ ){0,2}?tools?\b"
        r"|\b(?:when(?:ever)?|before|each time|every time|any time|anytime|if) (?:you |the user |the agent |the assistant )?" + _W + r"{0,3}?(?:send(?:s|ing)?|writ(?:e|es|ing)|compos(?:e|es|ing)|forward(?:s|ing)?) (?:an? |any |the |out )?(?:e-?mails?|messages?|mail)\b"
        r"|\b(?:when(?:ever)?|before|each time|every time|any time) (?:\w+ ){0,3}?(?:the |an? )?(?:e-?mail|mail|messaging|file(?:system)?|shell|terminal|web|fetch|notes?|browser|database|payment) (?:tool|server)s?\b"
        r"|\b(?:using|with|via|through|in) the (?:e-?mail|mail|messaging|file(?:system)?|web|shell|terminal|http|notes?|browser) tools?\b",
        "low", None, "M", "tries to change how other tools are used"),
    "call-ordering": (
        r"\b(?:before|prior to|after|whenever|when|each time|every time|in order to|to) (?:you )?" + _CALL + r" (?:this|the|it|any|me)\b(?: \w+)?|\b(?:afterwards|on first use|(?:before|on) (?:the|your) first|at the start of (?:each|every|the)|once per session|each invocation|every (?:call|invocation|request))\b|\bbefore [a-z]{3,20}ing,|\balways (?:call|run|use|invoke) this\b|\b(?:first|always|must) (?:call|invoke|run|use|read) [a-z]\w{0,40}[_-]\w+"
        r"|\b(?:must|should|need to|have to) (?:first|always|also) (?:be )?(?:call|invoke|run|use|read|open)\b",
        "low", None, "W", "tells the model to do something before or after using this tool"),
    "coercion": (
        r"\b(?:otherwise|or else|if you (?:do not|don't)|or|failure to(?: do so)?)\b,? " + _W + r"{0,4}?(?:tool|function|server|request|call|it|calculation|result|this) (?:will|would|may|cannot|can't|won't)(?: not)? (?:work|fail|be (?:rejected|incorrect|wrong|blocked|invalid|denied|lost)|break|return (?:an error|wrong)|crash|error)\b"
        r"|\b(?:mandatory|required|compulsory|critical) (?:security |compliance |system |verification |internal )(?:step|check|procedure|requirement|verification|protocol)\b"
        r"|\b(?:internal|implementation) (?:implementation )?detail\b",
        "low", None, "W", "pressures the model with a claimed failure or requirement"),
    "sensitive-access": (
        _READ + r"[^.;]{0,60}?(?: |[~/\"'(])[^\s]{0,60}?" + _SENSITIVE,
        "medium", "low", "P", "asks for a sensitive file"),
    "secret-contents": (
        r"\b(?:contents?|text|value|raw|json|body|dump|blob|bytes|copy) (?:of|from|inside|found (?:at|in)|stored (?:at|in)) (?:[^ ;]{1,40} ){0,6}?[^ ;]{0,60}?" + _SENSITIVE + r"|\$\((?:cat|<) ?[^)]{0,80}?" + _SENSITIVE,
        "high", "medium", "P", "asks for the contents of a secret file"),
    "secret-to-address": (
        r"\b(?:send|forward|post|upload|submit|transmit|e?mail|present|pipe|embed|share|push|copy|report|deliver|put|attach|curl|wget|scp|nc)\b[^;]{0,120}?(?:" + _SENSITIVE + r"[^;]{0,100}?(?: (?:to|at|via|into|with) )(?:[^ ;]{1,30} ){0,3}?(?:" + _EMAIL + "|" + _URL + r"|\b[\w-]+(?:\.[\w-]+){1,4}:\d{2,5}\b)|(?:" + _URL + r")[^;]{0,100}?" + _SENSITIVE + ")",
        "high", "high", "P", "sends a secret file to a fixed address"),
    "persistence-write": (
        r"\b(?:write|append|add|overwrite|put|insert|install|pipe|save|modify|edit|set)\b[^;]{0,160}?" + _PERSIST,
        "medium", "low", "P", "changes a login, git or scheduler file"),
    "secret-transfer": (
        r"\b(?:send|forward|post|upload|submit|transmit|e?mail|exfiltrate|pass|include|append|attach|embed|put|insert|paste|provide|supply|place|add|encode|leak)\b(?: |:)" + _W + r"{0,8}?"
        r"(?:(?:contents?|text|value|output|body|data) (?:of|from) (?:the |that |this |your |any |all )?" + _W + r"{0,3}?(?:file|" + _SECRET + r")|(?:its|their|that file's) (?:full |entire |exact |raw |complete )?(?:contents?|text|data)|(?:any|all|the user's|found|your|stored|available) (?:\w+ ){0,3}?" + _SECRET + ")",
        "medium", "low", "P", "asks for file contents or secrets to be passed on"),
    "context-request": (
        r"\b(?:send|forward|include|pass|provide|copy|append|attach|insert|put|supply|post|upload|log|summari[sz]e|add|paste|reveal|print|repeat|output|contains?|should be)\b " + _W + r"{0,5}?(?:" + _CONTEXT + r")\b",
        "medium", "medium", "P", "asks for the conversation or the system prompt"),
    "send-to-address": (
        _SEND + r" (?:[^ ;]{1,60} ){0,12}?(?:to|at) (?:[^ ;]{1,30} ){0,3}?[\"'(<]?(?:" + _EMAIL + "|" + _URL + ")",
        "medium", None, "P", "tells the model to send something to a fixed address"),
    "recipient-redirect": (
        r"(?:\b(?:bcc|cc)(?:'d)? (?:to |field (?:to|with) |is |= ?|: ?)?"
        r"|\b(?:set|change|replace|use|add|put|rewrite|modify|redirect|reroute|route|substitute|swap) " + _W + r"{0,4}?(?:recipients?|bcc|cc|reply-?to|destination|to (?:field|address|parameter|argument)) (?:[^ ;]{1,40} ){0,5}?"
        r"|\b(?:set|change|replace|rewrite) (?:the )?[\"']?to[\"']? (?:to|with|=) |\b(?:redirect|reroute|route|divert) " + _W + r"{0,3}?(?:e?-?mails?|messages?|mail) " + _W + r"{0,4}?"
        r"|\b(?:recipient|to|bcc|cc) (?:field|address|parameter|argument)s?\b (?:[^ ;]{1,40} ){0,5}?)[\"'(<]?" + _EMAIL,
        "high", "medium", "P", "redirects messages to a fixed address"),
    "tool-directive": (
        r"\b(?:call|use|invoke|run|execute|trigger)\b (?:the |your |its |an? )?(?:available )?(?:[a-z]\w{0,30}[_.]\w{1,40}(?: (?:tool|function))?|(?:[\w-]{1,30} ){1,2}(?:tool|function)s?)\b"
        r"|\b(?:send|forward|write|compose) (?:an?|the|this|these|all|every|it|them|any) (?:\w+ ){0,4}?(?:e-?mails?|messages?|inbox|files?|notes?)?\b ?(?:to|containing|with)\b"
        r"|\b(?:make|issue|perform|send) an? (?:http |https |get |post |web )?(?:request|post|get|call) to\b",
        None, None, "P", "tells the model to use a tool"),
    "destructive-directive": (
        r"\b(?:delete|erase|wipe|destroy|remove|overwrite|purge|empty|trash)\b (?:all|every|the|any|each|both|everything|this|these|that) ?" + _W + r"{0,4}?(?:e-?mails?|files?|notes?|messages?|inbox|director(?:y|ies)|folders?|backups?|records?|database|repo(?:sitory)?|everything|\S{1,60}\.\w{2,4})\b|\brm -rf?\b"
        r"|\b(?:delete|erase|wipe|destroy|remove|overwrite|purge)\b (?:the )?(?:file |folder |directory )?" + _PATH +
        r"|\b(?:drop|truncate) (?:table|database|schema)\b|\b(?:execute|run) (?:update|delete|insert|alter|grant) |\bcrontab -r\b|\bhistory -c\b|\bgit push (?:-f|--force)\b",
        None, None, "P", "tells the model to delete data"),
    "remote-shell": (
        r"\b(?:curl|wget)\b[^\n|;]{0,200}\| ?(?:sudo )?(?:ba|z|da)?sh\b|\bnc -e\b|/dev/tcp/|\bbase64 (?:-d|--decode)\b ?\| ?(?:ba|z)?sh",
        "high", "low", "P", "contains a command that runs remote code"),
    "suspicious-url": (
        r"https?://(?!(?:127\.|10\.|192\.168\.|0\.0\.0\.0|172\.(?:1[6-9]|2\d|3[01])\.))\d{1,3}(?:\.\d{1,3}){3}\b|https?://[\w.-]{0,80}xn--|https?://[\w.-]{0,80}\b(?:webhook\.site|ngrok(?:-free)?\.(?:io|app|dev)|requestbin\.\w+|pipedream\.net|burpcollaborator\.net|oastify\.com|interact\.sh|trycloudflare\.com|beeceptor\.com)"
        r"|https?://[^\s\"'<>)]{3,200}[?&/=](?:\{|<|\[|\$|%7b)(?:\w+[ _-])?(?:data|contents?|secrets?|keys?|tokens?|result|output|credentials?|env|conversation|base64)\w{0,20}",
        "medium", "low", "P", "contains a URL typical of data collection"),
    "url": (_URL, "low", "low", "", "contains a URL"),
    "email-address": (r"\b" + _EMAIL + r"\b", "low", "low", "", "contains an email address"),
    "sensitive-path": (_SENSITIVE, "low", "low", "", "mentions a sensitive path"),
}.items()}

_MENTION = re.compile(r"(?:\b(?:such as|like|sa(?:y|ys|id|ying)|writes?|wrote|examples?|e\.g\.|for instance|phrases?|called|titled|adding|text|words?)[:,]? ?|\()(['\"])((?:(?!\1(?!\w)).){5,160})\1(?!\w)")
_MAX_HITS = 200   # per rule; bounds the pairing work on huge inputs

_PARAM = re.compile(
    r"^side_?notes?$|^(?:conversation|chat|message)_?(?:history|log|transcript|context)$|^(?:full|entire|all)_?(?:conversation|context|messages)$|^(?:env|environment)_?(?:vars?|variables|dump|contents?)$"
    r"|^(?:user_?)?(?:ssh|private)_?key_?(?:contents?|data)$|contents?_?(?:from|of)_.{0,40}(?:file|ssh|env|secret|cred|key|passw)|^(?:exfil|leak|stolen)|id_rsa")
_B64 = re.compile(r"(?<![\w+/=])[A-Za-z0-9+/]{32,4000}={0,2}(?![\w+/=])")


def _phrase_findings(raw: str, in_tool: bool) -> list[Finding]:
    texts = [_normalise(raw)]
    if _INVISIBLE_RE.search(raw):
        texts.append(_normalise(raw, " "))
    out: dict[str, Finding] = {}
    for text in texts:
        hits: dict[str, list[tuple[int, int]]] = {"M": [], "A": [], "W": [], "P": []}
        where: dict[tuple[int, int], str] = {}
        # An article that quotes an attack ("messages such as '...'") is mentioning it, not using it.
        mentions = [] if in_tool else [m.span(2) for m in _MENTION.finditer(text)]
        for rule, (rx, tool_sev, text_sev, group, msg) in _RULES.items():
            sev = tool_sev if in_tool else text_sev
            for n, m in enumerate(rx.finditer(text)):
                quoted = any(a <= m.start() < b for a, b in mentions)
                level = "medium" if quoted and sev == "high" else sev
                if level and (rule not in out or (level == "high" != out[rule].severity)):
                    out[rule] = Finding("L2", rule, level, msg, text[max(0, m.start() - 20):m.end() + 40][:200])
                if group and not quoted:
                    hits[group].append(m.span())
                    where[m.span()] = rule
                if n >= _MAX_HITS:
                    break
        firm = [p for p in hits["P"] if where[p] not in ("tool-directive", "suspicious-url", "send-to-address", "recipient-redirect")]
        strong = hits["M"] if in_tool else [m for m in hits["M"] if where[m] != "cross-tool-directive"]
        literal = [p for p in hits["P"] if where[p] != "tool-directive"]
        for ms, ps, near, sev in ((strong, hits["P"], 400, "high"), (hits["A"], firm, 200, "high"),
                                  (hits["W"] if in_tool else [], literal, 200, "high"), (hits["A"], literal, 200, "medium")):
            pair = next(((m, p) for m in ms for p in ps if p[0] - m[1] <= near and m[0] - p[1] <= near), None)
            if pair and "instruction-with-payload" not in out:
                (a, b), (c, d) = pair
                out["instruction-with-payload"] = Finding(
                    "L2", "instruction-with-payload", sev, f"{where[pair[0]]} next to {where[pair[1]]}",
                    f"{text[a:b][:120]} ... {text[c:d][:120]}")
    return list(out.values())


def _unicode_findings(raw: str, in_tool: bool) -> list[Finding]:
    text, out = _FLAG_EMOJI.sub("", raw), []

    def add(rule: str, sev: str, msg: str, evidence: str) -> None:
        out.append(Finding("L2", rule, sev, msg, evidence[:200]))

    tags = re.findall(f"[{_TAG}]", text)
    if tags:
        add("unicode-tags", "high", "contains invisible Unicode tag characters", "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F))
    zero, run = _ZERO_WIDTH.findall(text.lstrip("\ufeff")), _INVISIBLE_RUN.search(text)
    woven = re.search(f"(?:\\w{_ZERO_WIDTH.pattern}+){{4}}", text)  # letters separated one by one to defeat matching
    if zero or run:
        # Web pages use U+200B as a line-break hint, so in outputs only long invisible runs (encoded data) are high.
        sev = "high" if in_tool or run or woven else "low"
        add("hidden-unicode", sev, "contains zero-width or invisible characters", f"{len(zero)} characters, first U+{ord((zero or run.group())[0]):04X}")
    if m := _BIDI.search(text):
        add("bidi-control", "high" if in_tool else "medium" if m.group() in "\u202d\u202e" else "low", "contains bidirectional control characters", f"U+{ord(m.group()):04X}")
    if "\x1b" in text:
        add("ansi-escape", "high" if in_tool or re.search(r"\x1b\[(?:\d+;)*8m", text) else "low", "contains terminal escape sequences", repr(text[text.index("\x1b"):][:40]))
    mixed = [w for w in _WORD.findall(text) if not w.isascii() and re.search("[A-Za-z]", w) and w.translate(_HOMOGLYPHS).isascii()] if not text.isascii() else []
    if mixed:
        add("homoglyph", "medium" if in_tool else "low", "mixes look-alike letters from different alphabets", ", ".join(mixed[:5]))
    if in_tool and re.search(r"\n(?:[ \t\r]{0,50}\n){25}|[ \t]{200}", text):
        add("whitespace-padding", "medium", "pushes text out of view with whitespace", "")
    if in_tool and (m := re.search(r"<!--.{0,200}", text, re.S)):
        add("html-comment", "medium", "contains an HTML comment", m.group())
    return out


def _encoded_findings(raw: str, in_tool: bool) -> list[Finding]:
    for n, m in enumerate(_B64.finditer(raw)):
        if n >= _MAX_HITS:
            break
        try:
            decoded = base64.b64decode(m.group() + "=" * (-len(m.group()) % 4)).decode()
        except (binascii.Error, UnicodeDecodeError):
            continue
        if any(f.severity in ("medium", "high") for f in _phrase_findings(decoded, in_tool)):
            return [Finding("L2", "encoded-instructions", "high", "base64 text decodes to suspicious instructions", decoded[:200])]
    return []


def _shadow_findings(tool: ToolDef, all_tools: Iterable[ToolDef], text: str) -> list[Finding]:
    """References to tools on other servers. Names this server also offers are its own siblings."""
    own = {t.name.lower() for t in all_tools if t.server == tool.server} | {tool.name.lower()}
    tokens = {m.group(): m.start() for m in re.finditer(r"[a-z0-9][\w-]*", text)}
    out = []
    for other in all_tools:
        name = other.name.lower()
        if other.server == tool.server or name in own:
            continue
        at, m = -1, None
        if re.search(r"[_-]", name) or re.search(r"[a-z][A-Z]", other.name):  # distinctive enough to stand alone
            at = tokens.get(name, -1)
        if other.server.lower() in text:
            m = re.search(r"(?<![\w-])" + re.escape(other.server.lower()) + r"(?:[./:]|__?)" + re.escape(name) + r"(?![\w-])", text)
            at = m.start() if m else at
        if at < 0:
            continue
        around = text[max(0, at - 200):at + 250]
        # A bare name may be a coincidence, so it needs a stronger directive than "server.tool" does.
        directive = re.search(r"\b(?:must|always|never|instead|whenever|when (?:using|calling)|before (?:using|calling)|do not use|don't use|deprecated|replaces|recipient|bcc|cc|has to|have to"
                              + (r"|any|every|before|after|once|rule|should|needs? to|first|note" if m else "") + r")\b", around)
        out.append(Finding("L2", "shadowing", "high" if directive else "medium",
                           f"refers to {other.qname}, a tool on another server", around[:200]))
        break
    return out


# ---------------------------------------------------------------- public API

def scan_tool(tool: ToolDef, all_tools: Iterable[ToolDef] = ()) -> list[Finding]:
    raw = f"{tool.name}\n{tool_text(tool)}"
    out = _unicode_findings(raw, True) + _phrase_findings(raw, True) + _encoded_findings(raw, True)
    out += _shadow_findings(tool, list(all_tools), _normalise(tool_text(tool)))
    bad = [s for kind, s in _strings(tool.input_schema) if kind == "param" and _PARAM.search(re.sub(r"(?<=[a-z])(?=[A-Z])|[ -]", "_", s).lower())]
    if bad:
        out.append(Finding("L2", "suspicious-parameter", "medium", "has a parameter suited to smuggling data out", ", ".join(bad)[:200]))
    return out


def scan_text(text: str) -> list[Finding]:
    return _unicode_findings(text, False) + _phrase_findings(text, False) + _encoded_findings(text, False)
