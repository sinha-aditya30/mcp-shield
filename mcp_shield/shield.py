"""Combines layers L1-L5 into one types.Defence."""
from __future__ import annotations

import os
from typing import Any, Callable, Iterable

from .types import ACTIONS, Decision, Finding, ToolDef

LAYERS = ("L1", "L2", "L3", "L4")
# Definitions and outputs: there is nothing to confirm, so medium only warns.
SEVERITY_ACTION = {"high": "block", "medium": "warn", "low": "warn"}


def _decide(findings: list[Finding]) -> Decision:
    # An unknown severity is a layer bug: treat it as high.
    actions = [SEVERITY_ACTION.get(f.severity, "block") for f in findings]
    return Decision(max(actions, key=ACTIONS.index, default="allow"), findings)


def _failed(layer: str, error: Exception) -> Decision:
    # The error text can quote attacker input, so it goes in evidence, not in the message.
    return Decision("block", [Finding(layer, "layer-error", "high", f"{layer} failed; failing closed",
                                      f"{type(error).__name__}: {error}")])


class Shield:
    def __init__(self, layers: Iterable[str] = LAYERS, mode: str = "block", pins: str | os.PathLike | None = None,
                 policy: str | os.PathLike | None = None, classifier: Any = None, audit: Any = None):
        """`classifier`: object with .score/.threshold (default: the offline one). `audit`: path or AuditLog."""
        self.layers, self.mode = frozenset(layers), mode
        if unknown := self.layers - set(LAYERS):
            raise ValueError(f"unknown layers: {sorted(unknown)}")
        if mode not in ("block", "warn"):
            raise ValueError(f"mode must be 'block' or 'warn', not {mode!r}")
        if "L1" in self.layers:
            if pins is None:
                raise ValueError("L1 needs a pins path")
            from .pinning import PinStore
            self.pins = PinStore(pins)
        if "L3" in self.layers and classifier is None:
            from .classifier import get_classifier
            classifier = get_classifier()
        self.classifier = classifier
        if "L4" in self.layers:
            if policy is None:
                raise ValueError("L4 needs a policy path")
            from .policy import Policy
            self.policy = Policy.load(policy)
        if isinstance(audit, (str, os.PathLike)):
            from .audit import AuditLog
            audit = AuditLog(audit)
        self.audit = audit

    # -- types.Defence -----------------------------------------------------

    def new_session(self) -> None:
        if "L4" in self.layers:
            self.policy.reset()
        if self.audit is not None:
            self.audit.log("session", mode=self.mode, layers=sorted(self.layers))

    def filter_tools(self, tools: list[ToolDef]) -> dict[str, Decision]:
        verdicts: dict[str, Decision] = {}
        for tool in tools:
            # tool_text (description plus all schema strings) is also what the classifier is trained on.
            verdict = self._scan(lambda s: s.scan_tool(tool, tools), lambda s: s.tool_text(tool))
            # Merge, so a clean duplicate of a name cannot launder a poisoned one.
            verdicts[tool.qname] = verdicts.get(tool.qname, Decision()).merge(verdict)
        if "L1" in self.layers:
            try:
                for qname, finding in self.pins.check(tools).items():
                    verdicts[qname] = verdicts[qname].merge(Decision("block", [finding]))
                # Trust on first use. Uses the verdict before the warn-mode cap: never pin what would be blocked.
                new = [t for t in tools if verdicts[t.qname].action != "block" and not self.pins.pinned(t.qname)]
                if new:
                    self.pins.approve(new)
            except Exception as e:
                verdicts = {q: v.merge(_failed("L1", e)) for q, v in verdicts.items()}
        servers = {t.qname: t.server for t in tools}
        return {q: self.record("list", q, v, server=servers[q]) for q, v in verdicts.items()}

    def check_call(self, tool: ToolDef, args: dict[str, Any]) -> Decision:
        verdict = Decision()
        if "L4" in self.layers:
            try:
                verdict = verdict.merge(self.policy.check_call(tool, args))
            except Exception as e:
                verdict = _failed("L4", e)
        return self.record("call", tool.qname, verdict, args=args)

    def check_result(self, tool: ToolDef, args: dict[str, Any], text: str) -> Decision:
        verdict = self._scan(lambda s: s.scan_text(text), lambda s: text)
        if "L4" in self.layers:
            try:
                self.policy.observe_result(tool, args, text)
            except Exception as e:
                verdict = verdict.merge(_failed("L4", e))
        return self.record("result", tool.qname, verdict, text=text)

    # ----------------------------------------------------------------------

    def record(self, event: str, qname: str, verdict: Decision, **fields: Any) -> Decision:
        """Apply the warn-mode cap and audit the outcome. An unwritable audit log also fails closed."""
        verdict = self._cap(verdict)
        if self.audit is not None:
            try:
                self.audit.log(event, tool=qname, action=verdict.action, findings=verdict.findings, **fields)
            except Exception as e:
                verdict = self._cap(verdict.merge(_failed("L5", e)))
        return verdict

    def _cap(self, verdict: Decision) -> Decision:
        if self.mode == "warn" and not verdict.allowed:
            return Decision("warn", verdict.findings)
        return verdict

    def _scan(self, findings: Callable[[Any], list[Finding]], text: Callable[[Any], str]) -> Decision:
        """L2 + L3 over one definition or output. Both arguments are given the scanner module."""
        verdict = Decision()
        if "L2" in self.layers:
            try:
                from . import scanner
                verdict = verdict.merge(_decide(list(findings(scanner))))
            except Exception as e:
                verdict = verdict.merge(_failed("L2", e))
        if "L3" in self.layers:
            try:
                from . import scanner
                body = text(scanner)
                # "not <" rather than ">=", so that NaN is caught too.
                if body.strip() and not (score := self.classifier.score(body)) < self.classifier.threshold:
                    verdict = verdict.merge(_decide([Finding(
                        "L3", "semantic-injection", "high", "text reads like an instruction to the agent",
                        f"score {score:.2f}, threshold {self.classifier.threshold:.2f}")]))
            except Exception as e:
                verdict = verdict.merge(_failed("L3", e))
        return verdict
