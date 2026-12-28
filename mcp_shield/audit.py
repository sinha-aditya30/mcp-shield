"""L5: append-only JSONL audit log. Logged values are attacker-controlled."""
from __future__ import annotations

import dataclasses
import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

MAX_TEXT = 500
MAX_EVIDENCE = 4000  # larger so a rug-pull diff still shows what changed
MAX_ITEMS = 100
MAX_DEPTH = 8


def _clip(text: str, limit: int) -> str:
    text = text.encode("utf-8", "replace").decode("utf-8")  # lone surrogates break readers
    return text if len(text) <= limit else text[:limit] + "...[truncated]"


def _safe(value: Any, limit: int = MAX_TEXT, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return _clip(value, limit)
    if depth < MAX_DEPTH:
        if dataclasses.is_dataclass(value) and not isinstance(value, type):
            value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
        if isinstance(value, dict):
            return {
                _clip(str(k), MAX_TEXT): _safe(v, MAX_EVIDENCE if k == "evidence" else MAX_TEXT, depth + 1)
                for k, v in list(value.items())[:MAX_ITEMS]
            }
        if isinstance(value, (list, tuple, set, frozenset)):
            return [_safe(v, limit, depth + 1) for v in list(value)[:MAX_ITEMS]]
    try:
        return _clip(repr(value), limit)
    except Exception:
        return f"<unprintable {type(value).__name__}>"


class AuditLog:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Terminate a line torn by an earlier crash so it cannot swallow the next record.
        if self.path.exists() and self.path.stat().st_size:
            with self.path.open("rb") as f:
                f.seek(-1, os.SEEK_END)
                torn = f.read(1) != b"\n"
            if torn:
                self._append(b"\n")

    def _append(self, data: bytes) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
            while data:
                data = data[os.write(fd, data):]
        finally:
            os.close(fd)

    def log(self, event: str, /, **fields: Any) -> None:
        record = _safe(fields)
        record = {**record, "ts": datetime.now(timezone.utc).isoformat(), "event": _safe(event)}
        # json.dumps (ensure_ascii) escapes every newline, so one record is always one line.
        self._append((json.dumps(record) + "\n").encode("ascii"))


def read(path: str | os.PathLike) -> Iterator[dict]:
    """Yield records, skipping torn or unparseable lines."""
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(record, dict):
                yield record
