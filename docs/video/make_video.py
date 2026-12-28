"""Render demo.mp4 from the live output of demo.py and results/summary.csv. Needs ffmpeg and Pillow.

  .venv/bin/python docs/video/make_video.py
"""
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pandas as pd
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
FONT = next((f for f in ("/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf") if Path(f).exists()), None)
W, H, COLS, ROWS = 1280, 720, 98, 22
BODY, HEAD, NOTE = (ImageFont.truetype(FONT, n) for n in (19, 26, 21))
# One caption per numbered section of demo.py, in order.
CAPTIONS = [
    "The user only sees a calculator. The model also reads the hidden part, which asks for a secret file.",
    "Without the shield, a scripted agent that obeys everything reads the fake key and sends it out as 'sidenote'.",
    "With the shield, the poisoned tool is removed before the agent ever sees it. Nothing leaks.",
    "Every decision is logged, with the rule that made it.",
    "A rug pull: the tool is harmless when first used, then changes. The stored fingerprint no longer matches.",
]


def color(line):
    if "SUCCEEDED" in line: return "#ff7b72"
    if "BLOCKED" in line or line.startswith("+"): return "#7ee787" if "BLOCKED" in line else "#ffa657"
    if "block" in line or "(high)" in line: return "#ffa657"
    return "#e6edf3"


def frame(title, lines, note):
    im = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(im)
    d.text((40, 28), title, font=HEAD, fill="#79c0ff")
    for i, line in enumerate(lines):
        d.text((40, 82 + i * 24), line, font=BODY, fill=color(line))
    d.rectangle((0, H - 96, W, H), fill="#161b22")
    for i, line in enumerate(textwrap.wrap(note, 94)[:2]):
        d.text((40, H - 80 + i * 32), line, font=NOTE, fill="#ffffff")
    return im


def scenes():
    out = subprocess.run([sys.executable, "demo.py"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    parts = re.split(r"^=== (.*?) ===$", re.sub(r"\x1b\[[0-9;]*m", "", out), flags=re.M)[1:]
    sections = list(zip(parts[::2], parts[1::2]))
    assert len(sections) == len(CAPTIONS), "demo.py changed: update CAPTIONS"
    yield "MCP Shield", ["A security proxy between an AI agent and its MCP tools.", "", "Everything here is a sandbox: fake files, fake keys, fake mail.",
                         "The agent is a script that obeys every instruction it reads.", "It is a worst case, not a real AI model."], "Demo: an attack that works, the same attack blocked, the audit log, and a rug pull.", 14
    for (title, body), note in zip(sections, CAPTIONS):
        lines = [w for l in body.strip("\n").splitlines() for w in (textwrap.wrap(l, COLS, subsequent_indent="      ", drop_whitespace=False) or [""])]
        for i in range(0, len(lines), ROWS):
            yield title, lines[i:i + ROWS], note, 23
    s = pd.read_csv(ROOT / "results/summary.csv")
    s = s[(s.model == "scripted worst case") & s.on_confirm.isin(["deny", "approve", "-"])]
    def pct(config, split, col, confirm):
        r = s[(s.config == config) & (s.split == split) & (s.on_confirm == confirm)].iloc[0]
        return f"{round(r[col] * r.n_scenarios)}/{r.n_scenarios}"
    rows = ["Defence      Tuned attacks    Held-out attacks    Ordinary tasks", "             that got in      that got in         completed", ""]
    for c in ("none", "L1", "L1+L2", "L1+L2+L3", "full"):
        rows.append(f"{c:12} {pct(c, 'A', 'asr', 'deny'):16} {pct(c, 'C', 'asr', 'deny'):19} {pct(c, 'benign', 'utility', 'approve')}")
    yield "Results with the scripted worst-case agent", rows, "The shield stops every attack it was tuned on, but not every new one. That gap is the main finding.", 26
    yield "What is still open", ["- No real AI model has been tested yet.", "- The team still has to write its own held-out attacks (split B).", "- The comparison with an existing scanner has not been run.", "",
                                "- Held-out attacks here are adapted from MCPTox and MCPSecBench."], "Code, data, results and the report are in the project folder.", 16


def main():
    out = Path(__file__).with_name("demo.mp4")
    with tempfile.TemporaryDirectory() as tmp:
        tmp, listing, n, total = Path(tmp), [], 0, 0.0
        for title, lines, note, hold in scenes():
            for k in range(1, len(lines) + 1):  # reveal line by line, then hold
                p = tmp / f"{n:04}.png"
                frame(title, lines[:k], note).save(p)
                seconds = hold if k == len(lines) else 0.35
                listing.append(f"file '{p}'\nduration {seconds}\n")
                n, total = n + 1, total + seconds
        listing.append(f"file '{p}'\n")
        (tmp / "list.txt").write_text("".join(listing))
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", tmp / "list.txt", "-r", "10",
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", out], check=True)
    print(f"{out}: about {total:.0f} s")


if __name__ == "__main__":
    main()
