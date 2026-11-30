#!/usr/bin/env python3
"""
Render captured console output as a terminal-styled HTML page.

Used to produce the proof screenshots in docs/screenshots/. The text is the
real, unedited output of the scripts; this only adds a window frame and colour
so it is legible in a README rather than a wall of grey.

Colouring is applied by pattern, reproducing what the console actually shows,
because redirecting PowerShell output to a file discards the Write-Host colours.

Usage:
    python render_terminal.py <input.txt> <output.html> --title "..."
"""

from __future__ import annotations

import argparse
import html
import re
from pathlib import Path

RULES = [
    (re.compile(r"^=+$"), "rule"),
    (re.compile(r"^\s{2}\d+\.\s"), "head"),
    (re.compile(r"^\s*\[\+\]"), "pass"),
    (re.compile(r"^\s*\[-\]"), "fail"),
    (re.compile(r"^\s*\[Critical\]"), "crit"),
    (re.compile(r"Tests Passed: \d+, Failed: 0"), "pass"),
    (re.compile(r"^TESTS:|^RESULT:"), "pass"),
    (re.compile(r"Critical\b"), "crit"),
    (re.compile(r"^\s*(Describing|Context)\b"), "head"),
    (re.compile(r"^WARNING:"), "warn"),
    (re.compile(r"^PS>"), "prompt"),
    (re.compile(r"\bINTACT\b|\bTrue\b"), "ok"),
    (re.compile(r"^\s*(Revoked by reviewer|Risk flagged|Left undecided)"), "warn"),
    (re.compile(r"^\s*(Closed|Critical before)"), "ok"),
    (re.compile(r"^Demo complete\.|^Dashboard written"), "ok"),
]


def classify(line: str) -> str:
    for pattern, cls in RULES:
        if pattern.search(line):
            return cls
    return ""


def render(text: str, title: str) -> str:
    lines = text.replace("﻿", "").replace("\r\n", "\n").rstrip().split("\n")

    # Trim long runs of blank lines so the image is not mostly whitespace.
    trimmed: list[str] = []
    blanks = 0
    for ln in lines:
        if ln.strip():
            blanks = 0
            trimmed.append(ln)
        else:
            blanks += 1
            if blanks <= 1:
                trimmed.append(ln)

    body = "\n".join(
        f'<span class="{c}">{html.escape(ln) or "&nbsp;"}</span>'
        if (c := classify(ln))
        else (html.escape(ln) or "&nbsp;")
        for ln in trimmed
    )

    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
  body {{ margin: 0; padding: 26px; background: #0d1117;
          font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; }}
  .win {{ background: #11161d; border: 1px solid #262d38; border-radius: 9px;
          overflow: hidden; box-shadow: 0 10px 34px rgba(0,0,0,.5); }}
  .bar {{ background: #1a2029; padding: 9px 14px; display: flex; align-items: center;
          gap: 8px; border-bottom: 1px solid #262d38; }}
  .dot {{ width: 11px; height: 11px; border-radius: 50%; }}
  .t {{ color: #8b949e; font-size: 12.5px; margin-left: 9px; }}
  pre {{ margin: 0; padding: 17px 20px; color: #c9d1d9; font-size: 12.6px;
         line-height: 1.5; white-space: pre; }}
  .rule   {{ color: #2f81b7; }}
  .head   {{ color: #58a6ff; font-weight: 600; }}
  .pass,.ok {{ color: #56d364; }}
  .fail,.crit {{ color: #f85149; }}
  .warn   {{ color: #e3b341; }}
  .prompt {{ color: #d2a8ff; }}
</style></head><body>
<div class="win">
  <div class="bar">
    <span class="dot" style="background:#ff5f57"></span>
    <span class="dot" style="background:#febc2e"></span>
    <span class="dot" style="background:#28c840"></span>
    <span class="t">{html.escape(title)}</span>
  </div>
  <pre>{body}</pre>
</div></body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--title", default="PowerShell")
    a = ap.parse_args()

    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(
        render(a.input.read_text(encoding="utf-8-sig", errors="replace"), a.title),
        encoding="utf-8",
    )
    print(f"{a.output}  ({a.output.stat().st_size / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
