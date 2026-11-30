#!/usr/bin/env python3
"""
Access control posture dashboard.

Reads the evidence pack produced by Export-IamEvidence and renders a
self-contained HTML dashboard for two audiences at once:

  - A control owner or auditor, who needs the per-control pass/fail position
    and a route from a framework reference to the finding that evidences it.
  - A non-technical stakeholder, who needs to know whether the position is
    improving and what the remaining exposure is.

Deliberately uses only the Python standard library. A dashboard that requires
a virtualenv and four packages is a dashboard nobody regenerates, and the whole
point is that it is cheap enough to run after every campaign.

Usage:
    python generate_dashboard.py                      # newest evidence pack
    python generate_dashboard.py --evidence <dir>     # a specific pack
    python generate_dashboard.py --output report.html
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

SEVERITY_COLOR = {
    "Critical": "#b4232c",
    "High": "#c8651a",
    "Medium": "#b58a14",
    "Low": "#3d7a9e",
    "Informational": "#6b7280",
}


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def newest_evidence_dir(reports_dir: Path) -> Path | None:
    if not reports_dir.is_dir():
        return None
    candidates = [d for d in reports_dir.iterdir() if d.is_dir() and (d / "MANIFEST.json").is_file()]
    if not candidates:
        return None
    return max(candidates, key=lambda d: d.name)


def read_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def read_json(path: Path):
    if not path.is_file():
        return None
    with path.open(encoding="utf-8-sig") as fh:
        return json.load(fh)


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


# --------------------------------------------------------------------------
# Chart helpers: inline SVG, no JavaScript, no external assets.
# --------------------------------------------------------------------------

def split_label(label: str, limit: int = 22) -> list[str]:
    """Break a CamelCase category name onto at most two lines.

    Category names like UnownedServiceAccount are too long for a single-line
    chart label and get visually clipped, which makes the chart unreadable
    exactly where it matters. Splitting on the word boundaries the name already
    has keeps it legible without inventing abbreviations.
    """
    if len(label) <= limit:
        return [label]

    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z]*|[a-z]+|\d+|[^A-Za-z0-9]+", label) or [label]

    lines, current = [], ""
    for w in words:
        if current and len(current) + len(w) > limit:
            lines.append(current)
            current = w
        else:
            current += w
    if current:
        lines.append(current)

    if len(lines) > 2:
        lines = [lines[0], lines[1][: limit - 1] + "…"]
    return lines


def bar_chart(data: list[tuple[str, int]], colors: dict[str, str] | None = None,
              width: int = 460, bar_height: int = 26, gap: int = 10,
              label_width: int = 168) -> str:
    if not data:
        return '<p class="empty">No data.</p>'

    peak = max((v for _, v in data), default=0) or 1
    track = width - label_width - 52
    rows = [(split_label(lbl), lbl, val) for lbl, val in data]

    # Two-line labels need a taller row, or the text collides with the bar below.
    heights = [max(bar_height, 15 * len(lines) + 8) for lines, _, _ in rows]
    total = sum(h + gap for h in heights)

    parts = [f'<svg viewBox="0 0 {width} {total}" role="img" class="chart">']
    y = 0
    for (lines, raw, value), row_h in zip(rows, heights):
        bar_w = max(2, int((value / peak) * track))
        colour = (colors or {}).get(raw, "#3d7a9e")
        bar_y = y + (row_h - bar_height) / 2

        for n, line in enumerate(lines):
            ty = y + row_h / 2 - (len(lines) - 1) * 7.5 + n * 15 + 4
            parts.append(f'<text x="0" y="{ty:.0f}" class="bar-label">{esc(line)}</text>')

        parts.append(
            f'<rect x="{label_width}" y="{bar_y:.0f}" width="{bar_w}" '
            f'height="{bar_height}" rx="3" fill="{colour}"><title>'
            f'{esc(raw)}: {value}</title></rect>'
            f'<text x="{label_width + bar_w + 8}" y="{bar_y + bar_height * 0.68:.0f}" '
            f'class="bar-value">{value}</text>'
        )
        y += row_h + gap

    parts.append("</svg>")
    return "".join(parts)


def donut(passed: int, failed: int, size: int = 150) -> str:
    total = passed + failed
    if total == 0:
        return '<p class="empty">No control tests recorded.</p>'

    radius = size / 2 - 16
    circumference = 2 * 3.14159265 * radius
    pass_len = circumference * (passed / total)
    centre = size / 2

    return (
        f'<svg viewBox="0 0 {size} {size}" class="donut" role="img">'
        f'<circle cx="{centre}" cy="{centre}" r="{radius}" fill="none" '
        f'stroke="#b4232c" stroke-width="18"></circle>'
        f'<circle cx="{centre}" cy="{centre}" r="{radius}" fill="none" '
        f'stroke="#2f7a4d" stroke-width="18" '
        f'stroke-dasharray="{pass_len:.2f} {circumference:.2f}" '
        f'transform="rotate(-90 {centre} {centre})"></circle>'
        f'<text x="{centre}" y="{centre - 2}" class="donut-num">{passed}/{total}</text>'
        f'<text x="{centre}" y="{centre + 16}" class="donut-cap">passing</text>'
        "</svg>"
    )


# --------------------------------------------------------------------------

def build_html(evidence_dir: Path) -> str:
    manifest = read_json(evidence_dir / "MANIFEST.json") or {}
    controls = read_csv(evidence_dir / "control-test-results.csv")
    findings = read_csv(evidence_dir / "findings-register.csv")
    inventory = read_csv(evidence_dir / "entitlement-inventory.csv")
    campaigns = read_csv(evidence_dir / "campaign-summary.csv")

    summary = manifest.get("summary", {}) or {}
    audit = manifest.get("auditTrail", {}) or {}

    sev_counts = Counter(f.get("Severity", "Unknown") for f in findings)
    sev_data = [(s, sev_counts.get(s, 0)) for s in SEVERITY_ORDER if sev_counts.get(s, 0)]

    cat_counts = Counter(f.get("Category", "Unknown") for f in findings)
    cat_data = sorted(cat_counts.items(), key=lambda kv: -kv[1])[:10]

    dept_counts = Counter(
        f.get("Department") or "(unassigned)"
        for f in findings
        if f.get("Severity") in ("Critical", "High")
    )
    dept_data = sorted(dept_counts.items(), key=lambda kv: -kv[1])[:8]

    passed = sum(1 for c in controls if c.get("Status") == "Pass")
    failed = sum(1 for c in controls if c.get("Status") == "Fail")

    # Entitlement inventory statistics
    enabled_accounts = {r["Account"] for r in inventory if r.get("Enabled", "").lower() == "true"}
    privileged_rows = [r for r in inventory if r.get("Privileged", "").lower() == "true"]
    privileged_accounts = {r["Account"] for r in privileged_rows}
    by_system = Counter(r.get("System", "Unknown") for r in inventory)

    # Framework coverage, derived from the control results themselves
    framework_rows = []
    for col, label in (("Iso27001", "ISO/IEC 27001:2022"), ("Nist80053", "NIST SP 800-53 r5"), ("Soc2", "SOC 2 TSC")):
        refs = defaultdict(list)
        for c in controls:
            for ref in [x.strip() for x in (c.get(col) or "").split(";") if x.strip()]:
                refs[ref].append((c.get("ControlTestId"), c.get("Status")))
        framework_rows.append((label, sorted(refs.items())))

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    as_of = manifest.get("referenceDate", evidence_dir.name)

    chain_ok = bool(audit.get("chainIntact"))
    chain_class = "ok" if chain_ok else "bad"
    chain_text = "Intact" if chain_ok else "BROKEN"

    crit = int(summary.get("criticalFindings") or 0)
    high = int(summary.get("highFindings") or 0)

    # ---------------------------------------------------------------- markup
    out: list[str] = []
    add = out.append

    add(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access Control Posture - {esc(as_of)}</title>
<style>
  :root {{
    --bg: #f6f7f9; --panel: #ffffff; --ink: #1d2430; --muted: #5b6471;
    --line: #dfe3e9; --accent: #1f4f73;
    --ok: #2f7a4d; --bad: #b4232c; --warn: #c8651a;
  }}
  @media (prefers-color-scheme: dark) {{
    :root:not([data-theme="light"]) {{
      --bg: #11151b; --panel: #171d26; --ink: #e6e9ee; --muted: #9aa4b2;
      --line: #27303d; --accent: #7fb3d9;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; background: var(--bg); color: var(--ink);
    font: 15px/1.55 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 32px 16px 72px; }}
  header h1 {{ margin: 0 0 4px; font-size: 25px; letter-spacing: -0.01em; }}
  header p {{ margin: 0; color: var(--muted); font-size: 14px; }}
  .grid {{ display: grid; gap: 16px; }}
  .kpis {{ grid-template-columns: repeat(auto-fit, minmax(168px, 1fr)); margin: 26px 0; }}
  .cols {{ grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); }}
  .card {{
    background: var(--panel); border: 1px solid var(--line);
    border-radius: 10px; padding: 18px;
  }}
  .card h2 {{ margin: 0 0 14px; font-size: 13px; text-transform: uppercase;
             letter-spacing: 0.06em; color: var(--muted); font-weight: 600; }}
  .kpi .n {{ font-size: 30px; font-weight: 650; line-height: 1.1; }}
  .kpi .l {{ font-size: 12.5px; color: var(--muted); margin-top: 3px; }}
  .ok {{ color: var(--ok); }} .bad {{ color: var(--bad); }} .warn {{ color: var(--warn); }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13.5px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--line);
            vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; font-size: 12px;
        text-transform: uppercase; letter-spacing: 0.04em; }}
  tbody tr:last-child td {{ border-bottom: none; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; }}
  .pill {{ display: inline-block; padding: 1px 8px; border-radius: 999px;
           font-size: 11.5px; font-weight: 600; color: #fff; white-space: nowrap; }}
  .chart {{ width: 100%; height: auto; }}
  .bar-label {{ font-size: 12px; fill: var(--ink); }}
  .bar-value {{ font-size: 12px; fill: var(--muted); }}
  .donut {{ width: 150px; height: 150px; display: block; margin: 0 auto; }}
  .donut-num {{ font-size: 21px; font-weight: 650; fill: var(--ink);
                text-anchor: middle; }}
  .donut-cap {{ font-size: 11px; fill: var(--muted); text-anchor: middle; }}
  .empty {{ color: var(--muted); font-size: 13px; font-style: italic; }}
  .note {{ color: var(--muted); font-size: 12.5px; margin-top: 12px; }}
  footer {{ margin-top: 30px; color: var(--muted); font-size: 12px;
            border-top: 1px solid var(--line); padding-top: 14px; }}
  @media (max-width: 560px) {{ .wrap {{ padding: 20px 16px 56px; }} }}
</style></head><body><div class="wrap">""")

    add(f"""<header>
  <h1>Access Control Posture</h1>
  <p>cyberlab.local &middot; as at {esc(as_of)} &middot; provider: {esc(manifest.get('provider','-'))}
     &middot; generated {esc(generated)}</p>
</header>""")

    # KPI row
    add('<div class="grid kpis">')
    for value, label, cls in [
        (summary.get("controlTestsRun", len(controls)), "Control tests run", ""),
        (f'{passed}/{passed+failed}', "Controls passing", "ok" if failed == 0 else "warn"),
        (crit, "Critical findings", "bad" if crit else "ok"),
        (high, "High findings", "warn" if high else "ok"),
        (len(enabled_accounts), "Enabled accounts", ""),
        (len(privileged_accounts), "Privileged holders", "warn" if privileged_accounts else ""),
    ]:
        add(f'<div class="card kpi"><div class="n {cls}">{esc(value)}</div>'
            f'<div class="l">{esc(label)}</div></div>')
    add("</div>")

    # Charts
    add('<div class="grid cols">')
    add(f'<div class="card"><h2>Control test results</h2>{donut(passed, failed)}'
        f'<p class="note">A control is reported as failing where it produced at least one '
        f'actionable finding. Informational findings, such as risk-accepted conflicts, '
        f'do not fail a control.</p></div>')
    add(f'<div class="card"><h2>Findings by severity</h2>'
        f'{bar_chart(sev_data, SEVERITY_COLOR)}</div>')
    add(f'<div class="card"><h2>Findings by category</h2>{bar_chart(cat_data)}</div>')
    add(f'<div class="card"><h2>Critical &amp; high by department</h2>'
        f'{bar_chart(dept_data)}</div>')
    add("</div>")

    # Control results table
    add('<div class="card" style="margin-top:16px"><h2>Control test detail</h2><table>'
        '<thead><tr><th>ID</th><th>Control test</th><th>Cadence</th><th>Status</th>'
        '<th>Findings</th><th>ISO/IEC 27001:2022</th></tr></thead><tbody>')
    for c in controls:
        status = c.get("Status", "")
        colour = {"Pass": "#2f7a4d", "Fail": "#b4232c"}.get(status, "#6b7280")
        add(f'<tr><td><code>{esc(c.get("ControlTestId"))}</code></td>'
            f'<td>{esc(c.get("Name"))}</td><td>{esc(c.get("Frequency"))}</td>'
            f'<td><span class="pill" style="background:{colour}">{esc(status)}</span></td>'
            f'<td>{esc(c.get("FindingCount"))}'
            + (f' <span class="bad">({esc(c.get("CriticalCount"))} critical)</span>'
               if (c.get("CriticalCount") or "0") != "0" else "")
            + f'</td><td><code>{esc(c.get("Iso27001"))}</code></td></tr>')
    add("</tbody></table></div>")

    # Top findings
    ranked = sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.index(f["Severity"]) if f.get("Severity") in SEVERITY_ORDER else 99,
    )[:18]

    add('<div class="card" style="margin-top:16px"><h2>Highest-severity open findings</h2><table>'
        '<thead><tr><th>Severity</th><th>Account</th><th>Finding</th>'
        '<th>Recommendation</th></tr></thead><tbody>')
    for f in ranked:
        sev = f.get("Severity", "")
        add(f'<tr><td><span class="pill" style="background:{SEVERITY_COLOR.get(sev,"#6b7280")}">'
            f'{esc(sev)}</span></td>'
            f'<td><code>{esc(f.get("Account") or "-")}</code><br>'
            f'<span class="l" style="color:var(--muted);font-size:12px">{esc(f.get("Department") or "")}</span></td>'
            f'<td>{esc(f.get("Summary"))}</td>'
            f'<td style="color:var(--muted)">{esc(f.get("Recommendation"))}</td></tr>')
    add("</tbody></table></div>")

    # Campaigns
    if campaigns:
        add('<div class="card" style="margin-top:16px"><h2>Access review campaigns</h2><table>'
            '<thead><tr><th>Campaign</th><th>Scope</th><th>Status</th><th>Lines</th>'
            '<th>Approved</th><th>Revoked</th><th>Executed</th><th>Response rate</th>'
            '</tr></thead><tbody>')
        for c in campaigns:
            rate = c.get("ResponseRatePct") or "-"
            add(f'<tr><td><code>{esc(c.get("CampaignId"))}</code><br>{esc(c.get("Name"))}</td>'
                f'<td>{esc(c.get("Scope"))}</td><td>{esc(c.get("Status"))}</td>'
                f'<td>{esc(c.get("TotalItems"))}</td><td>{esc(c.get("Approved"))}</td>'
                f'<td>{esc(c.get("Revoked"))}</td>'
                f'<td>{esc(c.get("RevocationsExecuted"))}</td><td>{esc(rate)}%</td></tr>')
        add('</tbody></table><p class="note">Executed is the count of revoke decisions actually '
            'applied to the directory. A gap between Revoked and Executed is a finding in '
            'itself: the review was performed but the access was not removed.</p></div>')

    # Inventory + framework coverage
    add('<div class="grid cols" style="margin-top:16px">')
    add('<div class="card"><h2>Entitlements by system</h2>'
        + bar_chart(sorted(by_system.items(), key=lambda kv: -kv[1]))
        + f'<p class="note">{len(inventory)} entitlement assignments across '
          f'{len({r["Account"] for r in inventory})} accounts.</p></div>')

    add('<div class="card"><h2>Evidence integrity</h2><table><tbody>'
        f'<tr><th>Audit records</th><td>{esc(audit.get("recordCount","-"))}</td></tr>'
        f'<tr><th>Hash chain</th><td class="{chain_class}"><strong>{chain_text}</strong></td></tr>'
        f'<tr><th>Algorithm</th><td>{esc(manifest.get("hashAlgorithm","SHA256"))}</td></tr>'
        f'<tr><th>Artifacts</th><td>{len(manifest.get("artifacts", []))}</td></tr>'
        f'<tr><th>Generated by</th><td><code>{esc(manifest.get("generatedBy","-"))}</code></td></tr>'
        '</tbody></table>'
        '<p class="note">Each audit record embeds the hash of its predecessor. A record '
        'cannot be altered or removed without breaking every hash that follows it.</p></div>')
    add("</div>")

    # Framework coverage
    add('<div class="card" style="margin-top:16px"><h2>Framework coverage</h2>')
    for label, refs in framework_rows:
        add(f"<h3 style='font-size:13.5px;margin:14px 0 6px'>{esc(label)}</h3><table>"
            "<thead><tr><th>Requirement</th><th>Evidenced by</th><th>Status</th></tr></thead><tbody>")
        for ref, tests in refs:
            ids = ", ".join(t[0] for t in tests)
            worst = "Fail" if any(t[1] == "Fail" for t in tests) else "Pass"
            colour = "#b4232c" if worst == "Fail" else "#2f7a4d"
            add(f'<tr><td><code>{esc(ref)}</code></td><td>{esc(ids)}</td>'
                f'<td><span class="pill" style="background:{colour}">{worst}</span></td></tr>')
        add("</tbody></table>")
    add("</div>")

    add(f"""<footer>
  Generated from <code>{esc(evidence_dir.name)}</code> by
  <code>src/python/generate_dashboard.py</code>.
  This is a simulation lab; all personal data is fictional.
</footer></div></body></html>""")

    return "".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--evidence", type=Path, help="Evidence pack directory")
    parser.add_argument("--output", type=Path, help="Output HTML path")
    args = parser.parse_args()

    root = repo_root()
    evidence_dir = args.evidence or newest_evidence_dir(root / "evidence" / "reports")

    if not evidence_dir or not evidence_dir.is_dir():
        print("No evidence pack found. Run Export-IamEvidence first:", file=sys.stderr)
        print("    Import-Module ./src/powershell/IAMLab/IAMLab.psd1", file=sys.stderr)
        print("    Export-IamEvidence", file=sys.stderr)
        return 1

    output = args.output or (evidence_dir / "access-control-dashboard.html")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(build_html(evidence_dir), encoding="utf-8")

    print(f"Dashboard written to: {output}")
    print(f"  Source evidence pack: {evidence_dir}")
    print(f"  Size: {output.stat().st_size / 1024:.1f} KB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
