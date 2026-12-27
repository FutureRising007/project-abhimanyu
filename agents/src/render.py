"""Bare render for the vertical slice: a console summary + a standalone HTML report.

The real dashboard (Kill-Chain Swimlane / Swarm Hive / X-Ray) is Phase 7; this is
the Phase-1 "single page listing the finding with its evidence".
"""
from __future__ import annotations

import html
from pathlib import Path
from typing import Any

_BADGE = {"confirmed": ("#dc2626", "CONFIRMED"), "potential": ("#f59e0b", "POTENTIAL")}


def console_summary(scan_id: str, target: str, findings: list[dict[str, Any]]) -> str:
    lines = [f"\nSCAN {scan_id}  target={target}", f"findings: {len(findings)}"]
    for f in findings:
        o = f.get("oracle_result") if isinstance(f.get("oracle_result"), dict) else {}
        lines.append(
            f"  [{f['confidence'].upper():9}] {f['type']:18} {f['squad']:10} "
            f"{(f.get('location') or {}).get('endpoint') or ''}  "
            f"oracle={o.get('oracle') or '-'}:{o.get('verdict') or '-'}"
        )
    return "\n".join(lines)


def write_html(scan_id: str, target: str, findings: list[dict[str, Any]], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cards = []
    for f in findings:
        color, label = _BADGE.get(f["confidence"], ("#64748b", f["confidence"].upper()))
        loc = f.get("location") if isinstance(f.get("location"), dict) else {}
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        o = f.get("oracle_result") if isinstance(f.get("oracle_result"), dict) else {}
        cards.append(f"""
        <div class="card">
          <div class="head">
            <span class="badge" style="background:{color}">{label}</span>
            <span class="type">{html.escape(str(f['type'] or ''))}</span>
            <span class="squad">{html.escape(str(f['squad'] or ''))}</span>
            <span class="owasp">{html.escape(str(f.get('owasp_ref') or ''))}</span>
          </div>
          <div class="loc">{html.escape(str(loc.get('endpoint') or ''))} &middot; {html.escape(str(loc.get('host') or ''))}</div>
          <div class="oracle">oracle <b>{html.escape(str(o.get('oracle') or ''))}</b> &rarr;
            <b style="color:{color}">{html.escape(str(o.get('verdict') or ''))}</b>
            — {html.escape(str(o.get('detail') or ''))}</div>
          <div class="note">{html.escape(ev.get('notes') or '')}</div>
          <details><summary>Request</summary><pre>{html.escape(ev.get('request') or '')}</pre></details>
          <details><summary>Response</summary><pre>{html.escape(ev.get('response') or '')}</pre></details>
        </div>""")

    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Abhimanyu — scan {scan_id[:8]}</title>
<style>
  body{{background:#0b0f17;color:#e5e7eb;font:14px/1.5 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:32px}}
  h1{{font-size:18px;margin:0 0 4px}} .sub{{color:#94a3b8;margin-bottom:24px}}
  .card{{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:16px;margin-bottom:16px}}
  .head{{display:flex;gap:10px;align-items:center;margin-bottom:6px}}
  .badge{{color:#fff;font-weight:700;padding:2px 8px;border-radius:999px;font-size:11px;letter-spacing:.5px}}
  .type{{font-weight:700}} .squad{{color:#38bdf8}} .owasp{{color:#64748b;margin-left:auto;font-size:12px}}
  .loc{{color:#cbd5e1;margin-bottom:6px}} .oracle{{color:#a7f3d0;margin-bottom:6px}}
  .note{{color:#e5e7eb;margin:8px 0}}
  details{{margin-top:8px}} summary{{cursor:pointer;color:#93c5fd}}
  pre{{background:#0b0f17;border:1px solid #1f2937;border-radius:8px;padding:12px;overflow:auto;white-space:pre-wrap}}
</style></head><body>
  <h1>Abhimanyu — An Autonomous red-team swarm — scan report</h1>
  <div class="sub">scan {scan_id} &middot; target {html.escape(target)} &middot; {len(findings)} finding(s) &middot; discovery &amp; proof only</div>
  {''.join(cards) or '<div class="sub">No findings.</div>'}
</body></html>"""
    path = out_dir / f"scan-{scan_id[:8]}.html"
    path.write_text(doc, encoding="utf-8")
    return path
