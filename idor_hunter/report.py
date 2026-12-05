"""
Turn captured run results into a shareable Markdown findings report.

Used by the GUI's 'Save report' button and runnable on its own against the JSON
files the engine drops in evidence/:

    python -m idor_hunter.report            # newest run per flaw, from evidence/
    python -m idor_hunter.report out.md
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from .cvss import Metrics

_VERDICT_MARK = {"OPEN": "🔴 OPEN", "CLOSED": "🟢 CLOSED",
                 "UNKNOWN": "🟡 UNKNOWN", "SKIPPED": "⚪ SKIPPED", "ERROR": "🟠 ERROR"}


def _score(vector: str) -> tuple[float, str]:
    try:
        m = Metrics.from_vector(vector)
        return m.base_score(), m.severity()
    except Exception:
        return 0.0, "None"


def results_to_markdown(results: list[dict], target: str = "") -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    opens = sum(1 for r in results if r.get("verdict") == "OPEN")
    out: list[str] = []
    out.append("# Shutterbox — IDOR Red Team Findings\n")
    out.append(f"_Generated {now} by ShutterBox Red Team · IDOR Hunter_\n")
    if target:
        out.append(f"**Target:** {target}\n")
    out.append(f"**Findings:** {len(results)} tested · **{opens} OPEN**\n")
    out.append("> Authorized testing of the owner's own deliberately vulnerable lab.\n")

    # summary table
    out.append("\n## Summary\n")
    out.append("| Flaw | Verdict | CVSS | Severity | Endpoint |")
    out.append("|---|---|---|---|---|")
    for r in results:
        score, sev = _score(r.get("cvss_vector", ""))
        out.append(f"| {r.get('flaw_id')} · {r.get('flaw_name','')} "
                   f"| {_VERDICT_MARK.get(r.get('verdict'), r.get('verdict'))} "
                   f"| {score:.1f} | {sev} "
                   f"| `{r.get('method','GET')} {r.get('api_url','')}` |")

    # details
    out.append("\n## Findings\n")
    for r in results:
        score, sev = _score(r.get("cvss_vector", ""))
        out.append(f"### {r.get('flaw_id')} — {r.get('flaw_name','')}\n")
        out.append(f"- **Verdict:** {_VERDICT_MARK.get(r.get('verdict'), r.get('verdict'))}")
        out.append(f"- **CVSS v3.1:** {score:.1f} ({sev}) — `{r.get('cvss_vector','')}`")
        out.append(f"- **Request:** `{r.get('method','GET')} {r.get('api_url','')}`"
                   f" → HTTP {r.get('http_status')}")
        out.append(f"- **Acting as:** {r.get('attacker','?')} "
                   f"(id {r.get('attacker_id')})")
        out.append(f"- **Assessment:** {r.get('reason','')}\n")

        loot = r.get("loot") or []
        if loot:
            out.append("**Exposed / looted data**\n")
            for s in loot:
                out.append(f"- `{s}`")
            out.append("")
        msgs = r.get("messages") or []
        if msgs:
            out.append("**Captured messages**\n")
            for m in msgs:
                out.append(f"- **{m.get('from')}:** {m.get('body')}")
            out.append("")
        raw = (r.get("raw_response") or "").strip()
        if raw:
            snippet = raw if len(raw) < 1500 else raw[:1500] + "\n…(truncated)"
            out.append("**Response body**\n")
            out.append("```json\n" + snippet + "\n```")
        if r.get("screenshot"):
            out.append(f"\n_Screenshot:_ `{r['screenshot']}`")
        out.append("\n---\n")

    out.append("### Remediation\n")
    out.append("Every finding is a missing object-level authorization check. For each "
               "endpoint, confirm the authenticated user owns or may access the object "
               "id before returning or mutating it — exactly the `isVulnerable(\"IDOR-n\")` "
               "guard Shutterbox already contains for secure mode.\n")
    return "\n".join(out)


def load_latest_from_evidence(evidence_dir: Path) -> list[dict]:
    """Newest JSON report per flaw id, in flaw order."""
    latest: dict[str, tuple[str, dict]] = {}
    for f in sorted(evidence_dir.glob("report_*.json")):
        try:
            d = json.loads(f.read_text())
        except Exception:
            continue
        fid = d.get("flaw_id", f.name)
        if fid not in latest or f.name > latest[fid][0]:
            latest[fid] = (f.name, d)
    return [latest[k][1] for k in sorted(latest)]


def main():
    import sys
    ev = Path(__file__).resolve().parent.parent / "evidence"
    results = load_latest_from_evidence(ev)
    if not results:
        print("No report_*.json files in", ev)
        return
    md = results_to_markdown(results)
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else \
        ev / f"findings_{datetime.now():%Y%m%d_%H%M%S}.md"
    out.write_text(md)
    print("Wrote", out)


if __name__ == "__main__":
    main()
