"""Reporters: JSON, Markdown and a client-ready HTML report."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .findings import Finding, Severity, sort_findings

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def summary_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity.value] += 1
    counts["total"] = len(findings)
    counts["confirmed"] = sum(1 for f in findings if f.confirmed)
    return counts


def to_json(findings: list[Finding], target: str, meta: dict | None = None) -> str:
    payload = {
        "tool": "api-sentinel",
        "version": "0.1.0",
        "target": target,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "disclaimer": "Authorized testing only. Findings are evidence from the tested scope; "
                      "unconfirmed items are marked confirmed=false.",
        "summary": summary_counts(findings),
        "findings": [f.to_dict() for f in sort_findings(findings)],
        "meta": meta or {},
    }
    return json.dumps(payload, indent=2)


def to_markdown(findings: list[Finding], target: str) -> str:
    counts = summary_counts(findings)
    lines = [
        "# API Sentinel — API Security Assessment Report",
        "",
        f"**Target:** `{target}`  ",
        f"**Generated:** {datetime.now(timezone.utc).isoformat()} UTC  ",
        f"**Tool:** api-sentinel v0.1.0 (OWASP API Security Top 10 2023)",
        "",
        "## Summary",
        "",
        f"Total findings: **{counts['total']}** — "
        + " · ".join(f"{s}: {counts[s]}" for s in SEVERITY_ORDER)
        + f" — Confirmed: **{counts['confirmed']}**",
        "",
        "> Authorized testing only. Evidence is redacted (tokens, passwords, "
        "emails and card-like values are replaced with `[REDACTED]`). "
        "Items marked *unconfirmed* need manual verification.",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings. That means *no issue was proven in this scope* — not that the API is secure.")
    for i, f in enumerate(sort_findings(findings), 1):
        lines += [
            f"### {i}. [{f.severity.value.upper()}] {f.title}",
            "",
            f"- **Check:** {f.check_id} — {f.owasp}",
            f"- **CWE:** {f.cwe} · **Endpoint:** `{f.endpoint or '—'}` · **Confirmed:** {'yes' if f.confirmed else 'no — verify manually'}",
            "",
        ]
        lines += _finding_body(f)
    lines += ["", "## Methodology",
              "",
              "OWASP API Security Top 10 2023 (API1–API10), two-account proof "
              "(Account A owner vs Account B attacker), bounded samples (max 5 IDs), "
              "no destructive actions, no bulk exfiltration.",
              "",
              "## Disclaimer",
              "",
              "This report covers only the endpoints and scope tested, at the time tested. "
              "Run only against APIs you own or are explicitly authorised to test."]
    return "\n".join(lines)


def _finding_body(f: Finding) -> list[str]:
    return [
        f.description,
        "",
        f"**Remediation:** {f.remediation}",
        "",
        "**Fix (illustrative):**",
        "",
        "```python",
        f.fix_snippet or "# see remediation",
        "```",
        "",
        f"**Evidence:** `{f.evidence.method} {f.evidence.url}` → HTTP {f.evidence.status_code}",
        "",
        f"> {f.evidence.response_summary or '(no response body)'}",
        "",
        "---",
        "",
    ]


def to_html(findings: list[Finding], target: str) -> str:
    counts = summary_counts(findings)
    rows = ""
    for f in sort_findings(findings):
        rows += f"""<tr>
<td><span class="sev {f.severity.value}">{f.severity.value.upper()}</span></td>
<td><strong>{html.escape(f.title)}</strong><br>
<small>{html.escape(f.check_id)} — {html.escape(f.owasp)} · {html.escape(f.cwe)} · {html.escape(f.endpoint or '—')}</small><br>
{html.escape(f.description)}<br>
<b>Fix:</b> {html.escape(f.remediation)}<br>
<code>{html.escape(f.fix_snippet or '')}</code><br>
<small>Evidence: {html.escape(f.evidence.method)} {html.escape(f.evidence.url)} → {f.evidence.status_code} · Confirmed: {'yes' if f.confirmed else 'no'}</small>
<blockquote>{html.escape(f.evidence.response_summary or '')}</blockquote></td></tr>"""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>API Sentinel Report — {html.escape(target)}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ddd;padding:.6rem;vertical-align:top}}
.sev{{padding:.1rem .4rem;border-radius:4px;color:#fff;font-size:.8rem}}
.critical{{background:#b91c1c}}.high{{background:#ea580c}}.medium{{background:#ca8a04}}
.low{{background:#2563eb}}.info{{background:#64748b}}
blockquote{{background:#f3f4f6;padding:.5rem;margin:.5rem 0;word-break:break-all}}
code{{background:#f3f4f6;padding:.1rem .3rem}}</style></head><body>
<h1>API Sentinel — API Security Assessment Report</h1>
<p><b>Target:</b> {html.escape(target)} &nbsp; <b>Generated:</b> {datetime.now(timezone.utc).isoformat()} UTC</p>
<p><b>Summary:</b> total {counts['total']} — """ + " · ".join(f"{s}: {counts[s]}" for s in SEVERITY_ORDER) + f""" — confirmed {counts['confirmed']}</p>
<p><i>Authorized testing only. Evidence is redacted.</i></p>
<table><tr><th>Severity</th><th>Finding</th></tr>{rows or '<tr><td colspan="2">No findings proven in this scope.</td></tr>'}</table>
<p>Methodology: OWASP API Security Top 10 2023, two-account proof, bounded samples (max 5 IDs), no destructive actions.</p>
</body></html>"""
