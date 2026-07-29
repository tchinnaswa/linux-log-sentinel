"""Turn HostReports into an incident matrix (CSV) and a briefing (Markdown).

Optionally calls the Claude API (if ANTHROPIC_API_KEY is set) to write an
executive summary of the findings — the AI layer is additive, never required.
"""

import csv
import os
from collections import Counter

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def write_incident_matrix(reports, out_csv):
    with open(out_csv, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["Hostname", "IPs", "Serials", "Pattern ID", "Category",
                    "Severity", "Issue", "File", "Line", "Evidence",
                    "Root Cause", "Recommended Action"])
        for r in sorted(reports, key=lambda r: r.severity_rank):
            if not r.findings:
                w.writerow([r.hostname, ";".join(sorted(r.ips)), ";".join(sorted(r.serials)),
                            "-", "-", "clean", "No known failure patterns detected",
                            "-", "-", "-", "-", "-"])
                continue
            for f in sorted(r.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 3)):
                w.writerow([r.hostname, ";".join(sorted(r.ips)), ";".join(sorted(r.serials)),
                            f.pattern_id, f.category, f.severity, f.name,
                            f.file, f.line_no, f.line, f.root_cause, f.action])
    return out_csv


def write_briefing(reports, out_md):
    all_findings = [f for r in reports for f in r.findings]
    by_cat = Counter(f.category for f in all_findings)
    by_sev = Counter(f.severity for f in all_findings)

    lines = ["# Incident Analysis Briefing", ""]
    lines.append(f"**Hosts analyzed:** {len(reports)}  |  "
                 f"**Findings:** {len(all_findings)}  |  "
                 f"**Critical:** {by_sev.get('critical', 0)}  "
                 f"**High:** {by_sev.get('high', 0)}  "
                 f"**Medium:** {by_sev.get('medium', 0)}")
    lines.append("")
    lines.append("## Findings by category")
    lines.append("")
    for cat, n in by_cat.most_common():
        lines.append(f"- **{cat}** — {n} finding(s)")
    lines.append("")
    lines.append("## Per-host detail")
    for r in sorted(reports, key=lambda r: r.severity_rank):
        lines.append("")
        ident = f" ({', '.join(sorted(r.ips))})" if r.ips else ""
        lines.append(f"### {r.hostname}{ident}")
        if not r.findings:
            lines.append("- No known failure patterns detected.")
            continue
        for f in sorted(r.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 3)):
            lines.append(f"- **[{f.severity.upper()}] {f.pattern_id} — {f.name}**")
            lines.append(f"  - Evidence (`{f.file}:{f.line_no}`): `{f.line}`")
            lines.append(f"  - Root cause: {f.root_cause}")
            lines.append(f"  - Action: {f.action}")

    with open(out_md, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    return out_md


def ai_executive_summary(reports, model="claude-sonnet-4-6"):
    """Optional: Claude-written executive summary. Requires ANTHROPIC_API_KEY."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return None
    try:
        import anthropic
    except ImportError:
        return None

    facts = []
    for r in reports:
        for f in r.findings:
            facts.append(f"{r.hostname}: [{f.severity}] {f.name} — {f.root_cause}")
    if not facts:
        return "No findings to summarize."

    client = anthropic.Anthropic(api_key=api_key)
    msg = client.messages.create(
        model=model,
        max_tokens=600,
        messages=[{
            "role": "user",
            "content": (
                "You are writing for an IT operations leadership audience. "
                "Summarize these Linux fleet findings into a crisp executive "
                "summary: top risks first, then themes, then the three most "
                "urgent actions. Findings:\n" + "\n".join(facts[:200])
            ),
        }],
    )
    return "".join(b.text for b in msg.content if b.type == "text")
