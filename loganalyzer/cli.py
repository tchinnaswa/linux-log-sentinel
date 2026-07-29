"""CLI: scan log bundles and emit an incident matrix + briefing.

Usage:
    python -m loganalyzer.cli <path> [<path> ...] [--out DIR] [--ai]

Each <path> is a log file or an extracted log-bundle directory (treated as
one host). Outputs incident_matrix.csv and briefing.md into --out.
"""

import argparse
import os
import sys

from .parser import scan_many
from .report import write_incident_matrix, write_briefing, ai_executive_summary


def main(argv=None):
    ap = argparse.ArgumentParser(prog="loganalyzer", description=__doc__)
    ap.add_argument("paths", nargs="+", help="log files or bundle directories (one per host)")
    ap.add_argument("--out", default="analysis_out", help="output directory")
    ap.add_argument("--ai", action="store_true",
                    help="add a Claude-written executive summary (needs ANTHROPIC_API_KEY)")
    args = ap.parse_args(argv)

    os.makedirs(args.out, exist_ok=True)
    reports = scan_many(args.paths)

    csv_path = write_incident_matrix(reports, os.path.join(args.out, "incident_matrix.csv"))
    md_path = write_briefing(reports, os.path.join(args.out, "briefing.md"))

    total = sum(len(r.findings) for r in reports)
    print(f"Scanned {len(reports)} host(s) — {total} finding(s)")
    print(f"  Incident matrix : {csv_path}")
    print(f"  Briefing        : {md_path}")

    if args.ai:
        summary = ai_executive_summary(reports)
        if summary:
            ai_path = os.path.join(args.out, "executive_summary.md")
            with open(ai_path, "w") as fh:
                fh.write("# Executive Summary (AI-assisted)\n\n" + summary + "\n")
            print(f"  AI summary      : {ai_path}")
        else:
            print("  AI summary skipped (no ANTHROPIC_API_KEY or anthropic package)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
