# linux-log-sentinel 🔍

**AI-assisted Linux log forensics — turn raw log bundles into an incident matrix with root causes.**

Built from 15+ years of enterprise Linux troubleshooting. The pattern knowledge base encodes real fleet-scale failure signatures — GRUB/initramfs boot failures, disk-encryption faults, LVM/NVMe storage issues, AD/Kerberos identity problems, blocked-dependency deployments — and the scanner turns a directory of raw logs into three deliverables:

1. **`incident_matrix.csv`** — one row per finding: hostname, IP, serial, severity, exact evidence line, root cause, recommended action. Filterable in Excel, ready for a helpdesk or vendor call.
2. **`briefing.md`** — a per-host briefing document for stakeholder review.
3. **`executive_summary.md`** *(optional, `--ai`)* — a Claude-written executive summary for leadership.

It also ships as an **MCP server**, so Claude (Claude Code / Claude Desktop) can call the scanner as a tool and reason over the structured results conversationally.

## Why this exists

In a real enterprise engagement you don't get clean dashboards — you get a `.rar` of log bundles from 39 machines and a stalled rollout. The bottleneck isn't reading one log; it's *correlating hostnames, serials, and error signatures across a fleet* and walking into the vendor call with proof. This tool automates that workflow.

## Quick start

```bash
git clone https://github.com/YOUR-HANDLE/linux-log-sentinel
cd linux-log-sentinel

# Scan the bundled example
python -m loganalyzer.cli examples/host-a --out analysis_out
cat analysis_out/briefing.md
```

Scan multiple hosts (one bundle directory per host):

```bash
python -m loganalyzer.cli bundles/host-* --out analysis_out
```

Add an AI executive summary (optional):

```bash
export ANTHROPIC_API_KEY=sk-ant-...
pip install anthropic
python -m loganalyzer.cli bundles/host-* --out analysis_out --ai
```

## Use it from Claude via MCP

```bash
pip install "mcp[cli]"
```

Register `mcp_server.py` as a local MCP server in Claude Code or Claude Desktop, then ask things like:

> *"Scan `~/bundles/host-a` and tell me whether the boot failure is a GRUB problem or an encryption problem — and what to tell the vendor."*

Claude calls `scan_logs`, gets structured findings, and reasons over them with the pattern KB (`list_patterns`, `explain_finding`) as context.

## Architecture

```
raw logs ──► parser.py ──► Findings ──► report.py ──► CSV matrix + MD briefing
                 │                          │
           patterns.py                 (optional) Claude API summary
        (failure-pattern KB)
                 │
           mcp_server.py ──► tools for Claude / any MCP client
```

- **`loganalyzer/patterns.py`** — declarative failure-pattern KB (regex + root cause + action). Adding a detection = adding a dict.
- **`loganalyzer/parser.py`** — walks bundles (plain or `.gz`), extracts hostname/IP/serial, dedupes per pattern per file.
- **`loganalyzer/report.py`** — incident matrix, briefing, optional AI summary (fails soft without an API key).
- **`mcp_server.py`** — FastMCP wrapper exposing the scanner as tools.

## Design decisions

- **Patterns are data, not code** — auditable, reviewable in a PR, and safe for a compliance-minded environment.
- **AI is additive, never load-bearing** — every deliverable works offline; Claude adds the executive layer.
- **Deliverable-first output** — the CSV matches the artifact an enterprise helpdesk/vendor escalation actually consumes.

## Roadmap

- [ ] journald (`journalctl -o json`) input support
- [ ] YAML pattern packs (vendor-specific: SecureDoc, Centrify/Delinea, Tanium agents)
- [ ] HTML report with severity heatmap
- [ ] Ansible playbook to collect bundles fleet-wide

## License

MIT
