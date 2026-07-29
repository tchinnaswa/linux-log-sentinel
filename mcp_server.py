"""MCP server exposing log-sentinel as tools for Claude (or any MCP client).

Install:  pip install "mcp[cli]"
Run:      python mcp_server.py            (stdio transport)
Wire into Claude Code / Claude Desktop as a local MCP server, then ask:
"Scan /var/log on this bundle and tell me what's wrong with the boot chain."

Tools:
  scan_logs(path)          -> structured findings for a file/bundle directory
  list_patterns()          -> the failure-pattern knowledge base
  explain_finding(pattern_id) -> root cause + recommended action for one pattern
"""

from mcp.server.fastmcp import FastMCP

from loganalyzer.parser import scan_path
from loganalyzer.patterns import PATTERNS

mcp = FastMCP("linux-log-sentinel")


@mcp.tool()
def scan_logs(path: str) -> dict:
    """Scan a log file or extracted log-bundle directory for known Linux
    failure patterns (boot, encryption, storage, kernel, identity, network).
    Returns hostname, IPs, serials, and structured findings with root causes."""
    report = scan_path(path)
    return {
        "source": report.source,
        "hostname": report.hostname,
        "ips": sorted(report.ips),
        "serials": sorted(report.serials),
        "finding_count": len(report.findings),
        "findings": [f.to_dict() for f in report.findings],
    }


@mcp.tool()
def list_patterns() -> list:
    """List every failure pattern in the knowledge base (id, category,
    severity, name) so the caller knows what this scanner can detect."""
    return [
        {"id": p["id"], "category": p["category"],
         "severity": p["severity"], "name": p["name"]}
        for p in PATTERNS
    ]


@mcp.tool()
def explain_finding(pattern_id: str) -> dict:
    """Explain one pattern: what it means, the typical root cause, and the
    recommended remediation steps."""
    for p in PATTERNS:
        if p["id"].lower() == pattern_id.lower():
            return {k: p[k] for k in ("id", "category", "severity", "name",
                                      "root_cause", "action")}
    return {"error": f"Unknown pattern id: {pattern_id}"}


if __name__ == "__main__":
    mcp.run()
