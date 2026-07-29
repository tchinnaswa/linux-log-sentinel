"""Scan log files (or whole bundle directories) against the pattern KB."""

import gzip
import os
import re
from dataclasses import dataclass, field, asdict

from .patterns import PATTERNS, HOST_RE, IP_RE, SERIAL_RE

LOG_EXTENSIONS = (".log", ".txt", ".out", "syslog", "dmesg", "messages", "kern.log")


@dataclass
class Finding:
    pattern_id: str
    category: str
    severity: str
    name: str
    file: str
    line_no: int
    line: str
    root_cause: str
    action: str

    def to_dict(self):
        return asdict(self)


@dataclass
class HostReport:
    source: str
    hostname: str = "unknown"
    ips: set = field(default_factory=set)
    serials: set = field(default_factory=set)
    findings: list = field(default_factory=list)

    @property
    def severity_rank(self):
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        ranks = [order.get(f.severity, 3) for f in self.findings]
        return min(ranks) if ranks else 4


COMPILED = [(p, re.compile(p["regex"], re.IGNORECASE)) for p in PATTERNS]


def _iter_lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                yield i, line.rstrip("\n")
    except OSError:
        return


def _is_log_file(name):
    lower = name.lower()
    return lower.endswith(".gz") or any(k in lower for k in LOG_EXTENSIONS)


def scan_path(path):
    """Scan a file or directory tree. Returns a HostReport."""
    report = HostReport(source=path)
    files = []
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            files += [os.path.join(root, n) for n in names if _is_log_file(n)]
    else:
        files = [path]

    seen = set()  # (pattern_id, file) dedupe — first hit per pattern per file
    for f in sorted(files):
        for line_no, line in _iter_lines(f):
            if report.hostname == "unknown":
                m = HOST_RE.match(line)
                if m:
                    report.hostname = m.group(1)
            report.ips.update(ip for ip in IP_RE.findall(line) if not ip.startswith("127."))
            sm = SERIAL_RE.search(line)
            if sm:
                report.serials.add(sm.group(1))

            for pat, rx in COMPILED:
                if (pat["id"], f) in seen:
                    continue
                if rx.search(line):
                    seen.add((pat["id"], f))
                    report.findings.append(Finding(
                        pattern_id=pat["id"], category=pat["category"],
                        severity=pat["severity"], name=pat["name"],
                        file=os.path.relpath(f, path) if os.path.isdir(path) else os.path.basename(f),
                        line_no=line_no, line=line.strip()[:300],
                        root_cause=pat["root_cause"], action=pat["action"],
                    ))
    return report


def scan_many(paths):
    return [scan_path(p) for p in paths]
