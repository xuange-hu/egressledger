"""egressledger - agent network egress ledger and allowlist diff.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("EG001", 'undeclared external domain', "critical", 'network destination is not covered by the allowlist'),
    Rule("EG002", 'wildcard allow entry', "high", 'allowlist entry is a wildcard that covers many hosts'),
    Rule("EG003", 'non-https egress', "medium", 'plaintext or scheme-less network endpoint'),
    Rule("EG004", 'ip literal egress', "medium", 'hard-coded IP bypasses domain allowlists'),
)
RULE_BY_ID = {r.id: r for r in RULES}


_URL_RE = re.compile(r"https?://[^\s\"'`)]+", re.I)
_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def _allowed(host: str, rules: list) -> bool:
    for rule in rules:
        rule = rule.strip().lower()
        if not rule or rule.startswith("#"):
            continue
        if rule.startswith("*."):
            if host == rule[2:] or host.endswith(rule[1:]):
                return True
        elif host == rule or host.endswith("." + rule):
            return True
    return False


def audit_files(config_path: str, allow_path: str) -> Report:
    try:
        text = Path(config_path).read_text(encoding="utf-8")
        allow_text = Path(allow_path).read_text(encoding="utf-8")
    except OSError as exc:
        r = Report()
        r.errors.append(str(exc))
        return r
    rules = allow_text.splitlines()
    findings = []
    lineno = 0
    for raw in text.splitlines():
        lineno += 1
        for rule in rules:
            if rule.strip().startswith("*."):
                findings.append(make(RULE_BY_ID, "config.txt", lineno, "EG002", rule.strip()))
                break
        for m in _URL_RE.finditer(raw):
            url = m.group(0)
            host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
            if raw.lstrip().lower().startswith("http://") or "://" not in url:
                findings.append(make(RULE_BY_ID, "config.txt", lineno, "EG003", url))
            if not _allowed(host, rules):
                findings.append(make(RULE_BY_ID, "config.txt", lineno, "EG001", url))
        for m in _IP_RE.finditer(raw):
            findings.append(make(RULE_BY_ID, "config.txt", lineno, "EG004", m.group(0)))
    return build_report(findings, scanned=lineno)


def audit_file(path, *extra):
    report = Report()
    report.errors.append("this tool needs two inputs; call audit_files(first, second)")
    return report
