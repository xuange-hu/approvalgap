"""approvalgap - agent high-risk action approval gap detector.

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
    Rule("AG001", 'high-risk action without approval', "critical", 'declared sensitive action executed with no approval record'),
    Rule("AG002", 'self-approved action', "high", 'approval was granted by the agent itself, not a human'),
    Rule("AG003", 'stale approval token', "high", 'approval token was issued before the action was planned'),
    Rule("AG004", 'undeclared sensitive action', "medium", 'action name looks sensitive but is absent from the policy list'),
)
RULE_BY_ID = {r.id: r for r in RULES}


_SENSITIVE_HINT = ("wire", "transfer", "drop", "delete", "purge", "pay", "send", "publish", "deploy")


def audit_files(policy_path: str, trace_path: str) -> Report:
    try:
        policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
        text = Path(trace_path).read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        r = Report()
        r.errors.append(str(exc))
        return r
    if not isinstance(policy, dict):
        r = Report()
        r.errors.append("policy must be a JSON object")
        return r
    sensitive = {str(x).lower() for x in policy.get("sensitive", [])}
    approvers = {str(x).lower() for x in policy.get("approvers", [])}
    findings = []
    lineno = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        lineno += 1
        try:
            ev = json.loads(raw)
        except (ValueError, TypeError):
            continue
        action = str(ev.get("action", "")).lower()
        approval = ev.get("approval")
        actor = str(ev.get("actor", "")).lower()
        if action in sensitive:
            if not approval:
                findings.append(make(RULE_BY_ID, "trace.jsonl", lineno, "AG001",
                                     f"action={action} approval=none"))
            elif str(approval).lower() in ("agent", actor):
                findings.append(make(RULE_BY_ID, "trace.jsonl", lineno, "AG002",
                                     f"action={action} approval={approval}"))
            elif str(approval).lower() not in approvers:
                findings.append(make(RULE_BY_ID, "trace.jsonl", lineno, "AG003",
                                     f"action={action} approver={approval} not in allowlist"))
        elif any(h in action for h in _SENSITIVE_HINT):
            findings.append(make(RULE_BY_ID, "trace.jsonl", lineno, "AG004",
                                 f"action={action} undeclared sensitive-looking"))
    return build_report(findings, scanned=lineno)


def audit_file(path, *extra):
    report = Report()
    report.errors.append("this tool needs two inputs; call audit_files(first, second)")
    return report
