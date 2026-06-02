"""Reportes en formatos legibles por máquina: JSON, SARIF 2.1.0 y JUnit XML."""
from __future__ import annotations

import json
from xml.sax.saxutils import escape

from .models import Severity, risk_score


def write_json(findings, meta, spec_info, path):
    score, grade = risk_score(findings)
    data = {
        "tool": {"name": "apiscan", "version": meta.tool_version},
        "target": meta.target,
        "spec": spec_info,
        "scan": {
            "started_at": meta.started_at.isoformat(),
            "finished_at": meta.finished_at.isoformat() if meta.finished_at else None,
            "duration_seconds": meta.duration_seconds,
            "endpoints_scanned": meta.endpoints_scanned,
            "requests_sent": meta.requests_sent,
            "profile": meta.profile,
        },
        "risk": {"score": score, "grade": grade},
        "summary": _counts(findings),
        "findings": [f.to_dict() for f in findings],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)


def write_sarif(findings, meta, path):
    """SARIF 2.1.0 — consumible por GitHub Code Scanning, etc."""
    sev_to_level = {Severity.CRITICAL: "error", Severity.HIGH: "error",
                    Severity.MEDIUM: "warning", Severity.LOW: "note",
                    Severity.INFO: "note"}
    rules = {}
    results = []
    for f in findings:
        if f.passed:
            continue
        if f.check_id not in rules:
            rules[f.check_id] = {
                "id": f.check_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.remediation},
                "helpUri": (f.references[0] if f.references else ""),
                "properties": {"security-severity": str(f.severity.base_score),
                               "owasp": f.owasp.code},
            }
        results.append({
            "ruleId": f.check_id,
            "level": sev_to_level[f.severity],
            "message": {"text": f"{f.description} | Evidencia: {f.evidence}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.endpoint}}}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "apiscan", "version": meta.tool_version,
                "informationUri": "https://owasp.org/API-Security/",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2, ensure_ascii=False)


def write_junit(findings, meta, path):
    """JUnit XML — cada check fallido = test fallido (para pipelines de CI)."""
    open_findings = [f for f in findings if not f.passed]
    passed = [f for f in findings if f.passed]
    total = len(open_findings) + len(passed)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(
        f'<testsuite name="apiscan" tests="{total}" failures="{len(open_findings)}" '
        f'time="{meta.duration_seconds:.1f}">')
    for f in passed:
        lines.append(f'  <testcase classname="{escape(f.owasp.code)}" '
                     f'name="{escape(f.title)} @ {escape(f.endpoint)}"/>')
    for f in open_findings:
        lines.append(f'  <testcase classname="{escape(f.owasp.code)}" '
                     f'name="{escape(f.title)} @ {escape(f.endpoint)}">')
        msg = f"[{f.severity.label}] {f.description} | {f.evidence}"
        lines.append(f'    <failure message="{escape(msg)}" '
                     f'type="{escape(f.severity.label)}">{escape(f.remediation)}</failure>')
        lines.append('  </testcase>')
    lines.append('</testsuite>')
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def _counts(findings):
    c = {s.label: 0 for s in Severity}
    for f in findings:
        if not f.passed:
            c[f.severity.label] += 1
    return c
