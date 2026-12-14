"""harvest - harvest-now-decrypt-later risk matrix.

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
    Rule("HV001", 'decade-long sensitive data on classical crypto', "critical", 'data kept at least ten years at high sensitivity is protected by classical crypto'),
    Rule("HV002", 'seven-year medium data on classical crypto', "high", 'medium-or-higher sensitivity data kept seven years still uses classical crypto'),
    Rule("HV003", 'PQC without hybrid mode', "medium", 'a post-quantum algorithm is used without a classical hybrid component'),
    Rule("HV004", 'unknown algorithm cannot be assessed', "medium", 'algorithm is absent or unrecognised, so risk cannot be ruled out'),
)
RULE_BY_ID = {r.id: r for r in RULES}


PQC_TOKENS = ("ML-KEM", "ML-DSA", "KYBER", "DILITHIUM", "FALCON", "SPHINCS")
KNOWN = PQC_TOKENS + ("RSA", "ECDSA", "ECC", "X25519", "ED25519", "AES", "SHA", "CHACHA")


def audit_text(text: str, source: str = "streams.json") -> Report:
    findings = []
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    streams = data.get("streams", [])
    if not isinstance(streams, list):
        report = build_report([])
        report.errors.append("streams must be a JSON array")
        return report
    scanned = 0
    for idx, stream in enumerate(streams, 1):
        if not isinstance(stream, dict):
            continue
        scanned += 1
        name = str(stream.get("name", ""))
        algo = str(stream.get("algorithm", "")).upper().strip()
        sensitivity = str(stream.get("sensitivity", "low")).lower()
        try:
            years = float(stream.get("retention_years", 0))
        except (ValueError, TypeError):
            years = 0.0
        is_pqc = any(token in algo for token in PQC_TOKENS)
        is_known = bool(algo) and any(token in algo for token in KNOWN)
        if not algo or not is_known:
            findings.append(make(RULE_BY_ID, source, idx, "HV004",
                                 f"stream={name} algorithm={algo or'<empty>'}"))
            continue
        if is_pqc:
            if not bool(stream.get("hybrid")):
                findings.append(make(RULE_BY_ID, source, idx, "HV003",
                                     f"stream={name} algo={algo} hybrid=false"))
            continue
        if years >= 10 and sensitivity in ("high", "critical"):
            findings.append(make(RULE_BY_ID, source, idx, "HV001",
                                 f"stream={name} years={years:g} algo={algo} sensitivity={sensitivity}"))
        elif years >= 7 and sensitivity in ("medium", "high", "critical"):
            findings.append(make(RULE_BY_ID, source, idx, "HV002",
                                 f"stream={name} years={years:g} algo={algo} sensitivity={sensitivity}"))
    return build_report(findings, scanned=scanned)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
