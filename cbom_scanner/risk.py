"""Harvest-now, decrypt-later risk ranking and readiness scoring."""

from __future__ import annotations

from collections import Counter

from cbom_scanner.models import Finding

RISK_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
READINESS_ORDER = {
    "retire-now": 0,
    "quantum-vulnerable": 1,
    "migrate": 2,
    "review": 3,
    "protocol-ready": 4,
    "hybrid-ready": 5,
    "pqc-ready": 6,
    "symmetric-ok": 7,
}


def rank_findings(findings: list[Finding]) -> list[Finding]:
    """Return findings sorted by HNDL risk, then readiness, then source."""

    def sort_key(item: Finding) -> tuple[int, int, str, str]:
        classification = item.classification
        risk = RISK_ORDER.get(classification.hndl_risk if classification else "medium", 9)
        readiness = READINESS_ORDER.get(classification.readiness if classification else "review", 9)
        return (risk, readiness, item.source, item.algorithm)

    return sorted(findings, key=sort_key)


def summarize(findings: list[Finding]) -> dict[str, object]:
    """Build counts used by the CLI and Markdown report."""
    risk_counts: Counter[str] = Counter()
    readiness_counts: Counter[str] = Counter()
    quantum_vulnerable = 0
    retire_now = 0
    hybrid_or_pqc = 0
    for finding in findings:
        classification = finding.classification
        if classification is None:
            continue
        risk_counts[classification.hndl_risk] += 1
        readiness_counts[classification.readiness] += 1
        if classification.quantum_vulnerable:
            quantum_vulnerable += 1
        if classification.readiness == "retire-now":
            retire_now += 1
        if classification.readiness in {"hybrid-ready", "pqc-ready"}:
            hybrid_or_pqc += 1

    if retire_now:
        overall = "critical"
    elif risk_counts.get("high"):
        overall = "high"
    elif quantum_vulnerable:
        overall = "medium"
    elif hybrid_or_pqc:
        overall = "low"
    else:
        overall = "none"

    return {
        "total": len(findings),
        "quantum_vulnerable": quantum_vulnerable,
        "retire_now": retire_now,
        "hybrid_or_pqc": hybrid_or_pqc,
        "overall_hndl_risk": overall,
        "risk_counts": dict(risk_counts),
        "readiness_counts": dict(readiness_counts),
    }
