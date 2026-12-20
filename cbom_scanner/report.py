"""CLI and Markdown readiness summaries."""

from __future__ import annotations

from cbom_scanner.models import Finding
from cbom_scanner.risk import rank_findings, summarize


def render_markdown(findings: list[Finding], title: str = "PQC readiness summary") -> str:
    ranked = rank_findings(findings)
    stats = summarize(findings)
    lines = [
        f"# {title}",
        "",
        "Companion guide: [Adopting Better Cryptography v1.1](https://zenodo.org/records/24793498) "
        "(DOI [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)).",
        "",
        "## Overview",
        "",
        f"- Findings: **{stats['total']}**",
        f"- Quantum-vulnerable: **{stats['quantum_vulnerable']}**",
        f"- Retire now: **{stats['retire_now']}**",
        f"- Hybrid or PQC ready: **{stats['hybrid_or_pqc']}**",
        f"- Overall harvest-now / decrypt-later risk: **{stats['overall_hndl_risk']}**",
        "",
        "## Prioritized findings",
        "",
        "| Risk | Readiness | Algorithm | Kind | Source | Replacement |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding in ranked:
        classification = finding.classification
        if classification is None:
            continue
        source = finding.source.replace("|", "\\|")
        lines.append(
            "| {risk} | {ready} | {algo} | {kind} | `{source}` | {repl} |".format(
                risk=classification.hndl_risk,
                ready=classification.readiness,
                algo=classification.name,
                kind=finding.kind,
                source=source,
                repl=classification.replacement.replace("|", "\\|"),
            )
        )
    lines.extend(
        [
            "",
            "## Recommended next actions",
            "",
            "1. Retire RSA-1024 and smaller, SHA-1 signatures, MD5, and TLS 1.0/1.1.",
            "2. Move key exchange first: prefer `X25519MLKEM768` and keep `X25519` as fallback.",
            "3. Inventory remaining classical certificates and plan ML-DSA-65, with SLH-DSA for long-lived roots.",
            "4. Keep this CBOM current and re-scan after each cryptographic change.",
            "",
        ]
    )
    return "\n".join(lines)


def render_cli(findings: list[Finding]) -> str:
    ranked = rank_findings(findings)
    stats = summarize(findings)
    lines = [
        "pqc-cbom readiness summary",
        f"findings={stats['total']} quantum_vulnerable={stats['quantum_vulnerable']} "
        f"retire_now={stats['retire_now']} hybrid_or_pqc={stats['hybrid_or_pqc']} "
        f"overall_hndl_risk={stats['overall_hndl_risk']}",
        "",
        f"{'RISK':<10} {'READINESS':<20} {'ALGORITHM':<24} {'KIND':<14} SOURCE",
    ]
    for finding in ranked:
        classification = finding.classification
        if classification is None:
            continue
        lines.append(
            f"{classification.hndl_risk:<10} {classification.readiness:<20} "
            f"{classification.name:<24} {finding.kind:<14} {finding.source}"
        )
    return "\n".join(lines) + "\n"
