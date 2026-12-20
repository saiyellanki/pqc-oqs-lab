"""Emit CycloneDX 1.6 CBOM JSON from classified findings."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from cbom_scanner import __version__
from cbom_scanner.models import Finding
from cbom_scanner.oids import name_to_oid


def _asset_type(kind: str) -> str:
    if kind in {"certificate"}:
        return "certificate"
    if kind in {"tls-endpoint", "tls-kex", "tls-cipher", "config", "ssh-config"}:
        return "protocol" if kind.startswith("tls") else "algorithm"
    if kind in {"private-key", "public-key", "ssh-key"}:
        return "related-crypto-material"
    return "algorithm"


def _bom_ref(finding: Finding, index: int) -> str:
    safe = "".join(ch if ch.isalnum() else "-" for ch in finding.algorithm.lower())
    return f"crypto-{index}-{safe}"


def finding_to_component(finding: Finding, index: int) -> dict[str, Any]:
    classification = finding.classification
    name = classification.name if classification else finding.algorithm
    asset_type = _asset_type(finding.kind)
    component: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": _bom_ref(finding, index),
        "name": name,
        "description": f"{finding.kind} observed in {finding.source}",
        "cryptoProperties": {"assetType": asset_type},
    }
    oid = None
    if classification and classification.oid:
        oid = classification.oid
    elif classification:
        oid = name_to_oid(classification.name)
    if oid:
        component["cryptoProperties"]["oid"] = oid

    if asset_type == "algorithm" or finding.kind in {"signature", "config", "ssh-config", "tls-kex", "tls-cipher"}:
        component["cryptoProperties"]["assetType"] = "algorithm"
        props: dict[str, Any] = {
            "primitive": classification.primitive if classification else "unknown",
            "executionEnvironment": "unknown",
            "implementationPlatform": "unknown",
            "certificationLevel": ["none"],
        }
        if classification:
            if classification.parameter_set:
                props["parameterSetIdentifier"] = classification.parameter_set
            if classification.curve:
                props["curve"] = classification.curve
            if classification.classical_security_level:
                props["classicalSecurityLevel"] = classification.classical_security_level
            props["nistQuantumSecurityLevel"] = classification.nist_quantum_security_level
            if classification.crypto_functions:
                props["cryptoFunctions"] = list(classification.crypto_functions)
        component["cryptoProperties"]["algorithmProperties"] = props
    elif asset_type == "certificate":
        extra = finding.extra
        cert_props: dict[str, Any] = {"certificateFormat": "X.509"}
        if extra.get("subject"):
            cert_props["subjectName"] = extra["subject"]
        if extra.get("issuer"):
            cert_props["issuerName"] = extra["issuer"]
        if extra.get("not_before"):
            cert_props["notValidBefore"] = extra["not_before"]
        if extra.get("not_after"):
            cert_props["notValidAfter"] = extra["not_after"]
        component["cryptoProperties"]["certificateProperties"] = cert_props
    elif asset_type == "related-crypto-material":
        material_type = "private-key" if finding.kind == "private-key" else "public-key"
        material: dict[str, Any] = {
            "type": material_type,
            "state": "active",
            "format": "PEM" if finding.kind != "ssh-key" else "OpenSSH",
        }
        if finding.bits:
            material["size"] = finding.bits
        component["cryptoProperties"]["relatedCryptoMaterialProperties"] = material
    elif asset_type == "protocol":
        proto: dict[str, Any] = {"type": "tls" if finding.kind.startswith("tls") else "other"}
        if classification and classification.family == "TLS":
            proto["version"] = classification.name.replace("TLS-", "")
        if finding.kind == "tls-cipher":
            proto["cipherSuites"] = [{"name": finding.algorithm}]
        component["cryptoProperties"]["protocolProperties"] = proto

    properties = [
        {"name": "pqc:source", "value": finding.source},
        {"name": "pqc:kind", "value": finding.kind},
    ]
    if classification:
        properties.extend(
            [
                {"name": "pqc:nistStatus", "value": classification.nist_status},
                {"name": "pqc:readiness", "value": classification.readiness},
                {"name": "pqc:hndlRisk", "value": classification.hndl_risk},
                {"name": "pqc:quantumVulnerable", "value": str(classification.quantum_vulnerable).lower()},
                {"name": "pqc:replacement", "value": classification.replacement},
            ]
        )
        if classification.deprecate_after:
            properties.append({"name": "pqc:deprecateAfter", "value": classification.deprecate_after})
        if classification.disallow_after:
            properties.append({"name": "pqc:disallowAfter", "value": classification.disallow_after})
    component["properties"] = properties
    return component


def build_cbom(findings: list[Finding], serial: str | None = None) -> dict[str, Any]:
    """Build a CycloneDX 1.6 BOM document."""
    timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    components = [finding_to_component(finding, idx) for idx, finding in enumerate(findings, start=1)]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqc-cbom",
                        "version": __version__,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": "pqc-oqs-lab-scan",
                "version": __version__,
            },
        },
        "components": components,
    }


def dumps_cbom(findings: list[Finding]) -> str:
    return json.dumps(build_cbom(findings), indent=2, sort_keys=False) + "\n"
