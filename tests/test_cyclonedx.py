"""CycloneDX CBOM JSON structure."""

import json

from cbom_scanner.classify import classify
from cbom_scanner.cyclonedx import build_cbom
from cbom_scanner.models import Finding


def _finding(algorithm: str, kind: str = "certificate", bits: int | None = None) -> Finding:
    item = Finding(source="unit", kind=kind, algorithm=algorithm, bits=bits)
    item.classification = classify(algorithm, bits)
    return item


def test_cbom_required_fields() -> None:
    bom = build_cbom([_finding("RSA", bits=2048), _finding("X25519MLKEM768", kind="tls-kex")])
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    assert bom["metadata"]["tools"]["components"][0]["name"] == "pqc-cbom"
    assert len(bom["components"]) == 2
    for component in bom["components"]:
        assert component["type"] == "cryptographic-asset"
        assert "assetType" in component["cryptoProperties"]
        names = {prop["name"] for prop in component["properties"]}
        assert "pqc:hndlRisk" in names
        assert "pqc:readiness" in names


def test_cbom_json_serializable() -> None:
    bom = build_cbom([_finding("ML-DSA-65", kind="signature")])
    encoded = json.dumps(bom)
    decoded = json.loads(encoded)
    component = decoded["components"][0]
    assert component["name"] == "ML-DSA-65"
    assert component["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
