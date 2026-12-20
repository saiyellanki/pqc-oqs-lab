"""Load offline TLS handshake fixtures used by --offline scans."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cbom_scanner.models import Finding


def parse_offline_tls(source: str, payload: dict[str, Any] | str) -> list[Finding]:
    """Convert an offline TLS observation document into findings."""
    if isinstance(payload, str):
        data = json.loads(payload)
    else:
        data = payload

    findings: list[Finding] = []
    endpoint = str(data.get("endpoint") or source)
    protocol = data.get("protocol") or data.get("version")
    if protocol:
        findings.append(
            Finding(
                source=endpoint,
                kind="tls-endpoint",
                algorithm=str(protocol),
                extra={"parser": "offline-tls", "field": "protocol"},
            )
        )
    group = data.get("group") or data.get("negotiated_group") or data.get("kex")
    if group:
        findings.append(
            Finding(
                source=endpoint,
                kind="tls-kex",
                algorithm=str(group),
                extra={"parser": "offline-tls", "field": "group"},
            )
        )
    cipher = data.get("cipher") or data.get("cipher_suite")
    if cipher:
        findings.append(
            Finding(
                source=endpoint,
                kind="tls-cipher",
                algorithm=str(cipher),
                extra={"parser": "offline-tls", "field": "cipher"},
            )
        )
        # Split common TLS 1.3 suite names into AEAD and hash components.
        upper = str(cipher).upper()
        if "AES_256_GCM" in upper or "AES-256-GCM" in upper:
            findings.append(Finding(source=endpoint, kind="tls-cipher", algorithm="AES-256-GCM"))
        elif "AES_128_GCM" in upper or "AES-128-GCM" in upper:
            findings.append(Finding(source=endpoint, kind="tls-cipher", algorithm="AES-128-GCM"))
        if "CHACHA20" in upper:
            findings.append(Finding(source=endpoint, kind="tls-cipher", algorithm="ChaCha20-Poly1305"))
        if "SHA384" in upper:
            findings.append(Finding(source=endpoint, kind="tls-cipher", algorithm="SHA-384"))
        elif "SHA256" in upper:
            findings.append(Finding(source=endpoint, kind="tls-cipher", algorithm="SHA-256"))

    cert = data.get("peer_certificate") or data.get("certificate") or {}
    if isinstance(cert, dict):
        sig = cert.get("signature_algorithm")
        pub = cert.get("public_key_algorithm")
        bits = cert.get("public_key_bits")
        if pub:
            findings.append(
                Finding(
                    source=endpoint,
                    kind="certificate",
                    algorithm=str(pub),
                    bits=int(bits) if bits else None,
                    extra={"parser": "offline-tls", "subject": cert.get("subject", "")},
                )
            )
        if sig:
            findings.append(
                Finding(
                    source=endpoint,
                    kind="signature",
                    algorithm=str(sig),
                    extra={"parser": "offline-tls", "role": "certificate-signature"},
                )
            )
    return findings


def load_offline_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8")
    return parse_offline_tls(str(path), text)
