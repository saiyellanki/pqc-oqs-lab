"""Live TLS endpoint inspection with a safe timeout and optional OpenSSL group probe."""

from __future__ import annotations

import shutil
import socket
import ssl
import subprocess
from typing import Any

from cbom_scanner.models import Finding
from cbom_scanner.parsers.pem import parse_pem_text


def _split_target(target: str) -> tuple[str, int]:
    if target.count(":") == 1:
        host, port_s = target.split(":")
        return host, int(port_s)
    if target.startswith("[") and "]:" in target:
        host, port_s = target[1:].split("]:", 1)
        return host, int(port_s)
    return target, 443


def _openssl_group(host: str, port: int, timeout: float) -> str | None:
    binary = shutil.which("openssl")
    if not binary:
        return None
    try:
        proc = subprocess.run(
            [
                binary,
                "s_client",
                "-connect",
                f"{host}:{port}",
                "-servername",
                host,
                "-tls1_3",
                "-brief",
            ],
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (proc.stdout or b"").decode("utf-8", errors="replace") + (
        proc.stderr or b""
    ).decode("utf-8", errors="replace")
    for line in text.splitlines():
        if "Negotiated TLS1.3 group:" in line or "Peer Temp Key:" in line or "Server Temp Key:" in line:
            return line.split(":", 1)[1].strip()
    return None


def scan_tls_endpoint(target: str, timeout: float = 8.0) -> list[Finding]:
    """Connect to a TLS endpoint and record protocol, cipher, group, and certificate."""
    host, port = _split_target(target)
    findings: list[Finding] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                version = tls.version() or "unknown"
                cipher = tls.cipher()
                der = tls.getpeercert(binary_form=True)
                pem = ssl.DER_cert_to_PEM_cert(der) if der else ""
    except OSError as exc:
        return [
            Finding(
                source=target,
                kind="tls-endpoint",
                algorithm="unreachable",
                extra={"error": str(exc)},
            )
        ]

    findings.append(
        Finding(
            source=target,
            kind="tls-endpoint",
            algorithm=version.replace("v", "-").replace("TLS-", "TLS-") if version else "unknown",
            extra={"parser": "live-tls", "host": host, "port": port},
        )
    )
    # Normalize ssl version strings such as TLSv1.3
    if findings[-1].algorithm.upper().startswith("TLSV"):
        findings[-1].algorithm = findings[-1].algorithm.upper().replace("TLSV", "TLS-")

    if cipher:
        findings.append(
            Finding(
                source=target,
                kind="tls-cipher",
                algorithm=cipher[0],
                extra={"parser": "live-tls", "protocol": cipher[1], "bits": cipher[2]},
            )
        )

    group = _openssl_group(host, port, timeout)
    if group:
        findings.append(
            Finding(
                source=target,
                kind="tls-kex",
                algorithm=group.split()[0].rstrip(","),
                extra={"parser": "live-tls", "raw": group},
            )
        )

    if pem:
        findings.extend(parse_pem_text(target, pem))
    return findings


def observation_from_findings(target: str, findings: list[Finding]) -> dict[str, Any]:
    """Build an offline fixture document from live findings."""
    doc: dict[str, Any] = {"endpoint": target}
    for finding in findings:
        if finding.kind == "tls-endpoint":
            doc["protocol"] = finding.algorithm
        elif finding.kind == "tls-kex":
            doc["group"] = finding.algorithm
        elif finding.kind == "tls-cipher" and "cipher" not in doc:
            doc["cipher"] = finding.algorithm
        elif finding.kind == "certificate":
            doc.setdefault("peer_certificate", {})
            doc["peer_certificate"]["public_key_algorithm"] = finding.algorithm
            if finding.bits:
                doc["peer_certificate"]["public_key_bits"] = finding.bits
            if finding.extra.get("subject"):
                doc["peer_certificate"]["subject"] = finding.extra["subject"]
        elif finding.kind == "signature":
            doc.setdefault("peer_certificate", {})
            doc["peer_certificate"]["signature_algorithm"] = finding.algorithm
    return doc
