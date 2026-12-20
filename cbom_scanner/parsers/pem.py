"""Parse PEM certificates and keys using cryptography when present, else OpenSSL/OID fallbacks."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any

from cbom_scanner.der import extract_oids, iter_pem_blocks
from cbom_scanner.models import Finding
from cbom_scanner.classify import canonical_name
from cbom_scanner.oids import oid_to_name

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

    HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - optional dependency
    HAS_CRYPTOGRAPHY = False


def _openssl_text(pem: str, kind: str) -> str:
    binary = shutil.which("openssl")
    if not binary:
        return ""
    args = [binary, "x509", "-noout", "-text"] if kind == "cert" else [binary, "pkey", "-noout", "-text"]
    try:
        proc = subprocess.run(
            args,
            input=pem.encode("utf-8"),
            capture_output=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (proc.stdout or b"").decode("utf-8", errors="replace")


def _key_info_from_crypto(obj: Any) -> tuple[str, int | None]:
    if HAS_CRYPTOGRAPHY and isinstance(obj, rsa.RSAPublicKey):
        return "RSA", obj.key_size
    if HAS_CRYPTOGRAPHY and isinstance(obj, rsa.RSAPrivateKey):
        return "RSA", obj.key_size
    if HAS_CRYPTOGRAPHY and isinstance(obj, ec.EllipticCurvePublicKey):
        return "ECDSA", obj.curve.key_size
    if HAS_CRYPTOGRAPHY and isinstance(obj, ec.EllipticCurvePrivateKey):
        return "ECDSA", obj.curve.key_size
    if HAS_CRYPTOGRAPHY and isinstance(obj, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if HAS_CRYPTOGRAPHY and isinstance(obj, ed25519.Ed25519PrivateKey):
        return "Ed25519", 256
    if HAS_CRYPTOGRAPHY and isinstance(obj, ed448.Ed448PublicKey):
        return "Ed448", 448
    if HAS_CRYPTOGRAPHY and isinstance(obj, ed448.Ed448PrivateKey):
        return "Ed448", 448
    if HAS_CRYPTOGRAPHY and isinstance(obj, dsa.DSAPublicKey):
        return "DSA", obj.key_size
    if HAS_CRYPTOGRAPHY and isinstance(obj, dsa.DSAPrivateKey):
        return "DSA", obj.key_size
    name = type(obj).__name__
    return name, None


def _findings_from_oids(source: str, der: bytes, kind: str) -> list[Finding]:
    findings: list[Finding] = []
    names = []
    for oid in extract_oids(der):
        mapped = oid_to_name(oid)
        if mapped:
            names.append(mapped)
    # Prefer specific signature/KEM names over generic containers.
    interesting = [
        name
        for name in names
        if name
        not in {
            "EC",
            "P-256",
            "P-384",
            "P-521",
            "SHA-256",
            "SHA-384",
            "SHA-512",
        }
    ]
    if not interesting:
        interesting = names
    seen: set[str] = set()
    for name in interesting:
        if name in seen:
            continue
        seen.add(name)
        findings.append(
            Finding(
                source=source,
                kind=kind,
                algorithm=name,
                extra={"oids": extract_oids(der), "parser": "oid"},
            )
        )
    return findings


def _parse_certificate(source: str, pem: str, der: bytes) -> list[Finding]:
    findings: list[Finding] = []
    extra: dict[str, Any] = {"parser": "fallback"}

    if HAS_CRYPTOGRAPHY:
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
            pub = cert.public_key()
            algo, bits = _key_info_from_crypto(pub)
            sig_oid = cert.signature_algorithm_oid.dotted_string
            sig_name = oid_to_name(sig_oid) or cert.signature_algorithm_oid._name
            extra = {
                "parser": "cryptography",
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "not_before": cert.not_valid_before_utc.isoformat(),
                "not_after": cert.not_valid_after_utc.isoformat(),
                "signature_algorithm": sig_name,
                "serial": str(cert.serial_number),
            }
            findings.append(
                Finding(
                    source=source,
                    kind="certificate",
                    algorithm=algo,
                    bits=bits,
                    extra=extra,
                )
            )
            findings.append(
                Finding(
                    source=source,
                    kind="signature",
                    algorithm=sig_name,
                    bits=bits if algo == "RSA" else None,
                    extra={"parser": "cryptography", "role": "certificate-signature"},
                )
            )
            return findings
        except Exception:
            pass

    text = _openssl_text(pem, "cert")
    if text:
        algo = "unknown"
        bits = None
        sig = None
        subject = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Public Key Algorithm:"):
                algo = canonical_name(stripped.split(":", 1)[1].strip())
            elif "Public-Key:" in stripped:
                digits = "".join(ch for ch in stripped if ch.isdigit())
                bits = int(digits) if digits else bits
            elif stripped.startswith("Signature Algorithm:") and sig is None:
                sig = canonical_name(stripped.split(":", 1)[1].strip())
            elif stripped.startswith("Subject:"):
                subject = stripped.split(":", 1)[1].strip()
        extra = {"parser": "openssl", "subject": subject, "openssl_text": True}
        # OpenSSL 3.0 often cannot name PQC public keys and prints the OID instead.
        if algo in {"unknown", ""} or algo[:1].isdigit():
            oid_findings = _findings_from_oids(source, der, "certificate")
            if oid_findings:
                return oid_findings
        findings.append(Finding(source=source, kind="certificate", algorithm=algo, bits=bits, extra=extra))
        if sig:
            findings.append(
                Finding(
                    source=source,
                    kind="signature",
                    algorithm=sig,
                    extra={"parser": "openssl", "role": "certificate-signature"},
                )
            )
        if findings:
            return findings

    oid_findings = _findings_from_oids(source, der, "certificate")
    if oid_findings:
        return oid_findings
    return [Finding(source=source, kind="certificate", algorithm="unknown", extra={"parser": "none"})]


def _parse_key(source: str, pem: str, der: bytes, label: str) -> list[Finding]:
    private = "PRIVATE" in label
    kind = "private-key" if private else "public-key"

    if HAS_CRYPTOGRAPHY:
        try:
            if private:
                key = load_pem_private_key(pem.encode("utf-8"), password=None)
                pub = key.public_key()
            else:
                pub = load_pem_public_key(pem.encode("utf-8"))
            algo, bits = _key_info_from_crypto(pub)
            return [
                Finding(
                    source=source,
                    kind=kind,
                    algorithm=algo,
                    bits=bits,
                    extra={"parser": "cryptography", "pem_label": label},
                )
            ]
        except Exception:
            pass

    text = _openssl_text(pem, "key")
    if text:
        algo = "RSA" if "RSA" in text else "ECDSA" if "ASN1 OID" in text or "NIST CURVE" in text else "unknown"
        if "ED25519" in text.upper() or "Ed25519" in text:
            algo = "Ed25519"
        bits = None
        for line in text.splitlines():
            if "Private-Key:" in line or "Public-Key:" in line:
                digits = "".join(ch for ch in line if ch.isdigit())
                bits = int(digits) if digits else bits
        return [
            Finding(
                source=source,
                kind=kind,
                algorithm=algo,
                bits=bits,
                extra={"parser": "openssl", "pem_label": label},
            )
        ]

    oid_findings = _findings_from_oids(source, der, kind)
    if oid_findings:
        return oid_findings
    if "RSA" in label:
        return [Finding(source=source, kind=kind, algorithm="RSA", extra={"pem_label": label})]
    return [Finding(source=source, kind=kind, algorithm="unknown", extra={"pem_label": label})]


def parse_pem_text(source: str, text: str) -> list[Finding]:
    """Extract findings from PEM certificates and keys."""
    findings: list[Finding] = []
    for label, der in iter_pem_blocks(text):
        # Reconstruct a single PEM object for library parsers.
        import base64
        import textwrap

        body = "\n".join(textwrap.wrap(base64.b64encode(der).decode("ascii"), 64))
        pem = f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"
        if "CERTIFICATE" in label:
            findings.extend(_parse_certificate(source, pem, der))
        elif "KEY" in label:
            findings.extend(_parse_key(source, pem, der, label))
        else:
            findings.extend(_findings_from_oids(source, der, "crypto-material"))
    return findings
