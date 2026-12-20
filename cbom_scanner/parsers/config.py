"""Parse nginx, OpenSSL, and TLS configuration snippets for algorithm choices."""

from __future__ import annotations

import re

from cbom_scanner.classify import canonical_name
from cbom_scanner.models import Finding

DIRECTIVE = re.compile(
    r"^\s*(ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_conf_command|"
    r"MinProtocol|MaxProtocol|CipherString|CipherSuites|Groups|Curves|"
    r"SignatureAlgorithms|Ciphersuites|protocol|curves|kex_algorithms)\s*[=:]?\s*(.+?)\s*;?\s*$",
    re.IGNORECASE | re.MULTILINE,
)

TOKEN_SPLIT = re.compile(r"[:\s,]+")

INTERESTING = re.compile(
    r"(TLS.?1\.[0-3]|TLSv1(?:\.[0-3])?|X25519MLKEM768|X25519|ML-?KEM-?\d+|ML-?DSA-?\d+|"
    r"SLH-?DSA[\w-]*|ECDHE|ECDSA|ED25519|RSA|SHA-?1|SHA1|MD5|AES-?128|AES-?256|"
    r"CHACHA20|P-?256|P-?384|prime256v1|secp384r1|KYBER\d+)",
    re.IGNORECASE,
)


def _tokens(value: str) -> list[str]:
    cleaned = value.split("#", 1)[0].strip().strip(";").strip('"').strip("'")
    return [tok for tok in TOKEN_SPLIT.split(cleaned) if tok]


def parse_config_text(source: str, text: str) -> list[Finding]:
    """Extract algorithm and protocol findings from TLS configuration text."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(algorithm: str, directive: str) -> None:
        key = (algorithm, directive)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                source=source,
                kind="config",
                algorithm=algorithm,
                extra={"parser": "config", "directive": directive},
            )
        )

    for match in DIRECTIVE.finditer(text):
        directive = match.group(1)
        value = match.group(2)
        for token in _tokens(value):
            if token.upper() in {"GROUPS", "CURVES"}:
                continue
            if token.startswith("@") or token.upper() in {"DEFAULT", "HIGH", "MEDIUM", "LOW"}:
                continue
            if "/" in token or token.endswith(".crt") or token.endswith(".pem"):
                continue
            add(token, directive)

    # Catch algorithm names that appear outside the directive grammar.
    for match in INTERESTING.finditer(text):
        token = match.group(1)
        canonical = canonical_name(token)
        add(canonical if canonical else token, "text")

    return findings
