"""Parse OpenSSH public keys and sshd/ssh configuration snippets."""

from __future__ import annotations

import re

from cbom_scanner.models import Finding

SSH_PUB = re.compile(
    r"^(ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(?:256|384|521)|rsa-sha2-(?:256|512)|sk-[^\s]+)\s+(\S+)",
    re.MULTILINE,
)

KEX_LINE = re.compile(r"^\s*KexAlgorithms\s+(.+)$", re.IGNORECASE | re.MULTILINE)
HOSTKEY_LINE = re.compile(r"^\s*HostKeyAlgorithms\s+(.+)$", re.IGNORECASE | re.MULTILINE)
PUBKEY_LINE = re.compile(r"^\s*PubkeyAccepted(?:Algorithms|KeyTypes)\s+(.+)$", re.IGNORECASE | re.MULTILINE)

SSH_ALG_SPLIT = re.compile(r"[,\s]+")


def parse_ssh_text(source: str, text: str) -> list[Finding]:
    """Extract SSH host/user key types and negotiated algorithm lists."""
    findings: list[Finding] = []
    for match in SSH_PUB.finditer(text):
        key_type = match.group(1)
        bits = None
        if "nistp256" in key_type:
            bits = 256
        elif "nistp384" in key_type:
            bits = 384
        elif "nistp521" in key_type:
            bits = 521
        findings.append(
            Finding(
                source=source,
                kind="ssh-key",
                algorithm=key_type,
                bits=bits,
                extra={"parser": "ssh-public"},
            )
        )

    for regex, role in (
        (KEX_LINE, "kex"),
        (HOSTKEY_LINE, "host-key"),
        (PUBKEY_LINE, "pubkey"),
    ):
        for match in regex.finditer(text):
            raw = match.group(1).strip().strip('"')
            if raw.startswith("+") or raw.startswith("-") or raw.startswith("^"):
                raw = raw[1:]
            for token in SSH_ALG_SPLIT.split(raw):
                token = token.strip()
                if not token:
                    continue
                findings.append(
                    Finding(
                        source=source,
                        kind="ssh-config",
                        algorithm=token,
                        extra={"parser": "ssh-config", "role": role},
                    )
                )
    return findings
