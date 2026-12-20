"""Walk files and endpoints, classify findings, and drop exact duplicates."""

from __future__ import annotations

from pathlib import Path

from cbom_scanner.classify import classify
from cbom_scanner.models import Finding
from cbom_scanner.parsers.config import parse_config_text
from cbom_scanner.parsers.offline import load_offline_file
from cbom_scanner.parsers.pem import parse_pem_text
from cbom_scanner.parsers.ssh import parse_ssh_text
from cbom_scanner.parsers.tls import scan_tls_endpoint

SKIP_DIR_NAMES = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"}
TEXT_SUFFIXES = {
    ".pem",
    ".crt",
    ".cer",
    ".cert",
    ".key",
    ".pub",
    ".cnf",
    ".conf",
    ".cfg",
    ".ini",
    ".txt",
    ".json",
    ".yml",
    ".yaml",
    ".snippet",
}
CONFIG_SUFFIXES = {".cnf", ".conf", ".cfg", ".ini", ".yml", ".yaml"}
PEM_HINTS = ("BEGIN CERTIFICATE", "BEGIN PUBLIC KEY", "BEGIN PRIVATE KEY", "BEGIN RSA", "BEGIN EC")


def classify_findings(findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        finding.classification = classify(finding.algorithm, finding.bits)
        if finding.classification:
            finding.algorithm = finding.classification.name
    return findings


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.source, finding.kind, finding.algorithm, str(finding.bits))
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _looks_like_ssh(path: Path, text: str) -> bool:
    if path.suffix == ".pub" or path.name.startswith("id_") or path.name in {"authorized_keys", "sshd_config", "ssh_config"}:
        return True
    return "ssh-rsa " in text or "ssh-ed25519 " in text or "ecdsa-sha2-" in text or "KexAlgorithms" in text


def scan_file(path: Path, offline: bool = False) -> list[Finding]:
    source = str(path)
    suffix = path.suffix.lower()
    name = path.name.lower()

    if suffix == ".json" or name.endswith(".tls.json"):
        try:
            return load_offline_file(path)
        except Exception:
            if offline:
                return []
            # Fall through to text parsers for non-fixture JSON.

    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        try:
            der = path.read_bytes()
        except OSError:
            return []
        # Binary DER certificate or key: wrap via PEM parser after encoding.
        import base64

        pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode("ascii") + "\n-----END CERTIFICATE-----\n"
        return parse_pem_text(source, pem)

    findings: list[Finding] = []
    if any(hint in text for hint in PEM_HINTS):
        findings.extend(parse_pem_text(source, text))
    if _looks_like_ssh(path, text):
        findings.extend(parse_ssh_text(source, text))
    if suffix in CONFIG_SUFFIXES or "ssl_" in text or "MinProtocol" in text or "CipherString" in text:
        findings.extend(parse_config_text(source, text))
    return findings


def scan_path(path: Path, offline: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if path.is_file():
        findings.extend(scan_file(path, offline=offline))
    elif path.is_dir():
        for child in sorted(path.rglob("*")):
            if any(part in SKIP_DIR_NAMES for part in child.parts):
                continue
            if not child.is_file():
                continue
            if child.suffix.lower() not in TEXT_SUFFIXES and child.suffix != "":
                # Still scan extensionless OpenSSH public keys and configs.
                if child.name not in {"sshd_config", "ssh_config", "authorized_keys"} and not child.name.endswith(".pub"):
                    continue
            findings.extend(scan_file(child, offline=offline))
    return classify_findings(_dedupe(findings))


def scan_targets(
    paths: list[str],
    offline: bool = False,
    live_targets: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for raw in paths:
        findings.extend(scan_path(Path(raw), offline=offline))
    if live_targets and not offline:
        for target in live_targets:
            findings.extend(scan_tls_endpoint(target))
    return classify_findings(_dedupe(findings))
