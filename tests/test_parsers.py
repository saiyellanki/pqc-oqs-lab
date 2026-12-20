"""Parser coverage for PEM, SSH, configs, and offline TLS fixtures."""

from pathlib import Path

from cbom_scanner.der import decode_oid, encode_oid, extract_oids, iter_pem_blocks
from cbom_scanner.oids import oid_to_name
from cbom_scanner.parsers.config import parse_config_text
from cbom_scanner.parsers.offline import parse_offline_tls
from cbom_scanner.parsers.pem import parse_pem_text
from cbom_scanner.parsers.ssh import parse_ssh_text


def test_oid_roundtrip() -> None:
    oid = "2.16.840.1.101.3.4.3.18"
    assert decode_oid(encode_oid(oid)) == oid
    assert oid_to_name(oid) == "ML-DSA-65"


def test_parse_rsa_certificate(classical_dir: Path) -> None:
    text = (classical_dir / "rsa2048.crt").read_text(encoding="utf-8")
    findings = parse_pem_text("rsa2048.crt", text)
    algorithms = {item.algorithm for item in findings}
    assert any("RSA" in name or name == "RSA" for name in algorithms)
    assert any(item.kind == "certificate" for item in findings)


def test_parse_ed25519_certificate(classical_dir: Path) -> None:
    text = (classical_dir / "ed25519.crt").read_text(encoding="utf-8")
    findings = parse_pem_text("ed25519.crt", text)
    assert any("ED25519" in item.algorithm.upper() or item.algorithm == "Ed25519" for item in findings)


def test_parse_pqc_fixture_oids(examples_dir: Path) -> None:
    text = (examples_dir / "certs" / "mldsa65.crt").read_text(encoding="utf-8")
    blocks = list(iter_pem_blocks(text))
    assert blocks
    oids = extract_oids(blocks[0][1])
    assert "2.16.840.1.101.3.4.3.18" in oids
    findings = parse_pem_text("mldsa65.crt", text)
    assert any("ML-DSA-65" in item.algorithm or item.algorithm == "ML-DSA-65" for item in findings)


def test_ssh_public_key_and_config(examples_dir: Path) -> None:
    pub = (examples_dir / "ssh" / "id_ed25519.pub").read_text(encoding="utf-8")
    findings = parse_ssh_text("id_ed25519.pub", pub)
    assert findings
    assert findings[0].algorithm == "ssh-ed25519"
    cfg = (examples_dir / "configs" / "sshd_config.snippet").read_text(encoding="utf-8")
    cfg_findings = parse_ssh_text("sshd_config.snippet", cfg)
    algorithms = {item.algorithm for item in cfg_findings}
    assert "mlkem768x25519-sha256" in algorithms
    assert "ssh-rsa" in algorithms


def test_nginx_configs(examples_dir: Path) -> None:
    legacy = parse_config_text(
        "nginx-legacy.conf",
        (examples_dir / "configs" / "nginx-legacy.conf").read_text(encoding="utf-8"),
    )
    hybrid = parse_config_text(
        "nginx-hybrid.conf",
        (examples_dir / "configs" / "nginx-hybrid.conf").read_text(encoding="utf-8"),
    )
    legacy_algs = {item.algorithm.upper() for item in legacy}
    hybrid_algs = {item.algorithm.upper() for item in hybrid}
    assert any("TLSV1" == alg or alg == "TLSV1" or "TLSV1" in alg or alg == "TLS-1.0" for alg in legacy_algs) or any(
        "TLSV1" in item.algorithm.upper() or item.algorithm in {"TLSv1", "TLS-1.0"} for item in legacy
    )
    assert any("X25519MLKEM768" in item.algorithm.upper() or item.algorithm == "X25519MLKEM768" for item in hybrid)


def test_offline_tls_hybrid() -> None:
    findings = parse_offline_tls(
        "hybrid.example:443",
        {
            "endpoint": "hybrid.example:443",
            "protocol": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "group": "X25519MLKEM768",
            "peer_certificate": {
                "public_key_algorithm": "ML-DSA-65",
                "signature_algorithm": "ML-DSA-65",
            },
        },
    )
    algorithms = {item.algorithm for item in findings}
    assert "X25519MLKEM768" in algorithms
    assert "ML-DSA-65" in algorithms
    assert "AES-256-GCM" in algorithms
