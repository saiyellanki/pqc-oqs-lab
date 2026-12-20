"""Risk classification against NIST PQC timelines."""

from cbom_scanner.classify import canonical_name, classify


def test_rsa_1024_is_retire_now() -> None:
    result = classify("RSA", 1024)
    assert result.name == "RSA-1024"
    assert result.readiness == "retire-now"
    assert result.hndl_risk == "critical"
    assert result.quantum_vulnerable is True


def test_rsa_2048_is_quantum_vulnerable() -> None:
    result = classify("rsaEncryption", 2048)
    assert result.name == "RSA-2048"
    assert result.readiness == "quantum-vulnerable"
    assert result.deprecate_after == "2030"
    assert result.disallow_after == "2035"
    assert result.hndl_risk == "high"


def test_ecdsa_and_ed25519() -> None:
    ecdsa = classify("ecdsa-with-SHA256", 256)
    assert ecdsa.family == "ECDSA"
    assert ecdsa.quantum_vulnerable is True
    ed = classify("ED25519")
    assert ed.name == "Ed25519"
    assert ed.replacement.startswith("ML-DSA-65")


def test_sha1_and_legacy_tls() -> None:
    sha1 = classify("sha1WithRSAEncryption")
    assert sha1.readiness == "retire-now"
    tls = classify("TLSv1")
    assert tls.name == "TLS-1.0"
    assert tls.hndl_risk == "critical"
    tls11 = classify("TLS 1.1")
    assert tls11.name == "TLS-1.1"


def test_hybrid_and_pqc_algorithms() -> None:
    hybrid = classify("X25519MLKEM768")
    assert hybrid.readiness == "hybrid-ready"
    assert hybrid.quantum_vulnerable is False
    kem = classify("mlkem768")
    assert kem.name == "ML-KEM-768"
    assert kem.nist_quantum_security_level == 3
    dsa = classify("mldsa65")
    assert dsa.name == "ML-DSA-65"
    slh = classify("SLH-DSA-SHA2-128s")
    assert slh.family == "SLH-DSA"
    assert slh.readiness == "pqc-ready"


def test_classical_kex_is_hndl_high() -> None:
    result = classify("X25519")
    assert result.hndl_risk == "high"
    assert "X25519MLKEM768" in result.replacement


def test_canonical_aliases() -> None:
    assert canonical_name("x25519_mlkem768") == "X25519MLKEM768"
    assert canonical_name("kyber768") == "ML-KEM-768"
    assert canonical_name("ssh-ed25519") == "Ed25519"
