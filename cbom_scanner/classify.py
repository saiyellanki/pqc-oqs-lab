"""Classify algorithms against NIST PQC readiness and deprecation timelines."""

from __future__ import annotations

import re

from cbom_scanner.models import Classification
from cbom_scanner.oids import name_to_oid, oid_to_name

# Canonical names used throughout reports and CycloneDX output.
_ALIASES: dict[str, str] = {
    "rsa": "RSA",
    "rsaencryption": "RSA",
    "rsa-oaep": "RSA",
    "sha1withrsaencryption": "SHA1-RSA",
    "sha1-rsa": "SHA1-RSA",
    "sha1withrsa": "SHA1-RSA",
    "md5withrsaencryption": "MD5-RSA",
    "md5-rsa": "MD5-RSA",
    "sha256withrsaencryption": "SHA256-RSA",
    "sha256-rsa": "SHA256-RSA",
    "sha384withrsaencryption": "SHA384-RSA",
    "sha512withrsaencryption": "SHA512-RSA",
    "ecdsa": "ECDSA",
    "ec": "ECDSA",
    "id-ecpublickey": "ECDSA",
    "ecdsa-with-sha1": "ECDSA-SHA1",
    "ecdsa-sha1": "ECDSA-SHA1",
    "ecdsa-with-sha256": "ECDSA-SHA256",
    "ecdsa-sha256": "ECDSA-SHA256",
    "prime256v1": "P-256",
    "secp256r1": "P-256",
    "p-256": "P-256",
    "p256": "P-256",
    "secp384r1": "P-384",
    "p-384": "P-384",
    "secp521r1": "P-521",
    "p-521": "P-521",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "eddsa": "Ed25519",
    "x25519": "X25519",
    "x448": "X448",
    "dsa": "DSA",
    "sha-1": "SHA-1",
    "sha1": "SHA-1",
    "sha-256": "SHA-256",
    "sha256": "SHA-256",
    "sha-384": "SHA-384",
    "sha384": "SHA-384",
    "sha-512": "SHA-512",
    "sha512": "SHA-512",
    "md5": "MD5",
    "aes-128-gcm": "AES-128-GCM",
    "aes128-gcm": "AES-128-GCM",
    "aes-256-gcm": "AES-256-GCM",
    "aes256-gcm": "AES-256-GCM",
    "aes-128": "AES-128",
    "aes-256": "AES-256",
    "chacha20-poly1305": "ChaCha20-Poly1305",
    "ml-kem-512": "ML-KEM-512",
    "mlkem512": "ML-KEM-512",
    "kyber512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "mlkem768": "ML-KEM-768",
    "kyber768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
    "mlkem1024": "ML-KEM-1024",
    "kyber1024": "ML-KEM-1024",
    "ml-kem": "ML-KEM-768",
    "ml-dsa-44": "ML-DSA-44",
    "mldsa44": "ML-DSA-44",
    "dilithium2": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "mldsa65": "ML-DSA-65",
    "dilithium3": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "mldsa87": "ML-DSA-87",
    "dilithium5": "ML-DSA-87",
    "ml-dsa": "ML-DSA-65",
    "slh-dsa": "SLH-DSA-SHA2-128s",
    "slh-dsa-sha2-128s": "SLH-DSA-SHA2-128s",
    "slhdsa-sha2-128s": "SLH-DSA-SHA2-128s",
    "slhdsasha2128s": "SLH-DSA-SHA2-128s",
    "sphincs+": "SLH-DSA-SHA2-128s",
    "sphincssha2128ssimple": "SLH-DSA-SHA2-128s",
    "slh-dsa-sha2-128f": "SLH-DSA-SHA2-128f",
    "slh-dsa-shake-128s": "SLH-DSA-SHAKE-128s",
    "x25519mlkem768": "X25519MLKEM768",
    "x25519_mlkem768": "X25519MLKEM768",
    "x25519kyber768": "X25519MLKEM768",
    "x25519-mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "p256_mlkem768": "SecP256r1MLKEM768",
    "secp384r1mlkem1024": "SecP384r1MLKEM1024",
    "mlkem768x25519-sha256": "mlkem768x25519-sha256",
    "mlkem768x25519": "mlkem768x25519-sha256",
    "sntrup761x25519-sha512": "sntrup761x25519-sha512",
    "tlsv1": "TLS-1.0",
    "tlsv1.0": "TLS-1.0",
    "tls1": "TLS-1.0",
    "tls1.0": "TLS-1.0",
    "tls-1.0": "TLS-1.0",
    "tlsv1.1": "TLS-1.1",
    "tls1.1": "TLS-1.1",
    "tls-1.1": "TLS-1.1",
    "tlsv1.2": "TLS-1.2",
    "tls1.2": "TLS-1.2",
    "tls-1.2": "TLS-1.2",
    "tlsv1.3": "TLS-1.3",
    "tls1.3": "TLS-1.3",
    "tls-1.3": "TLS-1.3",
    "tls-aes-128-gcm-sha256": "AES-128-GCM",
    "tls-aes-256-gcm-sha384": "AES-256-GCM",
    "tls-chacha20-poly1305-sha256": "ChaCha20-Poly1305",
    "aes128-sha": "AES-128",
    "aes128": "AES-128",
    "aes256": "AES-256",
    "ecdhe": "ECDHE",
    "curve25519-sha256": "X25519",
    "curve25519": "X25519",
    "diffie-hellman-group14-sha1": "DH-SHA1",
    "diffie-hellman-group14-sha256": "DH",
    "ssh-rsa": "RSA",
    "rsa-sha2-256": "RSA",
    "rsa-sha2-512": "RSA",
    "ssh-dss": "DSA",
    "ecdsa-sha2-nistp256": "ECDSA-P256",
    "ecdsa-sha2-nistp384": "ECDSA-P384",
    "ssh-ed25519": "Ed25519",
    "ssh-ed448": "Ed448",
}


def _norm_token(value: str) -> str:
    return re.sub(r"[^a-z0-9.+_-]+", "", value.strip().lower())


def canonical_name(algorithm: str, bits: int | None = None) -> str:
    """Map a raw algorithm label to a canonical scanner name."""
    raw = algorithm.strip()
    if re.fullmatch(r"\d+(?:\.\d+)+", raw):
        mapped = oid_to_name(raw)
        if mapped:
            raw = mapped
    token = _norm_token(raw)
    hyphen = token.replace("_", "-")
    if token in _ALIASES:
        name = _ALIASES[token]
    elif hyphen in _ALIASES:
        name = _ALIASES[hyphen]
    else:
        compact = token.replace("-", "").replace("_", "")
        name = _ALIASES.get(compact, raw)
        if name == raw:
            upper = raw.upper().replace("_", "-")
            name = _ALIASES.get(_norm_token(upper), upper if upper else raw)

    if name == "RSA" and bits:
        return f"RSA-{bits}"
    if name in {"ECDSA", "ECDSA-SHA256", "ECDSA-SHA1", "EC"} and bits:
        if bits in {256, 384, 521}:
            curve = {256: "P256", 384: "P384", 521: "P521"}[bits]
            return f"ECDSA-{curve}"
    if name == "P-256":
        return "ECDSA-P256"
    if name == "P-384":
        return "ECDSA-P384"
    if name == "P-521":
        return "ECDSA-P521"
    return name


def _rsa_bits(name: str, bits: int | None) -> int | None:
    match = re.fullmatch(r"RSA-(\d+)", name)
    if match:
        return int(match.group(1))
    if name == "RSA":
        return bits
    return None


def classify(algorithm: str, bits: int | None = None) -> Classification:
    """Return the NIST-aligned classification for an algorithm label."""
    name = canonical_name(algorithm, bits)
    upper = name.upper()
    if name not in _ALIASES.values() and ("ECDHE-" in upper or "DHE-" in upper or upper.startswith("TLS-")):
        if "MLKEM" in upper or "KYBER" in upper:
            name = "X25519MLKEM768"
        elif "SHA1" in upper or upper.endswith("-SHA") or upper.endswith("_SHA"):
            return Classification(
                name=algorithm.strip(),
                family="TLS-cipher",
                primitive="ae",
                nist_status="deprecated",
                quantum_vulnerable=True,
                hndl_risk="critical",
                readiness="retire-now",
                replacement="TLS 1.3 with AES-GCM and X25519MLKEM768",
                notes="Cipher suites that still use SHA-1 or static RSA key exchange should be retired.",
                classical_security_level=80,
                nist_quantum_security_level=0,
                crypto_functions=("encrypt", "decrypt"),
            )
        elif "ECDHE" in upper or "DHE" in upper:
            name = "ECDHE" if "ECDHE" in upper else "DH"
    rsa_bits = _rsa_bits(name, bits)

    if name in {"MD5", "MD5-RSA"}:
        return Classification(
            name=name,
            family="MD5",
            primitive="hash" if name == "MD5" else "signature",
            nist_status="disallowed",
            quantum_vulnerable=True,
            hndl_risk="critical",
            readiness="retire-now",
            replacement="SHA-256 or SHA-384",
            notes="MD5 is broken for collision resistance and is disallowed.",
            oid=name_to_oid(name),
            classical_security_level=0,
            nist_quantum_security_level=0,
            crypto_functions=("digest",) if name == "MD5" else ("sign", "verify"),
        )

    if name in {"SHA-1", "SHA1-RSA", "ECDSA-SHA1"}:
        return Classification(
            name=name,
            family="SHA-1",
            primitive="hash" if name == "SHA-1" else "signature",
            nist_status="deprecated",
            quantum_vulnerable=True,
            hndl_risk="critical",
            readiness="retire-now",
            replacement="SHA-256 signatures; ML-DSA-65 for long-lived trust",
            notes="SHA-1 signatures are deprecated now and disallowed for remaining uses after 2030.",
            oid=name_to_oid("SHA-1") if name == "SHA-1" else name_to_oid(name),
            classical_security_level=63,
            nist_quantum_security_level=0,
            deprecate_after="now",
            disallow_after="2030",
            crypto_functions=("digest",) if name == "SHA-1" else ("sign", "verify"),
        )

    if name in {"TLS-1.0", "TLS-1.1"}:
        return Classification(
            name=name,
            family="TLS",
            primitive="other",
            nist_status="disallowed",
            quantum_vulnerable=True,
            hndl_risk="critical",
            readiness="retire-now",
            replacement="TLS 1.3 with X25519MLKEM768 preferred and X25519 fallback",
            notes="TLS 1.0 and TLS 1.1 are retired. Move to TLS 1.3.",
            classical_security_level=0,
            nist_quantum_security_level=0,
            deprecate_after="now",
            disallow_after="now",
        )

    if name == "TLS-1.2":
        return Classification(
            name=name,
            family="TLS",
            primitive="other",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="high",
            readiness="migrate",
            replacement="TLS 1.3 with X25519MLKEM768",
            notes="TLS 1.2 can still be classical-only. Prefer TLS 1.3 and hybrid key exchange.",
            classical_security_level=112,
            nist_quantum_security_level=0,
        )

    if name == "TLS-1.3":
        return Classification(
            name=name,
            family="TLS",
            primitive="other",
            nist_status="acceptable",
            quantum_vulnerable=False,
            hndl_risk="low",
            readiness="protocol-ready",
            replacement="Keep TLS 1.3 and prefer X25519MLKEM768",
            notes="TLS 1.3 is the required protocol baseline. Confirm the negotiated group is hybrid or PQC.",
            classical_security_level=128,
            nist_quantum_security_level=0,
        )

    if rsa_bits is not None or name == "RSA" or name.startswith("SHA256-RSA") or name.startswith("SHA384-RSA") or name.startswith("SHA512-RSA"):
        # RSA branch only. Other algorithms may also carry a bit size.
        size = rsa_bits or bits or 0
        display = f"RSA-{size}" if size else (name if name.startswith("RSA") else "RSA")
        if size and size < 2048:
            return Classification(
                name=display,
                family="RSA",
                primitive="signature",
                nist_status="disallowed",
                quantum_vulnerable=True,
                hndl_risk="critical",
                readiness="retire-now",
                replacement="RSA-3072 as a stopgap; ML-DSA-65 as the target signature",
                notes="RSA below 2048 bits is weak today, including against classical factoring progress.",
                oid=name_to_oid("RSA"),
                parameter_set=str(size) if size else None,
                classical_security_level=80 if size >= 1024 else 0,
                nist_quantum_security_level=0,
                deprecate_after="now",
                disallow_after="now",
                crypto_functions=("sign", "verify", "encrypt", "decrypt"),
            )
        classical = 112 if size <= 2048 or size == 0 else 128 if size < 4096 else 152
        return Classification(
            name=display if size else name,
            family="RSA",
            primitive="signature",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="high" if size <= 2048 or size == 0 else "medium",
            readiness="quantum-vulnerable",
            replacement="ML-DSA-65 (FIPS 204); SLH-DSA for conservative long-lived roots",
            notes="RSA remains acceptable classically through 2030, then deprecated, and disallowed after 2035. Larger RSA does not stop a quantum computer.",
            oid=name_to_oid("RSA"),
            parameter_set=str(size) if size else None,
            classical_security_level=classical,
            nist_quantum_security_level=0,
            deprecate_after="2030",
            disallow_after="2035",
            crypto_functions=("sign", "verify", "encrypt", "decrypt"),
        )

    if name in {"DSA"}:
        return Classification(
            name="DSA",
            family="DSA",
            primitive="signature",
            nist_status="disallowed",
            quantum_vulnerable=True,
            hndl_risk="critical",
            readiness="retire-now",
            replacement="ML-DSA-65 or Ed25519 as a short-term classical stopgap",
            notes="DSA/DSS is obsolete and quantum-vulnerable.",
            classical_security_level=80,
            nist_quantum_security_level=0,
            crypto_functions=("sign", "verify"),
        )

    if name.startswith("ECDSA") or name in {"P-256", "P-384", "P-521"}:
        curve = "P-256"
        classical = 128
        if "384" in name:
            curve, classical = "P-384", 192
        elif "521" in name:
            curve, classical = "P-521", 256
        return Classification(
            name=name if name.startswith("ECDSA") else f"ECDSA-{curve.replace('-', '')}",
            family="ECDSA",
            primitive="signature",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="medium",
            readiness="quantum-vulnerable",
            replacement="ML-DSA-65 for general signatures; SLH-DSA for conservative roots",
            notes="ECDSA is quantum-vulnerable. NIST IR 8547 deprecates it after 2030 and disallows it after 2035.",
            oid=name_to_oid("ECDSA-SHA256"),
            parameter_set=curve,
            classical_security_level=classical,
            nist_quantum_security_level=0,
            deprecate_after="2030",
            disallow_after="2035",
            crypto_functions=("sign", "verify"),
            curve=curve,
        )

    if name in {"Ed25519", "Ed448"}:
        return Classification(
            name=name,
            family="EdDSA",
            primitive="signature",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="medium",
            readiness="quantum-vulnerable",
            replacement="ML-DSA-65",
            notes="EdDSA is classically strong and quantum-vulnerable. Plan the move to ML-DSA.",
            oid=name_to_oid(name),
            parameter_set="256" if name == "Ed25519" else "448",
            classical_security_level=128 if name == "Ed25519" else 224,
            nist_quantum_security_level=0,
            deprecate_after="2030",
            disallow_after="2035",
            crypto_functions=("sign", "verify"),
        )

    if name in {"ECDHE"}:
        return Classification(
            name="ECDHE",
            family="ECDH",
            primitive="key-agree",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="high",
            readiness="quantum-vulnerable",
            replacement="X25519MLKEM768",
            notes="Classical ephemeral ECDH is a harvest-now, decrypt-later exposure.",
            classical_security_level=128,
            nist_quantum_security_level=0,
            deprecate_after="2030",
            disallow_after="2035",
            crypto_functions=("keyderive",),
        )

    if name in {"DH", "DH-SHA1"}:
        sha1 = name == "DH-SHA1"
        return Classification(
            name=name,
            family="DH",
            primitive="key-agree",
            nist_status="deprecated" if sha1 else "acceptable",
            quantum_vulnerable=True,
            hndl_risk="critical" if sha1 else "high",
            readiness="retire-now" if sha1 else "quantum-vulnerable",
            replacement="mlkem768x25519-sha256",
            notes="Finite-field Diffie-Hellman is quantum-vulnerable. SHA-1 KEX hashes should be retired now.",
            classical_security_level=112,
            nist_quantum_security_level=0,
            deprecate_after="now" if sha1 else "2030",
            disallow_after="2030" if sha1 else "2035",
            crypto_functions=("keyderive",),
        )

    if name in {"X25519", "X448"}:
        return Classification(
            name=name,
            family="ECDH",
            primitive="key-agree",
            nist_status="acceptable",
            quantum_vulnerable=True,
            hndl_risk="high",
            readiness="quantum-vulnerable",
            replacement="X25519MLKEM768",
            notes="Classical-only key exchange is a harvest-now, decrypt-later exposure. Prefer hybrid ML-KEM.",
            oid=name_to_oid(name),
            parameter_set="256" if name == "X25519" else "448",
            classical_security_level=128 if name == "X25519" else 224,
            nist_quantum_security_level=0,
            deprecate_after="2030",
            disallow_after="2035",
            crypto_functions=("keyderive",),
        )

    if name in {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256", "sntrup761x25519-sha512"}:
        level = 5 if "1024" in name else 3
        return Classification(
            name=name,
            family="hybrid-KEM",
            primitive="combiner",
            nist_status="quantum-ready",
            quantum_vulnerable=False,
            hndl_risk="low",
            readiness="hybrid-ready",
            replacement="Keep the hybrid until policy requires PQC-only",
            notes="Hybrid key exchange stays secure if either the classical or ML-KEM component holds.",
            parameter_set="768" if "768" in name or "x25519" in name.lower() else "1024",
            classical_security_level=128,
            nist_quantum_security_level=level,
            crypto_functions=("encapsulate", "decapsulate", "keyderive"),
        )

    if name.startswith("ML-KEM"):
        level = {"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}.get(name, 3)
        classical = {"ML-KEM-512": 128, "ML-KEM-768": 192, "ML-KEM-1024": 256}.get(name, 192)
        return Classification(
            name=name,
            family="ML-KEM",
            primitive="kem",
            nist_status="quantum-ready",
            quantum_vulnerable=False,
            hndl_risk="none",
            readiness="pqc-ready",
            replacement="ML-KEM-768 is the default; ML-KEM-1024 for higher assurance",
            notes="NIST FIPS 203 key encapsulation. Prefer hybrids in protocols while ecosystems mature.",
            oid=name_to_oid(name),
            parameter_set=name.split("-")[-1],
            classical_security_level=classical,
            nist_quantum_security_level=level,
            crypto_functions=("encapsulate", "decapsulate", "keygen"),
        )

    if name.startswith("ML-DSA"):
        level = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}.get(name, 3)
        classical = {"ML-DSA-44": 128, "ML-DSA-65": 192, "ML-DSA-87": 256}.get(name, 192)
        return Classification(
            name=name,
            family="ML-DSA",
            primitive="signature",
            nist_status="quantum-ready",
            quantum_vulnerable=False,
            hndl_risk="none",
            readiness="pqc-ready",
            replacement="ML-DSA-65 is the default signature; ML-DSA-87 for CNSA 2.0",
            notes="NIST FIPS 204 lattice signature. Public keys and signatures are larger than Ed25519.",
            oid=name_to_oid(name),
            parameter_set=name.split("-")[-1],
            classical_security_level=classical,
            nist_quantum_security_level=level,
            crypto_functions=("sign", "verify", "keygen"),
        )

    if name.startswith("SLH-DSA"):
        return Classification(
            name=name,
            family="SLH-DSA",
            primitive="signature",
            nist_status="quantum-ready",
            quantum_vulnerable=False,
            hndl_risk="none",
            readiness="pqc-ready",
            replacement="SLH-DSA for conservative, long-lived roots of trust",
            notes="NIST FIPS 205 hash-based signature. Slow signing and large signatures; security rests on hashes.",
            oid=name_to_oid(name) or name_to_oid("SLH-DSA-SHA2-128s"),
            parameter_set=name.replace("SLH-DSA-", ""),
            classical_security_level=128,
            nist_quantum_security_level=1,
            crypto_functions=("sign", "verify", "keygen"),
        )

    if name in {"SHA-256", "SHA-384", "SHA-512"}:
        bits_map = {"SHA-256": 128, "SHA-384": 192, "SHA-512": 256}
        q_map = {"SHA-256": 2, "SHA-384": 3, "SHA-512": 4}
        return Classification(
            name=name,
            family="SHA-2",
            primitive="hash",
            nist_status="acceptable",
            quantum_vulnerable=False,
            hndl_risk="none",
            readiness="symmetric-ok",
            replacement="Keep SHA-256 or stronger; CNSA 2.0 prefers SHA-384 or SHA-512",
            notes="SHA-2 remains acceptable. Quantum attacks do not require replacing SHA-256 for most uses.",
            oid=name_to_oid(name),
            parameter_set=name.split("-")[-1],
            classical_security_level=bits_map[name],
            nist_quantum_security_level=q_map[name],
            crypto_functions=("digest",),
        )

    if name.startswith("AES") or name == "ChaCha20-Poly1305":
        return Classification(
            name=name,
            family="AEAD" if "GCM" in name or "Poly1305" in name else "AES",
            primitive="ae" if "GCM" in name or "Poly1305" in name else "block-cipher",
            nist_status="acceptable",
            quantum_vulnerable=False,
            hndl_risk="none",
            readiness="symmetric-ok",
            replacement="AES-128 or AES-256; CNSA 2.0 requires AES-256",
            notes="Symmetric encryption remains acceptable. Harvest-now risk is driven by the key exchange that protected the session keys.",
            parameter_set="256" if "256" in name else "128" if "128" in name else None,
            classical_security_level=256 if "256" in name else 128,
            nist_quantum_security_level=5 if "256" in name else 1,
            crypto_functions=("encrypt", "decrypt"),
        )

    return Classification(
        name=name or algorithm,
        family="unknown",
        primitive="unknown",
        nist_status="unknown",
        quantum_vulnerable=True,
        hndl_risk="medium",
        readiness="review",
        replacement="Identify the algorithm and map it to the default PQC profile",
        notes="Unrecognized algorithm. Record it in the CBOM and review with the system owner.",
        classical_security_level=0,
        nist_quantum_security_level=0,
    )


KNOWN_TOKENS = tuple(sorted(set(_ALIASES) | {k.lower() for k in _ALIASES.values()}, key=len, reverse=True))
