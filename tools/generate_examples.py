#!/usr/bin/env python3
"""Generate public example fixtures for offline CBOM scans.

Private keys stay out of git. Certificates, SSH public keys, configs, and
offline TLS observations are enough for `pqc-cbom scan examples/ --offline`.
"""

from __future__ import annotations

import base64
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cbom_scanner.der import der_tlv, encode_oid  # noqa: E402

EXAMPLES = ROOT / "examples"
CERTS = EXAMPLES / "certs"
SSH = EXAMPLES / "ssh"
CONFIGS = EXAMPLES / "configs"
OFFLINE = EXAMPLES / "offline"


def run(args: list[str], cwd: Path | None = None) -> None:
    subprocess.run(args, check=True, cwd=cwd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_pem(path: Path, label: str, der: bytes) -> None:
    body = base64.encodebytes(der).decode("ascii")
    path.write_text(f"-----BEGIN {label}-----\n{body}-----END {label}-----\n", encoding="utf-8")


def oid_tlv(oid: str) -> bytes:
    return der_tlv(0x06, encode_oid(oid))


def alg_id(oid: str) -> bytes:
    return der_tlv(0x30, oid_tlv(oid))


def synthetic_pqc_cert(path: Path, sig_oid: str, key_oid: str, cn: str) -> None:
    """Build a structurally parseable X.509-like certificate that carries PQC OIDs.

    These fixtures are for inventory scanning. They are not signed production
    certificates. The Docker lab generates real ML-DSA and SLH-DSA material.
    """
    cn_bytes = cn.encode("utf-8")
    name = der_tlv(
        0x30,
        der_tlv(
            0x31,
            der_tlv(0x30, oid_tlv("2.5.4.3") + der_tlv(0x0C, cn_bytes)),
        ),
    )
    validity = der_tlv(
        0x30,
        der_tlv(0x17, b"260101000000Z") + der_tlv(0x17, b"290101000000Z"),
    )
    spki = der_tlv(0x30, alg_id(key_oid) + der_tlv(0x03, b"\x00" + b"\x11" * 32))
    tbs = der_tlv(
        0x30,
        der_tlv(0xA0, der_tlv(0x02, b"\x02"))
        + der_tlv(0x02, b"\x01")
        + alg_id(sig_oid)
        + name
        + validity
        + name
        + spki,
    )
    cert = der_tlv(0x30, tbs + alg_id(sig_oid) + der_tlv(0x03, b"\x00" + b"\x22" * 32))
    write_pem(path, "CERTIFICATE", cert)


def generate_classical() -> None:
    CERTS.mkdir(parents=True, exist_ok=True)
    work = EXAMPLES / ".gen"
    work.mkdir(exist_ok=True)

    specs = [
        ("rsa1024", ["openssl", "req", "-x509", "-newkey", "rsa:1024", "-keyout", str(work / "rsa1024.key"),
                     "-out", str(CERTS / "rsa1024.crt"), "-days", "30", "-nodes", "-subj", "/CN=lab-rsa-1024"]),
        ("rsa2048", ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(work / "rsa2048.key"),
                     "-out", str(CERTS / "rsa2048.crt"), "-days", "30", "-nodes", "-subj", "/CN=lab-rsa-2048"]),
        ("ecdsa-p256", ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-keyout", str(work / "ecdsa-p256.key"), "-out", str(CERTS / "ecdsa-p256.crt"),
                        "-days", "30", "-nodes", "-subj", "/CN=lab-ecdsa-p256"]),
        ("ed25519", ["openssl", "req", "-x509", "-newkey", "ED25519", "-keyout", str(work / "ed25519.key"),
                     "-out", str(CERTS / "ed25519.crt"), "-days", "30", "-nodes", "-subj", "/CN=lab-ed25519"]),
        ("sha1-rsa2048", ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha1",
                          "-keyout", str(work / "sha1-rsa2048.key"), "-out", str(CERTS / "sha1-rsa2048.crt"),
                          "-days", "30", "-nodes", "-subj", "/CN=lab-sha1-rsa"]),
    ]
    for _, cmd in specs:
        run(cmd)

    SSH.mkdir(parents=True, exist_ok=True)
    run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(work / "ssh_rsa")])
    run(["openssl", "rsa", "-in", str(work / "ssh_rsa"), "-pubout", "-out", str(work / "ssh_rsa.pub.pem")])
    # Prefer OpenSSH public-key encoding when ssh-keygen is available.
    ssh_keygen = subprocess.run(["bash", "-lc", "command -v ssh-keygen"], capture_output=True, text=True)
    if ssh_keygen.returncode == 0:
        run(["ssh-keygen", "-t", "rsa", "-b", "2048", "-f", str(work / "id_rsa"), "-N", "", "-C", "lab-rsa"])
        run(["ssh-keygen", "-t", "ecdsa", "-b", "256", "-f", str(work / "id_ecdsa"), "-N", "", "-C", "lab-ecdsa"])
        run(["ssh-keygen", "-t", "ed25519", "-f", str(work / "id_ed25519"), "-N", "", "-C", "lab-ed25519"])
        for name in ("id_rsa.pub", "id_ecdsa.pub", "id_ed25519.pub"):
            (SSH / name).write_text((work / name).read_text(encoding="utf-8"), encoding="utf-8")
    else:
        (SSH / "id_ed25519.pub").write_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabFixtureEd25519PublicKeyMaterial lab-ed25519\n",
            encoding="utf-8",
        )

    for leftover in work.glob("*"):
        leftover.unlink()
    work.rmdir()


def generate_pqc_fixtures() -> None:
    synthetic_pqc_cert(CERTS / "mldsa65.crt", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.18", "lab-ml-dsa-65")
    synthetic_pqc_cert(
        CERTS / "slhdsa-sha2-128s.crt",
        "2.16.840.1.101.3.4.3.20",
        "2.16.840.1.101.3.4.3.20",
        "lab-slh-dsa-sha2-128s",
    )


def write_configs_and_offline() -> None:
    CONFIGS.mkdir(parents=True, exist_ok=True)
    OFFLINE.mkdir(parents=True, exist_ok=True)
    (CONFIGS / "nginx-legacy.conf").write_text(
        """# Legacy public listener: TLS 1.0/1.1 and classical-only groups.
server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ECDHE-RSA-AES128-SHA:AES128-SHA;
    ssl_ecdh_curve X25519:prime256v1;
    ssl_certificate /etc/ssl/rsa2048.crt;
}
""",
        encoding="utf-8",
    )
    (CONFIGS / "nginx-hybrid.conf").write_text(
        """# Target public listener from the companion guide.
server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    ssl_certificate /etc/ssl/ecdsa-p256.crt;
}
""",
        encoding="utf-8",
    )
    (CONFIGS / "openssl-legacy.cnf").write_text(
        """openssl_conf = default_conf

[default_conf]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1
CipherString = DEFAULT:@SECLEVEL=0
Groups = X25519:P-256
""",
        encoding="utf-8",
    )
    (CONFIGS / "openssl-hybrid.cnf").write_text(
        """openssl_conf = default_conf

[default_conf]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.2
CipherString = DEFAULT:@SECLEVEL=2
Groups = X25519MLKEM768:X25519:P-256
""",
        encoding="utf-8",
    )
    (CONFIGS / "sshd_config.snippet").write_text(
        """# Classical SSH baseline with a hybrid KEX candidate.
KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1
HostKeyAlgorithms ssh-ed25519,rsa-sha2-256,ssh-rsa
PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-256
""",
        encoding="utf-8",
    )

    (OFFLINE / "tls-legacy.json").write_text(
        """{
  "endpoint": "legacy.example:443",
  "protocol": "TLSv1.0",
  "cipher": "AES128-SHA",
  "group": "X25519",
  "peer_certificate": {
    "subject": "CN=legacy.example",
    "public_key_algorithm": "RSA",
    "public_key_bits": 1024,
    "signature_algorithm": "SHA1-RSA"
  }
}
""",
        encoding="utf-8",
    )
    (OFFLINE / "tls-classical.json").write_text(
        """{
  "endpoint": "classical.example:443",
  "protocol": "TLSv1.3",
  "cipher": "TLS_AES_128_GCM_SHA256",
  "group": "X25519",
  "peer_certificate": {
    "subject": "CN=classical.example",
    "public_key_algorithm": "ECDSA",
    "public_key_bits": 256,
    "signature_algorithm": "ECDSA-SHA256"
  }
}
""",
        encoding="utf-8",
    )
    (OFFLINE / "tls-hybrid.json").write_text(
        """{
  "endpoint": "hybrid.example:443",
  "protocol": "TLSv1.3",
  "cipher": "TLS_AES_256_GCM_SHA384",
  "group": "X25519MLKEM768",
  "peer_certificate": {
    "subject": "CN=hybrid.example",
    "public_key_algorithm": "ML-DSA-65",
    "signature_algorithm": "ML-DSA-65"
  }
}
""",
        encoding="utf-8",
    )


def main() -> int:
    generate_classical()
    generate_pqc_fixtures()
    write_configs_and_offline()
    print(f"wrote fixtures under {EXAMPLES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
