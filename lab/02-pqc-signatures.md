# Lab 02 — ML-DSA-65 and SLH-DSA certificates

NIST FIPS 204 standardizes ML-DSA. FIPS 205 standardizes SLH-DSA. The companion guide uses ML-DSA-65 as the default signature and SLH-DSA as the conservative option for long-lived roots.

## Goal

Generate, inspect, and compare PQC certificates with classical Ed25519 and RSA-2048 certificates.

## Commands

```bash
/opt/pqc-lab/scripts/generate-keys.sh
/opt/pqc-lab/scripts/inspect-certs.sh
```

Manual ML-DSA-65 generation (algorithm spelling depends on the OpenSSL/OQS build):

```bash
openssl genpkey -algorithm ML-DSA-65 -out artifacts/mldsa65.key
openssl req -new -x509 -key artifacts/mldsa65.key -out artifacts/mldsa65.crt -days 30 \
  -subj "/CN=pqc-oqs-lab ML-DSA-65"
openssl x509 -in artifacts/mldsa65.crt -noout -text
```

If `ML-DSA-65` is rejected, try `mldsa65`. The lab scripts try both names.

SLH-DSA example:

```bash
openssl genpkey -algorithm SLH-DSA-SHA2-128s -out artifacts/slhdsa.key
openssl req -new -x509 -key artifacts/slhdsa.key -out artifacts/slhdsa.crt -days 30 \
  -subj "/CN=pqc-oqs-lab SLH-DSA"
```

## What to observe

| Algorithm | Role | Typical public key | Typical signature |
| --- | --- | --- | --- |
| Ed25519 | Classical signature | 32 bytes | 64 bytes |
| RSA-2048 | Classical signature | 256+ bytes | 256 bytes |
| ML-DSA-65 | Default PQC signature | 1,952 bytes | 3,309 bytes |
| SLH-DSA-SHA2-128s | Conservative PQC signature | 32 bytes | 7,856 bytes |

PQC keys and signatures are larger. Check certificate chain size, token limits, and middleboxes before production rollout.

## TLS with an ML-DSA certificate

```bash
openssl s_server -accept 4433 -cert artifacts/mldsa65.crt -key artifacts/mldsa65.key \
  -www -tls1_3 -groups X25519MLKEM768

openssl s_client -connect 127.0.0.1:4433 -tls1_3 -groups X25519MLKEM768 -brief
```

Keep classical certificates on public endpoints until your clients and CA ecosystem accept ML-DSA. Use this lab CA for internal pilots.

## Evidence to keep

- `openssl x509 -text` output for each certificate
- File sizes of `.crt` and `.key`
- Handshake transcript using the ML-DSA certificate
