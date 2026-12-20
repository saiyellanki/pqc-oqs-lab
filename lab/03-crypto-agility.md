# Lab 03 — Crypto-agility and size benchmarks

Crypto-agility means you can change an algorithm, parameter set, or library without redesigning the system. NIST CSWP 39 and the companion guide both put algorithm choice in configuration.

## Goal

1. Measure classical versus hybrid handshake cost and certificate size.
2. Switch TLS groups and certificates by changing flags, then repeat the handshake.

## Benchmark

```bash
/opt/pqc-lab/scripts/benchmark.sh
```

The script records:

- Certificate byte sizes for Ed25519, RSA-2048, ML-DSA-65, and SLH-DSA
- Average TLS 1.3 handshake time for `X25519` and `X25519MLKEM768`
- Hybrid key exchange combined with an ML-DSA-65 certificate

Results are written to `artifacts/benchmark.txt`.

## Agility drill

```bash
/opt/pqc-lab/scripts/crypto-agility.sh
```

The drill runs three profiles:

1. Classical: `X25519` + Ed25519 certificate
2. Hybrid: `X25519MLKEM768:X25519` + Ed25519 certificate
3. PQC certificate: hybrid groups + ML-DSA-65 certificate

No application code changes. Only the server group list and certificate files change.

## Practices to take back to production

1. Centralize on a maintained TLS library (OpenSSL 3.5 or later, or an OQS-enabled lab build).
2. Put group and signature policy in configuration that can be rolled back.
3. Carry algorithm identifiers with keys, signatures, and ciphertexts.
4. Leave room for larger keys, signatures, and ClientHello messages. The hybrid key share adds about 1.2 KB.
5. Automate certificate rotation.
6. Keep an end-to-end test that switches algorithms in a lower environment.

## Inventory after the lab

Scan the generated certificates with the starter CBOM tool from the repository root:

```bash
python -m pip install -e ".[dev]"
pqc-cbom scan lab/artifacts --offline --format markdown
```

Classical certificates should appear as quantum-vulnerable. ML-DSA and SLH-DSA certificates should appear as PQC-ready.
