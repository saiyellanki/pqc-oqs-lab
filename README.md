# pqc-oqs-lab

Hands-on Post-Quantum Cryptography lab and starter Cryptographic Bill of Materials (CBOM) toolkit.

This repository is a code, Docker, CLI, and documentation lab. It is paired with Saikrishna (Sai) Yellanki's independent white paper:

**[Adopting Better Cryptography: A Practical Guide for Organizations](https://zenodo.org/records/24793498)** (v1.1)  
DOI: [10.5281/zenodo.24793498](https://doi.org/10.5281/zenodo.24793498)

The lab follows the paper's default profile: NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA), deployed in protocols as hybrids such as `X25519MLKEM768`, using Open Quantum Safe (`liboqs` / `oqs-provider`) and OpenSSL 3.

## Architecture

```mermaid
flowchart LR
  subgraph lab [OQS Docker lab]
    IMG[openquantumsafe/oqs-ossl3]
    KEYS[ML-DSA-65 and SLH-DSA keys]
    TLS[Hybrid TLS 1.3 X25519MLKEM768]
    BENCH[Handshake and size benchmarks]
    IMG --> KEYS --> TLS --> BENCH
  end

  subgraph inventory [Starter CBOM toolkit]
    SCAN[pqc-cbom scan]
    PEM[PEM certs and keys]
    SSH[SSH public keys]
    CFG[nginx / OpenSSL configs]
    OFF[Offline TLS fixtures]
    LIVE[Live TLS endpoints]
    PEM --> SCAN
    SSH --> SCAN
    CFG --> SCAN
    OFF --> SCAN
    LIVE --> SCAN
    SCAN --> CDX[CycloneDX 1.6 CBOM JSON]
    SCAN --> RPT[Readiness summary and HNDL risk]
  end

  KEYS --> SCAN
  TLS --> OFF
```

## What you can do here

1. Generate and inspect ML-DSA-65 and SLH-DSA certificates.
2. Run a local hybrid TLS 1.3 handshake with `X25519MLKEM768` and verify `X25519` fallback.
3. Benchmark classical versus hybrid handshake time and certificate size.
4. Scan certificates, SSH keys, TLS configs, and endpoints into a CycloneDX CBOM.
5. Rank findings by harvest-now, decrypt-later risk and NIST deprecation timelines.

## Quickstart: CBOM scanner

Requires Python 3.11 or later.

```bash
python3 -m pip install -e ".[dev]"
pqc-cbom scan examples/ --offline
pqc-cbom scan examples/ --offline --format markdown
pqc-cbom scan examples/ --offline --format json -o cbom.json
```

`--offline` keeps the scan on local files and recorded TLS fixtures. Live inspection is opt-in:

```bash
pqc-cbom scan --live example.com:443 --format markdown
```

Classify one algorithm:

```bash
pqc-cbom classify RSA --bits 1024
```

## Quickstart: OQS Docker lab

Requires Docker.

```bash
docker compose -f lab/docker-compose.yml build
docker compose -f lab/docker-compose.yml run --rm lab
```

Interactive walkthroughs:

| Lab | Document | Script |
| --- | --- | --- |
| Hybrid TLS 1.3 | [lab/01-hybrid-tls.md](lab/01-hybrid-tls.md) | `lab/scripts/hybrid-tls.sh` |
| PQC signatures | [lab/02-pqc-signatures.md](lab/02-pqc-signatures.md) | `lab/scripts/generate-keys.sh` |
| Crypto-agility | [lab/03-crypto-agility.md](lab/03-crypto-agility.md) | `lab/scripts/crypto-agility.sh` |

Run every lab script:

```bash
docker compose -f lab/docker-compose.yml run --rm --entrypoint bash lab /opt/pqc-lab/scripts/run-all.sh
```

The image is pinned to `openquantumsafe/oqs-ossl3` by digest.

## Default algorithm profile

| Purpose | Default | Fallback or higher assurance |
| --- | --- | --- |
| TLS 1.3 key exchange | `X25519MLKEM768` | Keep `X25519` for older clients |
| General signatures | ML-DSA-65 | ML-DSA-87 |
| Long-lived roots | SLH-DSA | SLH-DSA |
| Symmetric encryption | AES-128-GCM or AES-256-GCM | AES-256 for CNSA 2.0 |
| Hashing | SHA-256 | SHA-384 or SHA-512 |

Retire now: RSA-1024 and smaller, SHA-1 signatures, TLS 1.0, and TLS 1.1.

NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035. Move key exchange first: recorded classical handshakes are a harvest-now, decrypt-later exposure.

## Repository layout

```
lab/                 Docker lab, walkthroughs, and shell scripts
cbom_scanner/        Python package behind the pqc-cbom CLI
examples/            Offline fixtures for the scanner
tests/               pytest suite
tools/               Fixture generator
```

## Tests

```bash
python3 -m pip install -e ".[dev]"
python3 -m pytest
bash -n lab/scripts/*.sh
```

## Citation

If you use this lab, cite the software and the companion paper. Machine-readable metadata is in [CITATION.cff](CITATION.cff).

Yellanki, S. (2026). *Adopting Better Cryptography: A Practical Guide for Organizations* (Version 1.1). Zenodo. https://doi.org/10.5281/zenodo.24793498

## License

Apache License 2.0. See [LICENSE](LICENSE).

The companion paper is licensed separately under CC BY 4.0.

## Safety

Lab keys and certificates are for local exercises. Do not reuse them on public services. The CBOM scanner reads local files and, when asked, opens TLS connections you specify. `--offline` disables live connections.
