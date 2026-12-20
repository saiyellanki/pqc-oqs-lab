# Example fixtures

These files let `pqc-cbom scan examples/ --offline` run without network access or private keys.

| Path | What it demonstrates |
| --- | --- |
| `certs/rsa1024.crt` | RSA-1024, retire now |
| `certs/rsa2048.crt` | RSA-2048, quantum-vulnerable |
| `certs/ecdsa-p256.crt` | ECDSA P-256 certificate |
| `certs/ed25519.crt` | Ed25519 certificate |
| `certs/sha1-rsa2048.crt` | SHA-1 signature, retire now |
| `certs/mldsa65.crt` | ML-DSA-65 OID fixture for inventory scanning |
| `certs/slhdsa-sha2-128s.crt` | SLH-DSA OID fixture for inventory scanning |
| `ssh/*.pub` | Classical SSH public keys |
| `configs/nginx-legacy.conf` | TLS 1.0/1.1 and classical groups |
| `configs/nginx-hybrid.conf` | Hybrid `X25519MLKEM768` policy |
| `configs/openssl-*.cnf` | OpenSSL protocol and group settings |
| `configs/sshd_config.snippet` | SSH KEX and host-key lists |
| `offline/*.json` | Recorded TLS observations, including a hybrid handshake |

The ML-DSA and SLH-DSA PEM files carry the NIST algorithm OIDs so the scanner can inventory PQC certificates on hosts that cannot yet parse those keys. The Docker lab generates real ML-DSA-65 and SLH-DSA certificates.

Regenerate classical certificates and public keys with:

```bash
python3 tools/generate_examples.py
```

Private keys are created only in a temporary directory and are not stored in this repository.
