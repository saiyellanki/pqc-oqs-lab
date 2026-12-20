# Lab 01 — Hybrid TLS 1.3 with X25519MLKEM768

This exercise follows the default TLS profile in *Adopting Better Cryptography* (v1.1): prefer `X25519MLKEM768`, keep `X25519` as a fallback, and use TLS 1.3.

## Goal

Run a local TLS 1.3 server and client, confirm a hybrid handshake, then confirm that a classical `X25519` client still connects when the server offers both groups.

## Start the lab container

From the repository root:

```bash
docker compose -f lab/docker-compose.yml build
docker compose -f lab/docker-compose.yml run --rm --entrypoint bash lab
```

Inside the container:

```bash
/opt/pqc-lab/scripts/generate-keys.sh
/opt/pqc-lab/scripts/hybrid-tls.sh
```

## What the script does

1. Starts `openssl s_server` on port 4433 with `-tls1_3 -groups X25519MLKEM768`.
2. Connects with `openssl s_client -groups X25519MLKEM768` and records the negotiated group.
3. Starts a second server on port 4434 with `-groups X25519MLKEM768:X25519`.
4. Connects with `-groups X25519` to prove the classical fallback still works.

The listener uses an Ed25519 certificate so this lab isolates key exchange. Publicly trusted ML-DSA certificates are still rare; hybrid key exchange is the first migration step because it addresses harvest-now, decrypt-later collection.

## Manual commands

```bash
openssl s_server -accept 4433 -cert artifacts/ed25519.crt -key artifacts/ed25519.key \
  -www -tls1_3 -groups X25519MLKEM768

openssl s_client -connect 127.0.0.1:4433 -tls1_3 -groups X25519MLKEM768 -brief
```

Expected client output includes TLS 1.3 and `X25519MLKEM768`.

Fallback check:

```bash
openssl s_server -accept 4434 -cert artifacts/ed25519.crt -key artifacts/ed25519.key \
  -www -tls1_3 -groups X25519MLKEM768:X25519

openssl s_client -connect 127.0.0.1:4434 -tls1_3 -groups X25519 -brief
```

## nginx mapping

On a host built with OpenSSL 3.5 or later, the same policy is:

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

## Evidence to keep

- Client transcript showing the negotiated group
- Server group list
- Date and OpenSSL / OQS provider versions (`openssl version`, `openssl list -providers`)
