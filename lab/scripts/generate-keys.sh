#!/usr/bin/env bash
# Generate and inspect NIST PQC keys and certificates (ML-DSA-65 and SLH-DSA).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl

MLDSA_ALG="$(resolve_algorithm ML-DSA-65 mldsa65 MLDSA65)" \
  || die "ML-DSA-65 is not available. Confirm the OQS provider or OpenSSL 3.5+ default provider is active."
SLHDSA_ALG="$(resolve_algorithm SLH-DSA-SHA2-128s slhdsasha2128s SLH-DSA-SHAKE-128s slhdsashake128s)" \
  || die "SLH-DSA is not available in this OpenSSL/OQS build."

log "ML-DSA algorithm name: ${MLDSA_ALG}"
log "SLH-DSA algorithm name: ${SLHDSA_ALG}"

openssl_cmd genpkey -algorithm "${MLDSA_ALG}" -out "${ARTIFACTS}/mldsa65.key"
openssl_cmd req -new -x509 -key "${ARTIFACTS}/mldsa65.key" \
  -out "${ARTIFACTS}/mldsa65.crt" -days 30 \
  -subj "/CN=pqc-oqs-lab ML-DSA-65/O=pqc-oqs-lab"

openssl_cmd genpkey -algorithm "${SLHDSA_ALG}" -out "${ARTIFACTS}/slhdsa.key"
openssl_cmd req -new -x509 -key "${ARTIFACTS}/slhdsa.key" \
  -out "${ARTIFACTS}/slhdsa.crt" -days 30 \
  -subj "/CN=pqc-oqs-lab SLH-DSA/O=pqc-oqs-lab"

# Classical comparison material for size and agility exercises.
openssl_cmd genpkey -algorithm ED25519 -out "${ARTIFACTS}/ed25519.key"
openssl_cmd req -new -x509 -key "${ARTIFACTS}/ed25519.key" \
  -out "${ARTIFACTS}/ed25519.crt" -days 30 \
  -subj "/CN=pqc-oqs-lab Ed25519/O=pqc-oqs-lab"

openssl_cmd genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${ARTIFACTS}/rsa2048.key"
openssl_cmd req -new -x509 -key "${ARTIFACTS}/rsa2048.key" \
  -out "${ARTIFACTS}/rsa2048.crt" -days 30 \
  -subj "/CN=pqc-oqs-lab RSA-2048/O=pqc-oqs-lab"

log "ML-DSA-65 certificate"
openssl_cmd x509 -in "${ARTIFACTS}/mldsa65.crt" -noout -subject -issuer -dates
openssl_cmd x509 -in "${ARTIFACTS}/mldsa65.crt" -noout -text | sed -n '1,25p'

log "SLH-DSA certificate"
openssl_cmd x509 -in "${ARTIFACTS}/slhdsa.crt" -noout -subject -issuer -dates
openssl_cmd x509 -in "${ARTIFACTS}/slhdsa.crt" -noout -text | sed -n '1,25p'

log "wrote keys and certificates under ${ARTIFACTS}"
ls -l "${ARTIFACTS}"/*.crt "${ARTIFACTS}"/*.key
