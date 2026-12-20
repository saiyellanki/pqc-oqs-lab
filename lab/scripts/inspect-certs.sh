#!/usr/bin/env bash
# Inspect generated certificates and print public-key / signature sizes.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl

if [[ ! -f "${ARTIFACTS}/mldsa65.crt" ]]; then
  "${SCRIPT_DIR}/generate-keys.sh"
fi

inspect_one() {
  local label="$1"
  local cert="$2"
  log "=== ${label} ==="
  openssl_cmd x509 -in "${cert}" -noout -subject -issuer -dates
  printf 'certificate_bytes=%s\n' "$(wc -c < "${cert}")"
  openssl_cmd x509 -in "${cert}" -noout -text | awk '
    /Public Key Algorithm:/ { print }
    /Public-Key:/ { print }
    /Signature Algorithm:/ { print }
  '
}

inspect_one "ML-DSA-65" "${ARTIFACTS}/mldsa65.crt"
inspect_one "SLH-DSA" "${ARTIFACTS}/slhdsa.crt"
inspect_one "Ed25519" "${ARTIFACTS}/ed25519.crt"
inspect_one "RSA-2048" "${ARTIFACTS}/rsa2048.crt"
