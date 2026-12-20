#!/usr/bin/env bash
# Run a local TLS 1.3 server and client using X25519MLKEM768, then verify X25519 fallback.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl

HYBRID_PORT="${HYBRID_PORT:-4433}"
FALLBACK_PORT="${FALLBACK_PORT:-4434}"
HYBRID_PID="${ARTIFACTS}/s_server_hybrid.pid"
FALLBACK_PID="${ARTIFACTS}/s_server_fallback.pid"

cleanup() {
  stop_pidfile "${HYBRID_PID}"
  stop_pidfile "${FALLBACK_PID}"
}
trap cleanup EXIT

if [[ ! -f "${ARTIFACTS}/mldsa65.crt" || ! -f "${ARTIFACTS}/ed25519.crt" ]]; then
  "${SCRIPT_DIR}/generate-keys.sh"
fi

# Prefer a classical certificate on the hybrid KEX listener so the exercise
# isolates key exchange. ML-DSA certificates are covered in 02-pqc-signatures.
CERT="${ARTIFACTS}/ed25519.crt"
KEY="${ARTIFACTS}/ed25519.key"

log "starting hybrid TLS 1.3 server on port ${HYBRID_PORT} with group X25519MLKEM768"
start_tls_server "${HYBRID_PORT}" "${CERT}" "${KEY}" "X25519MLKEM768" \
  "${HYBRID_PID}" "${ARTIFACTS}/s_server_hybrid.log"

log "starting fallback TLS 1.3 server on port ${FALLBACK_PORT} with groups X25519MLKEM768:X25519"
start_tls_server "${FALLBACK_PORT}" "${CERT}" "${KEY}" "X25519MLKEM768:X25519" \
  "${FALLBACK_PID}" "${ARTIFACTS}/s_server_fallback.log"

log "client handshake with X25519MLKEM768"
# OpenSSL writes the negotiated group and self-signed warnings to stderr.
openssl_cmd s_client -connect "127.0.0.1:${HYBRID_PORT}" -tls1_3 \
  -groups X25519MLKEM768 -brief </dev/null \
  >"${ARTIFACTS}/client_hybrid.txt" 2>&1 || true
cat "${ARTIFACTS}/client_hybrid.txt"

if ! grep -Eqi 'X25519MLKEM768|mlkem' "${ARTIFACTS}/client_hybrid.txt"; then
  die "hybrid handshake did not report X25519MLKEM768"
fi

log "client handshake with classical X25519 fallback"
openssl_cmd s_client -connect "127.0.0.1:${FALLBACK_PORT}" -tls1_3 \
  -groups X25519 -brief </dev/null \
  >"${ARTIFACTS}/client_x25519.txt" 2>&1 || true
cat "${ARTIFACTS}/client_x25519.txt"

if ! grep -Eqi 'X25519|Protocol version: TLSv1.3' "${ARTIFACTS}/client_x25519.txt"; then
  die "X25519 fallback handshake did not complete"
fi

log "hybrid TLS and X25519 fallback checks succeeded"
