#!/usr/bin/env bash
# Demonstrate crypto-agility: switch groups and certificates through configuration.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl

if [[ ! -f "${ARTIFACTS}/mldsa65.crt" ]]; then
  "${SCRIPT_DIR}/generate-keys.sh"
fi

PORT="${AGILITY_PORT:-4436}"
PIDFILE="${ARTIFACTS}/s_server_agility.pid"

cleanup() {
  stop_pidfile "${PIDFILE}"
}
trap cleanup EXIT

run_profile() {
  local name="$1"
  local groups="$2"
  local cert="$3"
  local key="$4"
  local client_groups="$5"
  log "profile ${name}: server groups=${groups}"
  start_tls_server "${PORT}" "${cert}" "${key}" "${groups}" \
    "${PIDFILE}" "${ARTIFACTS}/s_server_agility.log"
  openssl_cmd s_client -connect "127.0.0.1:${PORT}" -tls1_3 -groups "${client_groups}" -brief </dev/null \
    >"${ARTIFACTS}/agility_${name}.txt" 2>&1 || true
  cat "${ARTIFACTS}/agility_${name}.txt"
  if ! grep -Eqi 'Protocol version: TLSv1.3|CONNECTION ESTABLISHED' "${ARTIFACTS}/agility_${name}.txt"; then
    die "crypto-agility profile ${name} did not complete a TLS 1.3 handshake"
  fi
}

# Classical profile, then hybrid profile, then PQC certificate profile.
run_profile "classical" "X25519" "${ARTIFACTS}/ed25519.crt" "${ARTIFACTS}/ed25519.key" "X25519"
run_profile "hybrid" "X25519MLKEM768:X25519" "${ARTIFACTS}/ed25519.crt" "${ARTIFACTS}/ed25519.key" "X25519MLKEM768:X25519"
run_profile "pqc-cert" "X25519MLKEM768:X25519" "${ARTIFACTS}/mldsa65.crt" "${ARTIFACTS}/mldsa65.key" "X25519MLKEM768"

log "crypto-agility profiles completed; algorithm choice stayed in flags, not application code"
