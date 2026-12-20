#!/usr/bin/env bash
# Benchmark classical vs hybrid handshake timing and certificate / signature sizes.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl

if [[ ! -f "${ARTIFACTS}/mldsa65.crt" ]]; then
  "${SCRIPT_DIR}/generate-keys.sh"
fi

PORT="${BENCH_PORT:-4435}"
PIDFILE="${ARTIFACTS}/s_server_bench.pid"
ITERATIONS="${BENCH_ITERATIONS:-8}"

cleanup() {
  stop_pidfile "${PIDFILE}"
}
trap cleanup EXIT

time_handshakes() {
  local group="$1"
  local cert="$2"
  local key="$3"
  local label="$4"
  start_tls_server "${PORT}" "${cert}" "${key}" "${group}" \
    "${PIDFILE}" "${ARTIFACTS}/s_server_bench.log"

  local start end i
  start="$(now_ms)"
  for i in $(seq 1 "${ITERATIONS}"); do
    if ! openssl_cmd s_client -connect "127.0.0.1:${PORT}" -tls1_3 -groups "${group}" -brief </dev/null \
      >"${ARTIFACTS}/bench_client.txt" 2>&1; then
      cat "${ARTIFACTS}/bench_client.txt" >&2 || true
      die "handshake failed for ${label}"
    fi
  done
  end="$(now_ms)"
  local elapsed_ms=$(( end - start ))
  if (( elapsed_ms < 1 )); then
    elapsed_ms=1
  fi
  printf '%s iterations=%s total_ms=%s avg_ms=%s cert_bytes=%s\n' \
    "${label}" "${ITERATIONS}" "${elapsed_ms}" "$(( elapsed_ms / ITERATIONS ))" "$(wc -c < "${cert}")"
}

{
  log "certificate and signature size comparison"
  for pair in "ed25519:${ARTIFACTS}/ed25519.crt" "rsa2048:${ARTIFACTS}/rsa2048.crt" \
              "mldsa65:${ARTIFACTS}/mldsa65.crt" "slhdsa:${ARTIFACTS}/slhdsa.crt"; do
    label="${pair%%:*}"
    cert="${pair#*:}"
    printf 'size label=%s cert_bytes=%s\n' "${label}" "$(wc -c < "${cert}")"
  done

  log "handshake timing"
  time_handshakes "X25519" "${ARTIFACTS}/ed25519.crt" "${ARTIFACTS}/ed25519.key" "classical-x25519-ed25519"
  time_handshakes "X25519MLKEM768" "${ARTIFACTS}/ed25519.crt" "${ARTIFACTS}/ed25519.key" "hybrid-x25519mlkem768-ed25519"
  time_handshakes "X25519MLKEM768" "${ARTIFACTS}/mldsa65.crt" "${ARTIFACTS}/mldsa65.key" "hybrid-x25519mlkem768-mldsa65"
} | tee "${ARTIFACTS}/benchmark.txt"

log "wrote ${ARTIFACTS}/benchmark.txt"
