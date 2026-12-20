#!/usr/bin/env bash
# Shared helpers for the OQS lab scripts.

set -euo pipefail

LAB_ROOT="${PQC_LAB_ROOT:-/opt/pqc-lab}"
ARTIFACTS="${PQC_LAB_ARTIFACTS:-${LAB_ROOT}/artifacts}"
OPENSSL_BIN="${OPENSSL_BIN:-openssl}"

mkdir -p "${ARTIFACTS}"

log() {
  printf '[pqc-lab] %s\n' "$*"
}

die() {
  printf '[pqc-lab] error: %s\n' "$*" >&2
  exit 1
}

have_openssl() {
  command -v "${OPENSSL_BIN}" >/dev/null 2>&1
}

openssl_cmd() {
  "${OPENSSL_BIN}" "$@"
}

require_openssl() {
  have_openssl || die "openssl is not on PATH. Run these scripts inside the OQS lab container."
  log "using $(openssl_cmd version)"
}

# Return success if the named algorithm can generate a key.
can_generate() {
  local algorithm="$1"
  local tmp
  tmp="$(mktemp)"
  if openssl_cmd genpkey -algorithm "${algorithm}" -out "${tmp}" >/dev/null 2>&1; then
    rm -f "${tmp}"
    return 0
  fi
  rm -f "${tmp}"
  return 1
}

# Pick the first algorithm name accepted by this OpenSSL/OQS build.
resolve_algorithm() {
  local candidate
  for candidate in "$@"; do
    if can_generate "${candidate}"; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  done
  return 1
}

wait_for_port() {
  local host="$1"
  local port="$2"
  local tries="${3:-40}"
  local i
  for i in $(seq 1 "${tries}"); do
    if openssl_cmd s_client -connect "${host}:${port}" -brief </dev/null >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

stop_pidfile() {
  local pidfile="$1"
  if [[ -f "${pidfile}" ]]; then
    local pid
    pid="$(cat "${pidfile}")"
    if kill -0 "${pid}" >/dev/null 2>&1; then
      kill "${pid}" >/dev/null 2>&1 || true
      wait "${pid}" 2>/dev/null || true
    fi
    rm -f "${pidfile}"
  fi
}
