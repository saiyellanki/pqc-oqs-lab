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

now_ms() {
  # BusyBox date in the OQS image prints whole seconds for %s%N.
  awk '{ printf "%d\n", $1 * 1000 }' /proc/uptime
}

port_is_listening() {
  local port="$1"
  # TCP occupancy is independent of whether the TLS handshake succeeds.
  (echo >/dev/tcp/127.0.0.1/"${port}") >/dev/null 2>&1
}

port_is_open() {
  local port="$1"
  local groups="${2:-}"
  if [[ -n "${groups}" ]]; then
    openssl_cmd s_client -connect "127.0.0.1:${port}" -tls1_3 -groups "${groups}" -brief </dev/null >/dev/null 2>&1
  else
    openssl_cmd s_client -connect "127.0.0.1:${port}" -brief </dev/null >/dev/null 2>&1
  fi
}

wait_for_port() {
  local host="$1"
  local port="$2"
  local tries="${3:-40}"
  local groups="${4:-}"
  local i
  for i in $(seq 1 "${tries}"); do
    if [[ -n "${groups}" ]]; then
      if openssl_cmd s_client -connect "${host}:${port}" -tls1_3 -groups "${groups}" -brief </dev/null >/dev/null 2>&1; then
        return 0
      fi
    elif openssl_cmd s_client -connect "${host}:${port}" -brief </dev/null >/dev/null 2>&1; then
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
      if kill -0 "${pid}" >/dev/null 2>&1; then
        kill -9 "${pid}" >/dev/null 2>&1 || true
        wait "${pid}" 2>/dev/null || true
      fi
    fi
    rm -f "${pidfile}"
  fi
}

start_tls_server() {
  local port="$1"
  local cert="$2"
  local key="$3"
  local groups="$4"
  local pidfile="$5"
  local logfile="$6"
  stop_pidfile "${pidfile}"
  local i
  for i in $(seq 1 30); do
    if ! port_is_listening "${port}"; then
      break
    fi
    sleep 0.1
  done
  if port_is_listening "${port}"; then
    die "port ${port} is still in use"
  fi
  # Background the OpenSSL binary directly. Backgrounding the openssl_cmd
  # function would record the wrapper shell PID and leave s_server running.
  "${OPENSSL_BIN}" s_server -accept "${port}" -cert "${cert}" -key "${key}" \
    -www -tls1_3 -groups "${groups}" -quiet \
    >"${logfile}" 2>&1 &
  echo $! > "${pidfile}"
  # Probe with the same groups as the server. This OpenSSL build's default
  # client group list does not complete a handshake against a hybrid-only listener.
  if ! wait_for_port "127.0.0.1" "${port}" 40 "${groups}"; then
    cat "${logfile}" >&2 || true
    die "TLS server did not start on port ${port}"
  fi
}
