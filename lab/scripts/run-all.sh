#!/usr/bin/env bash
# Run the full hands-on OQS lab sequence.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "${SCRIPT_DIR}/common.sh"

require_openssl
log "starting full PQC OQS lab"
"${SCRIPT_DIR}/generate-keys.sh"
"${SCRIPT_DIR}/inspect-certs.sh"
"${SCRIPT_DIR}/hybrid-tls.sh"
"${SCRIPT_DIR}/benchmark.sh"
"${SCRIPT_DIR}/crypto-agility.sh"
log "lab complete; artifacts are in ${ARTIFACTS}"
