#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

# Isolate default WADM_DATA_DIR if caller didn't supply one and isn't targeting --base-url
TMP_DATA_DIR=""
cleanup() {
    if [[ -n "${TMP_DATA_DIR}" && -d "${TMP_DATA_DIR}" ]]; then
        rm -rf "${TMP_DATA_DIR}"
    fi
}
trap cleanup EXIT

HAS_BASE_URL=0
for arg in "$@"; do
    if [[ "${arg}" == "--base-url" || "${arg}" == --base-url=* ]]; then
        HAS_BASE_URL=1
        break
    fi
done

if [[ "${HAS_BASE_URL}" -eq 0 && -z "${WADM_BASE_URL:-}" && -z "${WADM_DATA_DIR:-}" ]]; then
    TMP_DATA_DIR="$(mktemp -d -t wadm_e2e_root_XXXXXX)"
    export WADM_DATA_DIR="${TMP_DATA_DIR}"
fi

cd "${REPO_ROOT}"
python3 "${SCRIPT_DIR}/run_e2e.py" "$@"
