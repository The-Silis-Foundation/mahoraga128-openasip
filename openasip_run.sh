#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Wrapper to run OpenASIP tools (tcecc, tcedisasm, ttasim, buildopset)
# either natively if installed or via the local OpenASIP Docker image.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
IMAGE="${MAHORAGA_OPENASIP_IMAGE:-mahoraga-openasip:local}"

if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <tool> [args...]" >&2
    exit 1
fi

TOOL="$1"
shift

if command -v "${TOOL}" >/dev/null 2>&1; then
    export TCE_OSAL_PATH="${REPO_ROOT}/build/compiler"
    exec "${TOOL}" "$@"
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[openasip_run] Neither '${TOOL}' nor 'docker' found." >&2
    exit 1
fi

mkdir -p "${REPO_ROOT}/build/compiler/.home"
exec docker run --rm \
    -u "$(id -u):$(id -g)" \
    -e "HOME=${REPO_ROOT}/build/compiler/.home" \
    -e "TCE_OSAL_PATH=${REPO_ROOT}/build/compiler" \
    -v "${REPO_ROOT}:${REPO_ROOT}" \
    -w "${PWD}" \
    "${IMAGE}" \
    "${TOOL}" "$@"
