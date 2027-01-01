#!/usr/bin/env bash
set -euo pipefail

mkdir -p "${STAGE}" monitoring/dist
install -m 755 "${BINARY_PATH}" "${STAGE}/mwan-monitoring"
# shellcheck disable=SC2086
install -m 644 ${EXTRA_FILES} "${STAGE}/"
tar -C "${STAGE}" -czf "monitoring/dist/${ARCHIVE}" .
