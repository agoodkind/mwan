#!/usr/bin/env bash
set -euo pipefail

read -r -a targets <<< "${SERVICES}"
docker compose build --print "${targets[@]}" > "${RUNNER_TEMP}/daemon-builder.json"
