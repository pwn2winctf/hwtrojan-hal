#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
export LD_LIBRARY_PATH="$ROOT/build/abc:/usr/lib/hal_plugins${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
mkdir -p results

run() {
    local output status
    output=$(mktemp)
    status=0
    HAL_STAGE="$1" hal --no-log --python-script scripts/hal_runner.py >"$output" 2>&1 || status=$?
    printf '\n===== %s =====\n' "$1"
    grep -vE '\] \[(info|warning)\]' "$output" || true
    if ((status != 0)) || grep -q '^Traceback (most recent call last):' "$output"; then
        rm -f -- "$output"
        return 1
    fi
    rm -f -- "$output"
}

if (($#)); then
    run "$1"
else
    run scripts/01_inventory.py
    run scripts/02_trigger.py
    run scripts/03_fsm.py
    run scripts/04_control_flow.py
    run scripts/05_payload.py
fi
