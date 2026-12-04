#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

CHALLENGE_DIR=${CHALLENGE_DIR:-$HOME/git/challenges-2020/rev-pwn-hw-Hardware-Trojan}
HAL_SRC=${HAL_SRC:-$HOME/git/emsec-hal}
GATE_LIBRARY=${GATE_LIBRARY:-/usr/share/hal/gate_libraries/XILINX_UNISIM.hgl}
ABC_BUILD="$ROOT/build/abc"

for file in with_trojan.v without_trojan.v; do
    test -f "$CHALLENGE_DIR/$file" || { echo "arquivo ausente: $CHALLENGE_DIR/$file" >&2; exit 1; }
done

# Arch's current abc package crashes HAL's BooleanFunction::simplify().
# Build the ABC revision vendored by the checked-out HAL without touching /usr.
# The checked-in classroom workspace may already contain this generated library.
if [[ ! -e $ABC_BUILD/libabc.so ]]; then
    cmake -S "$HAL_SRC/deps/abc" -B "$ABC_BUILD" \
        -DBUILD_SHARED_LIBS=ON \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 >/dev/null
    cmake --build "$ABC_BUILD" --target libabc-pic -j"$(nproc)" >/dev/null
    ln -sfn libabc-pic.so "$ABC_BUILD/libabc.so"
fi

python scripts/preprocess.py "$CHALLENGE_DIR/with_trojan.v" build/netlists/with_trojan_hal.v
python scripts/preprocess.py "$CHALLENGE_DIR/without_trojan.v" build/netlists/without_trojan_hal.v

printf 'netlists HAL prontas em build/netlists (gate library: %s)\n' "$GATE_LIBRARY"
