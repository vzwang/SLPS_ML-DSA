#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=${1:?usage: bash run_tests.sh OUTPUT_DIRECTORY}
mkdir -p "$out"
sources=(slps_packing.c fips202.c ntt.c packing.c poly.c polyvec.c reduce.c rounding.c symmetric-shake.c)
paths=()
for file in "${sources[@]}"; do paths+=("$root/$file"); done
for mode in 2 3 5; do
    gcc -O2 -std=gnu99 -Wall -Wextra "-DDILITHIUM_MODE=$mode" -I"$root" \
        "$root/tests/test_slps_v2.c" "${paths[@]}" -o "$out/test-m$mode" 2> "$out/build-m$mode.log"
    "$out/test-m$mode" > "$out/test-m$mode.log" 2>&1
    cat "$out/test-m$mode.log"
    gcc -O2 -std=gnu99 "-DDILITHIUM_MODE=$mode" -I"$root" \
        "$root/slps_bench_hex.c" "$root/slps.c" "${paths[@]}" -o "$out/bench-m$mode" \
        2> "$out/bench-build-m$mode.log"
    "$out/bench-m$mode" "$root/rand_slps_cross.txt" 1 "$out/m$mode" \
        > "$out/bench-m$mode.csv" 2> "$out/progress-m$mode.log"
    gcc -O2 -std=gnu99 "-DDILITHIUM_MODE=$mode" -I"$root" \
        "$root/main.c" "$root/slps.c" "${paths[@]}" -o "$out/demo-m$mode" \
        2> "$out/demo-build-m$mode.log"
    "$out/demo-m$mode" > "$out/demo-m$mode.log"
    if grep -q FAILURE "$out/demo-m$mode.log"; then exit 1; fi
done
