#!/usr/bin/env bash
set -euo pipefail

# Run sequentially on the same logical CPU to reduce scheduling differences.
workspace=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=${SLPS_SOURCE_DIR:-$workspace}
seed_file=${SLPS_SEED_FILE:-$source_dir/rand_slps_cross.txt}
if [ "$#" -gt 0 ]; then
    outdir=$1
    mkdir "$outdir" # Refuse to replace an earlier experiment directory.
else
    mkdir -p "$HOME/runs"
    outdir=$(mktemp -d "$HOME/runs/slps-v2-benchmark-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
fi
reps=${SLPS_REPS:-1000}
cpu=${SLPS_CPU:-0}

printf 'RESULT_DIR=%s\n' "$outdir"
flags=(-O3 -std=gnu99)
case "$(uname -m)" in
    aarch64|arm64|armv7l|armv8l) flags+=(-mcpu=native) ;;
    x86_64) flags+=(-march=native) ;;
esac
sources=(slps.c slps_packing.c fips202.c ntt.c packing.c poly.c polyvec.c reduce.c rounding.c symmetric-shake.c)
source_paths=()
for filename in "${sources[@]}"; do source_paths+=("$source_dir/$filename"); done

{
    date -u '+started_at_utc=%Y-%m-%dT%H:%M:%SZ'
    printf 'source_dir=%s\ninput=%s\nrepetitions_per_seed=%s\nlogical_cpu=%s\n' "$source_dir" "$seed_file" "$reps" "$cpu"
    printf 'flags=%s -DDILITHIUM_MODE=<2|3|5>\n' "${flags[*]}"
    printf 'clock=CLOCK_MONOTONIC nanoseconds, output means in microseconds\n'
    printf 'warmup_per_seed=10 excluded from measured totals\n'
    gcc --version
    lscpu
    sha256sum "$seed_file" "$workspace/slps_bench_hex.c" "${source_paths[@]}" "$source_dir"/*.h
} > "$outdir/environment.txt"

for level in 2 3 5; do
    binary="$outdir/slps-bench-m$level"
    gcc "${flags[@]}" "-DDILITHIUM_MODE=$level" \
        -I"$source_dir" "$workspace/slps_bench_hex.c" "${source_paths[@]}" \
        -o "$binary" 2> "$outdir/build-m$level.log"
    nm "$binary" | rg "pqcrystals_dilithium${level}_ref_polyvec_matrix_expand$" \
        > "$outdir/compiled-level-m$level.txt"
    taskset -c "$cpu" "$binary" "$seed_file" "$reps" "$outdir/m$level" \
        > "$outdir/output-m$level.csv" 2> "$outdir/progress-m$level.log"
done

head -n 1 "$outdir/m2-summary.csv" > "$outdir/summary.csv"
for level in 2 3 5; do tail -n +2 "$outdir/m$level-summary.csv" >> "$outdir/summary.csv"; done
python3 "$workspace/verify_slps_benchmark.py" "$outdir" "$seed_file" "$reps" \
    > "$outdir/verification.json"
date -u '+finished_at_utc=%Y-%m-%dT%H:%M:%SZ' >> "$outdir/environment.txt"
cat "$outdir/summary.csv"
