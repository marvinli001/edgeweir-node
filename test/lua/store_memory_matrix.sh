#!/usr/bin/env bash
# Run on InstaBox under /data/locks/heavy.lock. Baseline and candidate use
# the same pinned image and synthetic workload. No images are built here.
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 5 ]; then
  printf 'Usage: bash %s MODE OUTPUT BASELINE_LUA [ROUNDS] [REPEATS]\n' "$0" >&2
  printf 'MODE is put, cc, hosts or timer. BASELINE_LUA contains edgeweir/store.lua.\n' >&2
  exit 2
fi

suite_mode=$1
suite_output=$2
baseline_lua_dir=$3
suite_rounds=${4:-300}
suite_repeats=${5:-3}
case "$suite_mode" in
  put|cc|hosts|timer) ;;
  *) printf 'Unknown mode: %s\n' "$suite_mode" >&2; exit 2 ;;
esac
if ! [[ "$suite_rounds" =~ ^[1-9][0-9]*$ && "$suite_repeats" =~ ^[1-9][0-9]*$ ]]; then
  printf 'Rounds and repeats must be positive integers.\n' >&2
  exit 2
fi
if [ ! -f "$baseline_lua_dir/edgeweir/store.lua" ]; then
  printf 'Baseline Lua directory is missing edgeweir/store.lua.\n' >&2
  exit 2
fi
suite_root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$suite_output"
suite_output=$(cd "$suite_output" && pwd)
baseline_lua_dir=$(cd "$baseline_lua_dir" && pwd)
candidate_lua_dir="$suite_root/lua"
if [ -e "$suite_output/exit-codes.tsv" ]; then
  printf 'Use a new output directory so previous measurements are preserved.\n' >&2
  exit 2
fi
printf 'case\texit_code\n' > "$suite_output/exit-codes.tsv"
suite_failed=0
for suite_rep in $(seq 1 "$suite_repeats"); do
  for suite_ids in fixed rotate; do
    for suite_catalogue in on off; do
      for suite_gc in natural diagnostic; do
        for suite_variant in baseline candidate; do
          suite_lua_dir=$candidate_lua_dir
          if [ "$suite_variant" = baseline ]; then
            suite_lua_dir=$baseline_lua_dir
          fi
          suite_case="${suite_variant}-${suite_mode}-${suite_ids}-${suite_catalogue}-${suite_gc}-${suite_rep}"
          suite_bounds=()
          if [ "$suite_variant" = candidate ] && [ "$suite_gc" = diagnostic ]; then
            suite_bounds=(--check-bounds)
          fi
          suite_exit=0
          python3 "$suite_root/test/lua/store_memory.py" \
            --output "$suite_output/$suite_case" --lua-dir "$suite_lua_dir" \
            --rounds "$suite_rounds" --mode "$suite_mode" --ids "$suite_ids" \
            --catalogue "$suite_catalogue" --gc "$suite_gc" "${suite_bounds[@]}" \
            > "$suite_output/$suite_case.log" 2>&1 || suite_exit=$?
          printf '%s\t%d\n' "$suite_case" "$suite_exit" | tee -a "$suite_output/exit-codes.tsv"
          if [ "$suite_exit" -ne 0 ]; then suite_failed=1; fi
        done
      done
    done
  done
done
exit "$suite_failed"
