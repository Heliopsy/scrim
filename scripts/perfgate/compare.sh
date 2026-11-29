#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# scripts/perfgate/compare.sh BASE_REF OUT_DIR
#
# The pull request performance gate (docs/performance.md): compares the data
# plane's hot paths at the current checkout (the head) with BASE_REF (the merge
# base), both built and measured here, in this job, on this machine. Nothing is
# compared with a stored number.
#
# 1. Exports BASE_REF's dataplane/ into OUT_DIR/base-src and puts the head's
#    copy of the workload into it (benches/hot_paths.rs, benches/workload/,
#    scrim-redact/testdata/fixtures.rs, and the [[bench]] entry when the base
#    has none), so both builds run the same workload and only the code under
#    test differs.
# 2. Builds hot_paths for both with the bench profile (the release profile:
#    what ships). The base gets its own target directory under
#    CARGO_TARGET_DIR: cargo names a workspace crate's artifacts without its
#    path and judges them fresh by the mtimes of the files it last read, so in
#    one target directory the base build would reuse the head's binary.
# 3. Counts each row's instructions under Cachegrind, and its heap allocations
#    and bytes, for both builds (OUT_DIR/counts-{base,head}.json).
# 4. Times every row in rounds, base and head alternating, the order swapped
#    every round (OUT_DIR/time/{base,head}-N.json).
# 5. Writes OUT_DIR/report.md with `go run ./scripts/perfgate compare` and
#    exits with its status: 1 on a regression beyond
#    dataplane/crates/scrim-llm/benches/compare.json.
#
# When BASE_REF does not resolve, or the base cannot be built with the head's
# workload (an API the workload uses is newer than the base), the report says
# so and the script exits 0: there is nothing to compare with.
#
# Environment:
#   PERFGATE_TIME_ROUNDS  timing rounds (default: time.rounds of compare.json;
#                         0 counts only)
#   PERFGATE_JOBS         Cachegrind runs at once (default: CPUs)
#   PERFGATE_VALGRIND     the valgrind command (default: valgrind; needs
#                         Valgrind 3.22 or later for Cachegrind's client
#                         requests)
#   PERFGATE_ACCEPT=1     report regressions without failing (the
#                         perf:accepted label)
#   CARGO_TARGET_DIR      the head's build; the base builds in
#                         CARGO_TARGET_DIR/perfgate-base (default:
#                         dataplane/target)
set -euo pipefail

die() {
  echo "compare.sh: $*" >&2
  exit 2
}

[ $# -eq 2 ] || die "usage: $0 BASE_REF OUT_DIR"
base_ref=$1
ROOT=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
mkdir -p "$2"
out=$(cd "$2" && pwd)
config=$ROOT/dataplane/crates/scrim-llm/benches/compare.json
valgrind=${PERFGATE_VALGRIND:-valgrind}
jobs=${PERFGATE_JOBS:-$(nproc)}
rounds=${PERFGATE_TIME_ROUNDS:-$(jq -r '.time.rounds' "$config")}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/dataplane/target}
for t in cargo jq go git tar; do
  command -v "$t" >/dev/null || die "$t is required"
done
rm -rf "${out:?}/base-src" "${out:?}/bin" "$out/counts" "$out/time" "$out"/counts-*.json "$out/report.md"
mkdir -p "$out/bin" "$out/counts/base" "$out/counts/head" "$out/time"

# skip REASON: nothing to compare with; say so and pass.
skip() {
  printf '# Performance against the merge base\n\nNot compared: %s.\n' "$1" | tee "$out/report.md"
  exit 0
}

head_sha=$(git -C "$ROOT" rev-parse HEAD)
base_sha=$(git -C "$ROOT" rev-parse --verify --quiet "$base_ref^{commit}") \
  || skip "the base \`$base_ref\` is not a commit in this checkout (first commit, or the merge base was not fetched)"
[ "$base_sha" != "$head_sha" ] || echo "compare.sh: base and head are the same commit; comparing the build with itself" >&2

echo "compare.sh: head $head_sha, base $base_sha" >&2
mkdir -p "$out/base-src"
git -C "$ROOT" archive "$base_sha" dataplane | tar -x -C "$out/base-src"
for f in crates/scrim-llm/benches/hot_paths.rs crates/scrim-redact/testdata/fixtures.rs; do
  install -m 0644 "$ROOT/dataplane/$f" "$out/base-src/dataplane/$f"
done
rm -rf "$out/base-src/dataplane/crates/scrim-llm/benches/workload"
cp -R "$ROOT/dataplane/crates/scrim-llm/benches/workload" "$out/base-src/dataplane/crates/scrim-llm/benches/"
if ! grep -q '^name = "hot_paths"' "$out/base-src/dataplane/crates/scrim-llm/Cargo.toml"; then
  printf '\n[[bench]]\nname = "hot_paths"\nharness = false\nrequired-features = ["test-util", "redact"]\n' \
    >>"$out/base-src/dataplane/crates/scrim-llm/Cargo.toml"
fi

# build SRC_ROOT SIDE TARGET_DIR: builds hot_paths under SRC_ROOT/dataplane, copies it to
# bin/SIDE.
build() {
  local exe
  exe=$(cd "$1/dataplane" \
    && CARGO_TARGET_DIR=$3 cargo bench --locked -p scrim-llm --bench hot_paths --no-run --message-format=json-render-diagnostics \
      2>"$out/build-$2.log" \
    | jq -r 'select(.reason == "compiler-artifact" and .target.name == "hot_paths" and .executable != null) | .executable') \
    || return 1
  [ -n "$exe" ] || return 1
  install -m 0755 "$exe" "$out/bin/$2"
}
echo "compare.sh: building the head" >&2
build "$ROOT" head "$CARGO_TARGET_DIR" || {
  tail -n 40 "$out/build-head.log" >&2
  die "the head does not build"
}
echo "compare.sh: building the base" >&2
build "$out/base-src" base "$CARGO_TARGET_DIR/perfgate-base" || {
  tail -n 40 "$out/build-base.log" >&2
  skip "the base \`$base_sha\` does not build with the head's workload (build-base.log in the job's artifact)"
}

# Instructions, allocations and bytes of every row, both sides.
echo "compare.sh: counting instructions ($jobs at once)" >&2
"$out/bin/head" list >"$out/rows.txt"
# shellcheck disable=SC2329 # run by xargs through bash -c
count() {
  local side=$1 row=$2 f
  f=$(tr / _ <<<"$row")
  # shellcheck disable=SC2086 # PERFGATE_VALGRIND may hold a command with arguments
  $PERFGATE_VALGRIND -q --tool=cachegrind --cache-sim=no --instr-at-start=no \
    --cachegrind-out-file="$OUT/counts/$side/$f.cg" "$OUT/bin/$side" count "$row" >"$OUT/counts/$side/$f.json"
}
export -f count
export OUT=$out PERFGATE_VALGRIND=$valgrind
# shellcheck disable=SC2016 # $1 and $2 belong to the inner bash
while read -r row; do
  printf 'base\0%s\0head\0%s\0' "$row" "$row"
done <"$out/rows.txt" | xargs -0 -n 2 -P "$jobs" bash -c 'count "$1" "$2"' _
for side in base head; do
  while read -r row; do
    f=$(tr / _ <<<"$row")
    jq -c --argjson i "$(awk '/^summary:/ { print $2 }' "$out/counts/$side/$f.cg")" \
      '. + {instructions: $i}' "$out/counts/$side/$f.json"
  done <"$out/rows.txt" | jq -s . >"$out/counts-$side.json"
done

# Interleaved timing: AB, BA, AB, ... so drift over the run lands on both.
for ((i = 1; i <= rounds; i++)); do
  if ((i % 2)); then order="base head"; else order="head base"; fi
  echo "compare.sh: timing round $i of $rounds ($order)" >&2
  for side in $order; do
    "$out/bin/$side" time >"$out/time/$side-$i.json"
  done
done

accept=()
[ "${PERFGATE_ACCEPT:-}" != 1 ] || accept=(-accept)
cd "$ROOT"
status=0
go run ./scripts/perfgate compare -dir "$out" -config "$config" -report "$out/report.md" "${accept[@]}" || status=$?
# shellcheck disable=SC2016 # Markdown backticks
printf '\nBase `%s`, head `%s`, on %s (%s CPUs).\n' "$base_sha" "$head_sha" \
  "$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)" "$(nproc)" | tee -a "$out/report.md"
exit "$status"
