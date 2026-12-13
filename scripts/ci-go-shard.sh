#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# scripts/ci-go-shard.sh INDEX TOTAL
# scripts/ci-go-shard.sh --check TOTAL
#
# Prints the Go packages shard INDEX (0-based) of TOTAL runs in the CI go-test
# matrix, one per line. The list starts from `go list ./...`, so a new package
# always lands in some shard; every package lands in exactly one.
#
# Shards are balanced by weight, longest first, each package going to the
# lightest shard so far (ties to the lowest index). The weights are the
# packages' rough seconds under `go test -race` on the ho-z10 runners; a
# package not listed weighs the default. A stale weight only unbalances the
# shards, it never drops a package.
#
# --check runs every shard and fails unless together they list each package
# of `go list ./...` exactly once.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { echo "usage: $0 INDEX TOTAL | --check TOTAL" >&2; exit 2; }
[ $# -eq 2 ] || usage

default_weight=5
weights='
internal/leak/matrix 217
internal/daemon 156
internal/policy 59
internal/run 41
test/e2e/docs/doclint 35
internal/leak/audit 25
scripts/perfgate 21
internal/execbroker 18
internal/cli 18
scripts/depsfresh 16
internal/dataplane 15
internal/leak/scenario 12
internal/notify/notifytest 11
internal/plugin 11
internal/sshuser 9
'

# shard INDEX TOTAL: the packages on stdin that go to shard INDEX.
shard() {
  local index=$1 total=$2
  awk -v index_="$index" -v total="$total" -v module="$module/" \
    -v def="$default_weight" -v weights="$weights" '
    BEGIN {
      n = split(weights, lines, "\n")
      for (i = 1; i <= n; i++) if (split(lines[i], f, " ") == 2) w[module f[1]] = f[2]
    }
    { pkgs[NR] = $0; pw[NR] = ($0 in w) ? w[$0] : def }
    END {
      # Longest first; ties by import path, so the order is stable.
      for (i = 1; i <= NR; i++) order[i] = i
      for (i = 2; i <= NR; i++) {
        j = i
        while (j > 1 && (pw[order[j-1]] < pw[order[j]] || \
               (pw[order[j-1]] == pw[order[j]] && pkgs[order[j-1]] > pkgs[order[j]]))) {
          t = order[j]; order[j] = order[j-1]; order[j-1] = t; j--
        }
      }
      for (s = 0; s < total; s++) load[s] = 0
      for (i = 1; i <= NR; i++) {
        p = order[i]; best = 0
        for (s = 1; s < total; s++) if (load[s] < load[best]) best = s
        load[best] += pw[p]
        if (best == index_) print pkgs[p]
      }
    }' | sort
}

module=$(go list -m)
all=$(go list ./... | sort)

if [ "$1" = --check ]; then
  total=$2
  [[ $total =~ ^[1-9][0-9]*$ ]] || usage
  got=$(for ((i = 0; i < total; i++)); do shard "$i" "$total" <<<"$all"; done | sort)
  if [ "$all" != "$got" ]; then
    echo "Go test shards do not cover each package exactly once:" >&2
    diff <(echo "$all") <(echo "$got") >&2 || true
    exit 1
  fi
  echo "$(echo "$all" | wc -l) packages in $total shards"
  for ((i = 0; i < total; i++)); do echo "shard $i: $(shard "$i" "$total" <<<"$all" | wc -l) packages"; done
  exit 0
fi

[[ $1 =~ ^[0-9]+$ && $2 =~ ^[1-9][0-9]*$ ]] || usage
(( $1 < $2 )) || usage
shard "$1" "$2" <<<"$all"
