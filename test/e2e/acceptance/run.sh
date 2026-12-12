#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The real-use acceptance suite (test/e2e/acceptance): builds scrim, the
# debug data plane and the test binary, downloads the latest published
# release for the upgrade scenario (checked against its checksums.txt), and
# runs the package inside test/e2e/sandbox.sh with the ssh test host's
# address and name.
#
#   test/e2e/acceptance/run.sh [go test flags, e.g. -test.run TestGitWorkflow]
#
# SCRIM_DATAPLANE_PATH names a data plane binary to use instead of building
# the debug one, SCRIM_E2E_SCRIM a scrim binary instead of building one (the
# release workflow runs the suite against its own builds). SCRIM_ACCEPTANCE_PREV names a previous release's scrim
# binary to use instead of downloading one; SCRIM_ACCEPTANCE_PREV_VERSION
# picks the release to download (default: the latest). Without network the
# upgrade scenario is skipped (it fails with SCRIM_E2E_REQUIRE_TOOLS=1).
# ACCEPTANCE_KNOWN_BUGS=1 skips the scenarios that fail because of a known
# open bug instead of failing them.
set -euo pipefail

root="$(cd "$(dirname "$0")/../../.." && pwd)"
out="$(mktemp -d "${TMPDIR:-/tmp}/scrim-acceptance-bin.XXXXXX")"
trap 'rm -rf "$out"' EXIT

if [ -z "${SCRIM_DATAPLANE_PATH:-}" ]; then
  (cd "$root/dataplane" && cargo build --locked --quiet -p scrim-dataplane)
  SCRIM_DATAPLANE_PATH="${CARGO_TARGET_DIR:-$root/dataplane/target}/debug/scrim-dataplane"
fi
if [ -n "${SCRIM_E2E_SCRIM:-}" ]; then
  cp "$SCRIM_E2E_SCRIM" "$out/scrim"
else
  (cd "$root" && go build -o "$out/scrim" .)
fi
(cd "$root" && go test -c -o "$out/acceptance.test" ./test/e2e/acceptance)

# The previous release, for the upgrade scenario.
prev_release() {
  local repo=Heliopsy/scrim os arch version base dir
  os=linux
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "acceptance: no release build for $(uname -m)" >&2; return 1 ;;
  esac
  version="${SCRIM_ACCEPTANCE_PREV_VERSION:-}"
  if [ -z "$version" ]; then
    local auth=()
    if [ -n "${GITHUB_TOKEN:-}" ]; then auth=(-H "Authorization: Bearer $GITHUB_TOKEN"); fi
    version="$(curl -fsSL "${auth[@]}" "https://api.github.com/repos/$repo/releases/latest" |
      sed -n 's/^ *"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -n1)"
  fi
  [ -n "$version" ] || return 1
  version="${version#v}"
  base="https://github.com/$repo/releases/download/v$version"
  dir="$out/prev"
  mkdir -p "$dir"
  curl -fsSL -o "$dir/checksums.txt" "$base/checksums.txt"
  curl -fsSL -o "$dir/scrim_${version}_${os}_${arch}.tar.gz" "$base/scrim_${version}_${os}_${arch}.tar.gz"
  (cd "$dir" && grep " scrim_${version}_${os}_${arch}.tar.gz\$" checksums.txt | sha256sum -c --quiet -)
  tar -xzf "$dir/scrim_${version}_${os}_${arch}.tar.gz" -C "$dir" ./scrim
  echo "$version" > "$dir/version"
  echo "$dir/scrim"
}
if [ -z "${SCRIM_ACCEPTANCE_PREV:-}" ]; then
  if prev="$(prev_release)"; then
    SCRIM_ACCEPTANCE_PREV="$prev"
    SCRIM_ACCEPTANCE_PREV_VERSION="$(cat "$out/prev/version")"
    echo "acceptance: previous release $SCRIM_ACCEPTANCE_PREV_VERSION, checksum verified"
  else
    echo "acceptance: could not download the previous release; the upgrade scenario will skip" >&2
  fi
fi
export SCRIM_ACCEPTANCE_PREV="${SCRIM_ACCEPTANCE_PREV:-}" SCRIM_ACCEPTANCE_PREV_VERSION="${SCRIM_ACCEPTANCE_PREV_VERSION:-}"

hosts="$out/hosts"
echo "203.0.113.10 git.acceptance.example" > "$hosts"

cd "$root/test/e2e/acceptance"
SCRIM_E2E_SCRIM="$out/scrim" SCRIM_DATAPLANE_PATH="$SCRIM_DATAPLANE_PATH" \
  SCRIM_SANDBOX_HOSTS="$hosts" SCRIM_SANDBOX_ADDRS="203.0.113.10/32" \
  "$root/test/e2e/sandbox.sh" "$out/acceptance.test" -test.v -test.count=1 -test.timeout=20m "$@"
