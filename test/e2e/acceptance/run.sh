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
# the debug one, SCRIM_E2E_SCRIM a scrim binary instead of building one.
# SCRIM_ACCEPTANCE_PREV names a previous release's scrim binary to use
# instead of downloading one; SCRIM_ACCEPTANCE_PREV_VERSION picks the
# release to download (default: the latest). Without network the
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

# The previous release, for the upgrade scenario: SCRIM_ACCEPTANCE_PREV_VERSION,
# or the newest published release whose assets are uploaded. A release is
# published before its assets are, so for a while the newest answers 404 and
# the one before it is used.
prev_release() {
  local repo=Heliopsy/scrim os arch version versions
  os=linux
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "acceptance: no release build for $(uname -m)" >&2; return 1 ;;
  esac
  versions="${SCRIM_ACCEPTANCE_PREV_VERSION:-}"
  if [ -z "$versions" ]; then
    local auth=()
    if [ -n "${GITHUB_TOKEN:-}" ]; then auth=(-H "Authorization: Bearer $GITHUB_TOKEN"); fi
    # Newest first; drafts are not listed without push access, and the
    # stable tags are plain vX.Y.Z.
    versions="$(curl -fsSL "${auth[@]}" "https://api.github.com/repos/$repo/releases?per_page=5" |
      sed -n 's/^ *"tag_name": *"v\{0,1\}\([0-9]*\.[0-9]*\.[0-9]*\)".*/\1/p' | head -n3)"
  fi
  for version in $versions; do
    if fetch_release "${version#v}" "$os" "$arch"; then
      echo "$out/prev/scrim"
      return 0
    fi
    echo "acceptance: release $version has no $os/$arch archive yet" >&2
  done
  return 1
}

# fetch_release downloads one release's scrim into $out/prev, checksum
# verified. It runs as the condition of an if, where set -e does not apply,
# so every step returns on failure.
fetch_release() {
  local version="$1" os="$2" arch="$3" base dir
  base="https://github.com/Heliopsy/scrim/releases/download/v$version"
  dir="$out/prev"
  rm -rf "$dir" && mkdir -p "$dir" || return 1
  curl -fsSL -o "$dir/checksums.txt" "$base/checksums.txt" || return 1
  curl -fsSL -o "$dir/scrim_${version}_${os}_${arch}.tar.gz" "$base/scrim_${version}_${os}_${arch}.tar.gz" || return 1
  (cd "$dir" && grep " scrim_${version}_${os}_${arch}.tar.gz\$" checksums.txt | sha256sum -c --quiet -) || return 1
  tar -xzf "$dir/scrim_${version}_${os}_${arch}.tar.gz" -C "$dir" ./scrim || return 1
  echo "$version" > "$dir/version"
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
