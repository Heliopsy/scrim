#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# scripts/release/homebrew.sh CHECKSUMS
#
# Prints the Homebrew formula of release SCRIM_VERSION (integrations/homebrew/
# scrim.rb.tmpl), its four URLs pointing at the darwin and linux archives of
# tag v$SCRIM_VERSION and its sha256 values taken from CHECKSUMS, that
# release's checksums.txt. package.sh writes it as the release file scrim.rb,
# so checksums.txt and the provenance cover it; a tap copies it to
# Formula/scrim.rb (docs/install.md, Homebrew).
#
# Refuses a checksums file that lacks one of the four archives or lists one
# twice, and a version that would not be safe inside the formula's strings.
. "$(dirname "$0")/lib.sh"

[ $# -eq 1 ] || die "usage: $0 CHECKSUMS"
sums=$1
[ -f "$sums" ] || die "no such file: $sums"
[[ "$SCRIM_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
  || die "SCRIM_VERSION $SCRIM_VERSION is not a release version (MAJOR.MINOR.PATCH[-PRERELEASE])"

tmpl="$ROOT/integrations/homebrew/scrim.rb.tmpl"
args=(-e "s|@VERSION@|$SCRIM_VERSION|g" -e "s|@TAG@|v$SCRIM_VERSION|g")
for platform in darwin-arm64 darwin-amd64 linux-arm64 linux-amd64; do
  os=${platform%-*} arch=${platform#*-}
  name="scrim_${SCRIM_VERSION}_${os}_${arch}.tar.gz"
  # sha256sum lines: "<64 hex>  <name>" (or " *<name>" in binary mode).
  found=$(awk -v n="$name" '($2 == n || $2 == "*" n) && $1 ~ /^[0-9a-f]+$/ && length($1) == 64 { print $1 }' "$sums")
  [ -n "$found" ] || die "$sums lists no sha256 for $name"
  [ "$(wc -l <<<"$found")" -eq 1 ] || die "$sums lists $name more than once"
  key=$(tr 'a-z-' 'A-Z_' <<<"$platform")
  args+=(-e "s|@SHA256_${key}@|$found|g")
done

out=$(sed "${args[@]}" "$tmpl")
if grep -q '@[A-Z0-9_]*@' <<<"$out"; then
  die "placeholders left in the formula: $(grep -o '@[A-Z0-9_]*@' <<<"$out" | sort -u | tr '\n' ' ')"
fi
printf '%s\n' "$out"
