#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# Dev Container Feature `scrim`: installs the scrim release binary for the
# container's architecture (linux amd64 or arm64) and nothing else. No
# entrypoint, no service, no container setting.
#
# Options (the devcontainer CLI passes them upper-cased in the environment):
#   VERSION             a release such as 3.1.0, or latest (default)
#   INSTALLPATH         directory for the binary (default /usr/local/bin)
#   SKIPSIGNATURECHECK  true installs without checking checksums.txt's
#                       signature; the archive is still checked against it
#
# checksums.txt is verified with cosign against the release workflow's
# identity: with the cosign on PATH if there is one, otherwise with the cosign
# release pinned below (checked against its sha256 first). The archive must
# match its line in checksums.txt. Any failure stops the install. POSIX sh, so
# it runs on images without bash.
set -eu

VERSION=${VERSION:-latest}
INSTALL_PATH=${INSTALLPATH:-/usr/local/bin}
SKIP_SIGNATURE_CHECK=${SKIPSIGNATURECHECK:-false}

REPO=https://github.com/Heliopsy/scrim
# The signing identity: the release workflow of Heliopsy/scrim, run from main
# (release-please dispatches it there) or from a release tag.
IDENTITY='^https://github\.com/Heliopsy/scrim/\.github/workflows/release\.yaml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$'
ISSUER=https://token.actions.githubusercontent.com

# renovate: datasource=github-releases depName=sigstore/cosign
COSIGN_VERSION=v3.1.6
# sha256: https://github.com/sigstore/cosign/releases/download/{version}/cosign-linux-amd64
COSIGN_SHA256_AMD64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
# sha256: https://github.com/sigstore/cosign/releases/download/{version}/cosign-linux-arm64
COSIGN_SHA256_ARM64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334

say() { printf 'scrim feature: %s\n' "$*"; }
die() { printf 'scrim feature: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "install.sh must run as root (the devcontainer CLI does this)"
[ "$(uname -s)" = Linux ] || die "only Linux containers are supported"
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64; COSIGN_SHA256=$COSIGN_SHA256_AMD64 ;;
  aarch64 | arm64) ARCH=arm64; COSIGN_SHA256=$COSIGN_SHA256_ARM64 ;;
  *) die "unsupported architecture $(uname -m): scrim ships linux amd64 and arm64" ;;
esac
case "$SKIP_SIGNATURE_CHECK" in
  true | false) ;;
  *) die "skipSignatureCheck must be true or false, not $SKIP_SIGNATURE_CHECK" ;;
esac

# curl, CA certificates and tar, from the image's package manager when missing.
need=""
command -v curl >/dev/null 2>&1 || need="$need curl"
command -v tar >/dev/null 2>&1 || need="$need tar"
command -v gzip >/dev/null 2>&1 || need="$need gzip"
[ -e /etc/ssl/certs/ca-certificates.crt ] || [ -e /etc/pki/tls/certs/ca-bundle.crt ] || need="$need ca-certificates"
if [ -n "$need" ]; then
  say "installing$need"
  # shellcheck disable=SC2086 # $need is a list of package names
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends $need >/dev/null
    rm -rf /var/lib/apt/lists/*
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache $need >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q $need && dnf clean all >/dev/null
  elif command -v microdnf >/dev/null 2>&1; then
    microdnf install -y $need && microdnf clean all >/dev/null
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q $need && yum clean all >/dev/null
  else
    die "missing$need and no known package manager to install them"
  fi
fi

fetch() { curl -fsSL --retry 3 --connect-timeout 20 -o "$2" "$1"; }

case "$VERSION" in
  latest)
    url=$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "$REPO/releases/latest") ||
      die "cannot resolve the latest release from $REPO/releases/latest"
    VERSION=${url##*/}
    ;;
esac
VERSION=${VERSION#v}
printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' ||
  die "not a release version: $VERSION"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
base=$REPO/releases/download/v$VERSION
archive=scrim_${VERSION}_linux_${ARCH}.tar.gz
say "scrim $VERSION linux/$ARCH"
fetch "$base/$archive" "$work/$archive" || die "cannot download $base/$archive"
fetch "$base/checksums.txt" "$work/checksums.txt" || die "cannot download $base/checksums.txt"

if [ "$SKIP_SIGNATURE_CHECK" = true ]; then
  say "WARNING: skipSignatureCheck is set: checksums.txt is not verified, so the checksum below only"
  say "WARNING: proves the archive matches a file downloaded from the same place"
else
  fetch "$base/checksums.txt.sigstore.json" "$work/checksums.txt.sigstore.json" ||
    die "cannot download $base/checksums.txt.sigstore.json"
  if command -v cosign >/dev/null 2>&1; then
    cosign=$(command -v cosign)
    say "cosign: $cosign"
  else
    cosign=$work/cosign
    fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" "$cosign" ||
      die "cannot download cosign $COSIGN_VERSION"
    got=$(sha256sum "$cosign" | cut -d' ' -f1)
    [ "$got" = "$COSIGN_SHA256" ] || die "cosign $COSIGN_VERSION has sha256 $got, pinned $COSIGN_SHA256"
    chmod 0755 "$cosign"
    say "cosign: $COSIGN_VERSION linux/$ARCH, sha256 $got (pinned)"
  fi
  # cosign keeps its Sigstore trust root under $HOME; keep it out of the image.
  HOME=$work "$cosign" verify-blob \
    --bundle "$work/checksums.txt.sigstore.json" \
    --certificate-identity-regexp "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" \
    "$work/checksums.txt" ||
    die "checksums.txt is not signed by the scrim release workflow"
  say "checksums.txt: signature verified ($ISSUER, Heliopsy/scrim release.yaml)"
fi

want=$(grep -E "^[0-9a-f]{64}  $archive\$" "$work/checksums.txt" | cut -d' ' -f1)
[ -n "$want" ] || die "checksums.txt has no entry for $archive"
got=$(sha256sum "$work/$archive" | cut -d' ' -f1)
[ "$got" = "$want" ] || die "$archive has sha256 $got, checksums.txt says $want"
say "$archive: sha256 $got matches checksums.txt"

tar -xzf "$work/$archive" -C "$work" ./scrim
mkdir -p "$INSTALL_PATH"
cp "$work/scrim" "$INSTALL_PATH/scrim.new"
chmod 0755 "$INSTALL_PATH/scrim.new"
mv -f "$INSTALL_PATH/scrim.new" "$INSTALL_PATH/scrim"
say "installed $INSTALL_PATH/scrim"
"$INSTALL_PATH/scrim" version
