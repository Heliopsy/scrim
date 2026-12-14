#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# scripts/release/chart.sh package OUTDIR   package the chart at SCRIM_VERSION, print the .tgz
# scripts/release/chart.sh push TGZ         push it to oci://SCRIM_CHART_REPOSITORY, print the digest
# scripts/release/chart.sh metadata         print the Artifact Hub repository metadata
# scripts/release/chart.sh push-metadata FILE
#                                           push that file to the artifacthub.io tag of the chart repository
#
# The chart's version and appVersion are the release version, and its image
# list names the scrim image of that version: the lines release-please keeps
# current (marked x-release-please-version) are set from SCRIM_VERSION on a
# copy of the chart, so a hand-pushed pre-release tag packages right too. A
# pre-release is marked artifacthub.io/prerelease: "true" the same way.
#
# Artifact Hub reads the repository's metadata (artifacthub-repo.yml beside
# Chart.yaml, kept out of the package by .helmignore) from the tag artifacthub.io
# of oci://SCRIM_CHART_REPOSITORY/scrim. `metadata` adds the values the owner
# sets as repository variables: ARTIFACTHUB_REPOSITORY_ID (the repository's ID
# in the Artifact Hub control panel, for the verified publisher mark) and
# ARTIFACTHUB_OWNER_EMAIL (the email the owner signs in to Artifact Hub with,
# for the ownership claim; listed under the name ARTIFACTHUB_OWNER_NAME,
# default Heliopsy). It refuses to print a file with neither. The tag is not a
# semver, so semver filters (Flux, Renovate) never pick it as a chart version.
. "$(dirname "$0")/lib.sh"

cmd=${1:-}
case "$cmd" in
  package)
    [ $# -eq 2 ] || die "usage: $0 package OUTDIR"
    out=$2
    mkdir -p "$out"
    out=$(cd "$out" && pwd)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cp -r "$ROOT/$SCRIM_CHART_DIR" "$work/scrim"
    # Every semver on a marked line becomes the release version.
    sed -i -E "/x-release-please-version/ s/[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?/$SCRIM_VERSION/" "$work/scrim/Chart.yaml"
    if [[ "$SCRIM_VERSION" == *-* ]]; then
      sed -i -E 's|^(  artifacthub\.io/prerelease: )"false"$|\1"true"|' "$work/scrim/Chart.yaml"
      grep -qx '  artifacthub.io/prerelease: "true"' "$work/scrim/Chart.yaml" \
        || die "could not mark Chart.yaml artifacthub.io/prerelease \"true\" for $SCRIM_VERSION"
    fi
    got=$(sed -n 's/^version: *\([^ ]*\).*/\1/p' "$work/scrim/Chart.yaml")
    [ "$got" = "$SCRIM_VERSION" ] || die "Chart.yaml version is $got after stamping, want $SCRIM_VERSION"
    grep -q "image: $SCRIM_IMAGE_REGISTRY/scrim:$SCRIM_VERSION" "$work/scrim/Chart.yaml" \
      || die "Chart.yaml's image list does not name $SCRIM_IMAGE_REGISTRY/scrim:$SCRIM_VERSION"
    helm package "$work/scrim" -d "$work/pkg" >&2
    [ -f "$work/pkg/scrim-$SCRIM_VERSION.tgz" ] || die "helm package wrote no scrim-$SCRIM_VERSION.tgz"
    # helm stamps every entry with the current time, so the same commit gave a
    # different digest on every run. Repack with the commit time, sorted
    # entries and no owner or gzip timestamp, so the package is reproducible.
    mkdir "$work/x"
    tar -xzf "$work/pkg/scrim-$SCRIM_VERSION.tgz" -C "$work/x"
    tgz="$out/scrim-$SCRIM_VERSION.tgz"
    tar -C "$work/x" --sort=name --mtime="@${SOURCE_DATE_EPOCH:?}" --owner=0 --group=0 --numeric-owner \
      --format=gnu -cf - scrim | gzip -9n > "$tgz"
    echo "$tgz"
    ;;
  push)
    [ $# -eq 2 ] || die "usage: $0 push TGZ"
    # A version that is already published is not pushed again (the registry
    # refuses to retag it). Its files must be exactly the ones built here;
    # then its digest is the one to sign and attest.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/pub"
    if res=$(helm pull "oci://$SCRIM_CHART_REPOSITORY/scrim" --version "$SCRIM_VERSION" -d "$work/pub" 2>&1); then
      mkdir "$work/a" "$work/b"
      tar -xzf "$work/pub/scrim-$SCRIM_VERSION.tgz" -C "$work/a"
      tar -xzf "$2" -C "$work/b"
      diff -r "$work/a" "$work/b" >&2 || die "scrim $SCRIM_VERSION is already published with different files"
      digest=$(sed -n 's/^Digest: *//p' <<<"$res")
      [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no digest in: $res"
      log "scrim $SCRIM_VERSION is already published with these files: using $digest"
      echo "$digest"
      exit 0
    elif ! grep -qiE 'not found|manifest unknown|name unknown' <<<"$res"; then
      # Only a version the registry does not have is pushed; any other error
      # (auth, network) stops here instead of trying to overwrite.
      die "could not check whether scrim $SCRIM_VERSION is published: $res"
    fi
    # helm prints "Digest: sha256:..." on stderr.
    res=$(helm push "$2" "oci://$SCRIM_CHART_REPOSITORY" 2>&1) || die "helm push failed: $res"
    digest=$(sed -n 's/^Digest: *//p' <<<"$res")
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no digest in: $res"
    echo "$digest"
    ;;
  metadata)
    [ $# -eq 1 ] || die "usage: $0 metadata"
    id=${ARTIFACTHUB_REPOSITORY_ID:-} email=${ARTIFACTHUB_OWNER_EMAIL:-} name=${ARTIFACTHUB_OWNER_NAME:-Heliopsy}
    [ -n "$id$email" ] || die "set ARTIFACTHUB_REPOSITORY_ID, ARTIFACTHUB_OWNER_EMAIL or both"
    # Checked strictly: they are written into YAML unquoted.
    if [ -n "$id" ] && ! [[ "$id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
      die "ARTIFACTHUB_REPOSITORY_ID is not a lowercase UUID: $id"
    fi
    if [ -n "$email" ] && ! [[ "$email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
      die "ARTIFACTHUB_OWNER_EMAIL is not an email address: $email"
    fi
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9\ ._-]*$ ]] || die "ARTIFACTHUB_OWNER_NAME has characters YAML would need quoted: $name"
    cat "$ROOT/$SCRIM_CHART_DIR/artifacthub-repo.yml"
    if [ -n "$id" ]; then
      echo "repositoryID: $id"
    fi
    if [ -n "$email" ]; then
      printf 'owners:\n  - name: %s\n    email: %s\n' "$name" "$email"
    fi
    ;;
  push-metadata)
    [ $# -eq 2 ] || die "usage: $0 push-metadata FILE"
    [ -s "$2" ] || die "$2 is empty or missing"
    # oras names the layer after the path it is given, and Artifact Hub looks
    # the layer up by media type: push it from its own directory as
    # artifacthub-repo.yml, with an empty config of Artifact Hub's type.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    cp "$2" "$work/artifacthub-repo.yml"
    ref="$SCRIM_CHART_REPOSITORY/scrim:artifacthub.io"
    (cd "$work" && oras push --no-tty \
      --config /dev/null:application/vnd.cncf.artifacthub.config.v1+yaml \
      "$ref" \
      artifacthub-repo.yml:application/vnd.cncf.artifacthub.repository-metadata.layer.v1.yaml) >&2 \
      || die "oras push $ref failed"
    echo "$ref"
    ;;
  *) die "usage: $0 package OUTDIR | push TGZ | metadata | push-metadata FILE" ;;
esac
