#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Runs the separate-user tests of the exec broker and the MCP server broker
# as root in throwaway rootless podman containers: each broker runs its
# process (a command, an MCP server with as: exec-user) as UID 2001 for an
# agent of UID 2002, and the agent's user must not be able to read the
# process's environment. The exec broker's container also runs the
# read-only-dirs test, whose mount namespace needs CAP_SYS_ADMIN, which a
# root system service has and the container is given. Needs nothing but
# podman and an image with /bin/sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
image=${SCRIM_EXEC_TEST_IMAGE:-docker.io/library/alpine:3.24}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

CGO_ENABLED=0 go test -c -o "$work/execbroker.test" "$root/internal/execbroker"
CGO_ENABLED=0 go test -c -o "$work/mcpbroker.test" "$root/internal/mcpbroker"
chmod 0755 "$work" "$work/execbroker.test" "$work/mcpbroker.test"

podman run --rm --read-only --name "scrim-exec-separate-user-$$" --user 0 --network none --cap-add SYS_ADMIN \
  -v "$work:/t:ro" -e SCRIM_TEST_EXEC_UID=2001 -e SCRIM_TEST_AGENT_UID=2002 \
  --entrypoint /t/execbroker.test "$image" -test.run '^TestSeparateUser' -test.v -test.count=1

podman run --rm --read-only --name "scrim-mcp-separate-user-$$" --user 0 --network none \
  -v "$work:/t:ro" -e SCRIM_TEST_EXEC_UID=2001 -e SCRIM_TEST_AGENT_UID=2002 \
  --entrypoint /t/mcpbroker.test "$image" -test.run '^TestSeparateUserServer$' -test.v -test.count=1
