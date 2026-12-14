#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Scenario pinned_version (scenarios.json): a given release into another
# directory, on Debian.
set -e

# shellcheck source=/dev/null
source dev-container-features-test-lib

check "installed in /opt/scrim/bin" test -x /opt/scrim/bin/scrim
check "the pinned version" bash -c '/opt/scrim/bin/scrim version | grep -F 3.1.0'

reportResults
