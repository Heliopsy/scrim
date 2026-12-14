#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Scenario ubuntu (scenarios.json): defaults on Ubuntu 24.04, which has no
# curl: the Feature installs it.
set -e

# shellcheck source=/dev/null
source dev-container-features-test-lib

check "scrim version runs" scrim version

reportResults
