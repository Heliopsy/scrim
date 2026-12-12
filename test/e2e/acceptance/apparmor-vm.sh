#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The acceptance suite's git and ssh scenarios on Ubuntu 24.04 with
# AppArmor's restriction of unprivileged user namespaces on
# (kernel.apparmor_restrict_unprivileged_userns=1), in the qemu VM of
# test/fsview/apparmor-vm-test.sh: same kernel, boot and console, with the
# guest test/e2e/acceptance/apparmor/acceptance-guest.sh and a root file
# system that adds git and OpenSSH. Nothing touches this host's kernel,
# AppArmor or sysctl settings.
#
#   test/e2e/acceptance/apparmor-vm.sh        # builds bin/scrim with `just build`
#   SCRIM_SVC_BIN=path/to/scrim SCRIM_VM_KERNEL=/path/to/vmlinuz test/e2e/acceptance/apparmor-vm.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
export SCRIM_VM_GUEST="$here/apparmor/acceptance-guest.sh"
export SCRIM_VM_CONTAINERFILE="$here/apparmor/Containerfile"
export SCRIM_VM_IMAGE="${SCRIM_VM_IMAGE:-localhost/scrim-acceptance-vm:test}"
export SCRIM_VM_NAME="${SCRIM_VM_NAME:-scrim-acceptance-rootfs}"
# nftables for the scrim session network's table: the image has no
# modules of the host kernel and cannot load any, so every module the table
# uses goes in the initramfs. nft_reject_inet is the "leave" chain's reject:
# without it the kernel drops the whole table, and scrim run falls back to
# the open network saying so.
export SCRIM_VM_EXTRA_MODULES="${SCRIM_VM_EXTRA_MODULES:-nf_tables nft_chain_nat nft_redir nft_reject_inet nf_nat nf_conntrack}"
exec "$root/test/fsview/apparmor-vm-test.sh"
