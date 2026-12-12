#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# VM test of scrim run's namespace view under Ubuntu's AppArmor restriction
# of unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1,
# the default from Ubuntu 23.10 on). It boots an Ubuntu 24.04 root file
# system with systemd and AppArmor in qemu, on an Ubuntu kernel, and runs
# test/fsview/apparmor-guest.sh there:
#
#   1. with the restriction on and no profile, `scrim run` with
#      run.fs-view: namespace refuses and names the cause and the fix, auto
#      falls back to the home mirror and says why, and `scrim doctor` gives
#      the same fix;
#   2. after `scrim install --apparmor` for the binary in ~/.local/bin, the
#      namespace view works: a hidden ssh key is unreadable in the session;
#   3. a copy of the binary at another path is not covered, and detection
#      names the profile's path; `scrim uninstall --apparmor` removes the
#      profile and the restriction applies again.
#
# Nothing touches this host's kernel, AppArmor or sysctl settings: see
# test/vm/vm.sh.
#
#   test/fsview/apparmor-vm-test.sh           # builds bin/scrim with `just build`
#   SCRIM_SVC_BIN=path/to/scrim SCRIM_VM_KERNEL=/path/to/vmlinuz test/fsview/apparmor-vm-test.sh
#
# SCRIM_VM_GUEST and SCRIM_VM_CONTAINERFILE replace the guest script and the
# root file system's Containerfile (the acceptance suite's AppArmor run,
# test/e2e/acceptance/apparmor-vm.sh, uses both).
#
# The kernel must be an Ubuntu one (the restriction is an Ubuntu AppArmor
# feature): the GitHub ubuntu-24.04 runner's own, or a noble kernel from
# /boot. SCRIM_VM_IMAGE and SCRIM_VM_NAME rename the throwaway image and
# container; SCRIM_SVC_KEEP_IMAGE=1 keeps the image. x86_64 only.
set -euo pipefail

export PATH="$PATH:/usr/sbin:/sbin"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
image="${SCRIM_VM_IMAGE:-localhost/scrim-apparmor-vm:test}"
name="${SCRIM_VM_NAME:-scrim-apparmor-rootfs}-$$"
built_image=0
guest="${SCRIM_VM_GUEST:-$here/apparmor-guest.sh}"
containerfile="${SCRIM_VM_CONTAINERFILE:-$here/Containerfile.ubuntu}"

. "$root/test/vm/vm.sh"
kernel="$(vm_kernel)" || { echo "apparmor-vm-test: no kernel" >&2; exit 2; }
vm_tools || exit 2

work="$(mktemp -d "${TMPDIR:-/tmp}/scrim-apparmor-vm.XXXXXX")"
cleanup() {
  podman rm -f -v "$name" >/dev/null 2>&1 || true
  if [ "$built_image" = 1 ] && [ -z "${SCRIM_SVC_KEEP_IMAGE:-}" ]; then
    podman rmi -f "$image" >/dev/null 2>&1 || true
  fi
  podman unshare rm -rf "$work" 2>/dev/null || rm -rf "$work"
}
trap cleanup EXIT
log() { printf '\n== %s\n' "$*"; }

if [ -z "${SCRIM_SVC_BIN:-}" ]; then
  (cd "$root" && just build)
  SCRIM_SVC_BIN="$root/bin/scrim"
fi

log "guest files"
mkdir -p "$work/test"
install -m 0755 "$SCRIM_SVC_BIN" "$work/test/scrim"
install -m 0755 "$guest" "$work/test/"
cat > "$work/test/scrim-vmtest.service" <<'EOF'
[Unit]
Description=scrim AppArmor VM test (GUEST)
After=multi-user.target apparmor.service

[Service]
Type=oneshot
ExecStart=/opt/scrim-test/GUEST
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0

[Install]
WantedBy=multi-user.target
EOF
sed -i "s|GUEST|$(basename "$guest")|g" "$work/test/scrim-vmtest.service"

log "root file system"
if ! podman image exists "$image"; then
  podman build -q -t "$image" -f "$containerfile" "$(dirname "$containerfile")" >/dev/null
  built_image=1
fi
vm_disk "$image" "$name" "$work" 3G scrim-apparmor-vm scrim-vmtest.service

log "initramfs"
vm_initrd "$root" "$kernel" "$work"

log "boot"
if ! vm_boot "$kernel" "$work" "$work/console.log"; then
  echo "apparmor-vm-test: FAIL" >&2
  exit 1
fi
echo "apparmor-vm-test: PASS"
