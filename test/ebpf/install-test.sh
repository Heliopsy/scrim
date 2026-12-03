#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# VM test of `scrim install --system --ebpf` and `scrim uninstall` (tasks.md
# 15.1a). The eBPF loader needs CAP_BPF in the initial user namespace, which a
# rootless container never has, so this boots a real kernel in qemu with a
# Debian root file system whose PID 1 is systemd. It boots the disk twice:
#
#   1. snapshot, dry run, install, an agent in agents.slice reaches the
#      provider through scrim (redacted) and fails while scrim is stopped,
#      a process outside the slice is untouched; then the upgrade cases: an
#      attachment without the sockops and getsockopt programs is lost and
#      fails closed until a binary renamed over /usr/local/bin/scrim makes
#      scrim-ebpf-reattach.path attach again (redacted, no reboot), another
#      scrim's programs are stale until an install re-run, and a stopped
#      scrim-ebpf.service stays stopped; power off.
#   2. after the reboot scrim-ebpf.service attached again before scrim.service
#      started, the agent is still redirected; uninstall --purge detaches,
#      the agent reaches the stand-in provider directly again, the file system
#      matches the snapshot, and a second uninstall is a no-op.
#
# The guest side is test/ebpf/install-guest.sh. Nothing touches this host's
# kernel, systemd, bpffs or network: podman (rootless) builds the root file
# system, `podman unshare` turns it into an ext4 image with its owners, and
# qemu runs as the invoking user.
#
#   test/ebpf/install-test.sh                 # builds bin/scrim with `just build`
#   SCRIM_SVC_BIN=path/to/scrim SCRIM_VM_KERNEL=/path/to/vmlinuz test/ebpf/install-test.sh
#
# The kernel needs what test/ebpf/vm-test.sh needs; the virtio disk and ext4
# may be modules, which are copied from /lib/modules/<release> of the kernel
# (SCRIM_VM_MODULES overrides the directory). /dev/kvm is used when writable.
# SCRIM_SVC_KEEP_IMAGE=1 keeps the image. x86_64 only.
set -euo pipefail

export PATH="$PATH:/usr/sbin:/sbin"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# SCRIM_VM_IMAGE and SCRIM_VM_NAME rename the throwaway image and container.
image="${SCRIM_VM_IMAGE:-localhost/scrim-ebpf-install:test}"
name="${SCRIM_VM_NAME:-scrim-ebpf-rootfs}-$$"
built_image=0

. "$root/test/vm/vm.sh"
kernel="$(vm_kernel)" || { echo "install-test: no kernel" >&2; exit 2; }
vm_tools || exit 2

work="$(mktemp -d "${TMPDIR:-/tmp}/scrim-ebpf-install.XXXXXX")"
cleanup() {
  podman rm -f -v "$name" >/dev/null 2>&1 || true
  if [ "$built_image" = 1 ] && [ -z "${SCRIM_SVC_KEEP_IMAGE:-}" ]; then
    podman rmi -f "$image" >/dev/null 2>&1 || true
  fi
  # The extracted tree belongs to the user namespace's IDs.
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
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o "$work/test/scrim-fakeprovider" ./internal/testing/fakeprovider/cmd/scrim-fakeprovider)
install -m 0755 "$here/install-guest.sh" "$root/test/service/snapshot.sh" "$work/test/"
cat > "$work/test/scrim-vmtest.service" <<'EOF'
[Unit]
Description=scrim eBPF install VM test (test/ebpf/install-guest.sh)
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/opt/scrim-test/install-guest.sh
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0

[Install]
WantedBy=multi-user.target
EOF

log "root file system"
if ! podman image exists "$image"; then
  podman build -q -t "$image" -f "$here/Containerfile.install" "$here" >/dev/null
  built_image=1
fi
vm_disk "$image" "$name" "$work" 2G scrim-ebpf-vm scrim-vmtest.service

log "initramfs"
vm_initrd "$root" "$kernel" "$work"

for phase in 1 2; do
  log "boot $phase"
  if ! vm_boot "$kernel" "$work" "$work/console-$phase.log"; then
    echo "install-test: FAIL in boot $phase" >&2
    exit 1
  fi
done
echo "install-test: PASS"
