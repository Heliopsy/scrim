# shellcheck shell=bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Shared steps of the qemu VM tests that boot a systemd root file system
# built by rootless podman (test/ebpf/install-test.sh,
# test/fsview/apparmor-vm-test.sh). Source it; it defines functions only.
#
# Nothing touches this host's kernel, systemd or network: podman (rootless)
# builds the root file system, `podman unshare` turns it into an ext4 image
# with its owners, and qemu runs as the invoking user. The initramfs is
# test/ebpf/vmboot, which loads the virtio disk and ext4 modules and hands
# over to the image's systemd.

# vm_kernel prints SCRIM_VM_KERNEL, or the first readable /boot/vmlinuz-*,
# and fails when there is none.
vm_kernel() {
  local k="${SCRIM_VM_KERNEL:-}"
  if [ -z "$k" ]; then
    for k in "/boot/vmlinuz-$(uname -r)" /boot/vmlinuz-*; do
      if [ -r "$k" ]; then break; fi
      k=""
    done
  fi
  if [ -z "$k" ] || [ ! -r "$k" ]; then
    echo "no readable kernel; set SCRIM_VM_KERNEL to a vmlinuz (distribution kernels in /boot are often root-only)" >&2
    return 2
  fi
  echo "$k"
}

# vm_tools fails when a tool the VM tests need is missing.
vm_tools() {
  local t
  for t in qemu-system-x86_64 cpio mkfs.ext4 podman; do
    command -v "$t" >/dev/null || { echo "$t not installed" >&2; return 2; }
  done
}

# vm_disk IMAGE CONTAINER WORK SIZE HOSTNAME UNIT: exports IMAGE to
# WORK/disk.img (ext4, SIZE as for truncate), with WORK/test/* in
# /opt/scrim-test and the systemd service WORK/test/UNIT enabled in
# multi-user.target. CONTAINER names the throwaway container of the export.
vm_disk() {
  local image=$1 name=$2 work=$3 size=$4 host=$5 unit=$6
  podman create --name "$name" "$image" /bin/true >/dev/null
  podman export -o "$work/rootfs.tar" "$name"
  podman rm -f -v "$name" >/dev/null
  truncate -s "$size" "$work/disk.img"
  # Inside the user namespace the archive's owners are the guest's (root is
  # 0), and mkfs.ext4 -d copies them into the image.
  podman unshare sh -euc '
    w="$1" unit="$2" host="$3"
    mkdir "$w/rootfs"
    tar -C "$w/rootfs" -xf "$w/rootfs.tar"
    mkdir -p "$w/rootfs/opt/scrim-test/state"
    cp "$w/test/"* "$w/rootfs/opt/scrim-test/"
    mv "$w/rootfs/opt/scrim-test/$unit" "$w/rootfs/etc/systemd/system/"
    mkdir -p "$w/rootfs/etc/systemd/system/multi-user.target.wants"
    ln -s "/etc/systemd/system/$unit" "$w/rootfs/etc/systemd/system/multi-user.target.wants/$unit"
    # A fixed machine ID: no first-boot setup between boots.
    echo 5c41ab0e2f7d4d0f9a3c6b1e8d2f4a70 > "$w/rootfs/etc/machine-id"
    echo "$host" > "$w/rootfs/etc/hostname"
    mkfs.ext4 -q -F -L root -d "$w/rootfs" "$w/disk.img"
    rm -rf "$w/rootfs"
  ' sh "$work" "$unit" "$host"
  rm -f "$work/rootfs.tar"
}

# vm_initrd ROOT KERNEL WORK: builds WORK/initrd.img, the vmboot init with
# the virtio disk and ext4 modules of KERNEL from /lib/modules/<release>
# (SCRIM_VM_MODULES overrides the directory), and the modules
# SCRIM_VM_EXTRA_MODULES lists (space separated), with their dependencies.
vm_initrd() {
  local root=$1 kernel=$2 work=$3 release mods n=0 m verb path out
  mkdir -p "$work/initrd/modules"
  release="$(file -bL "$kernel" | sed -n 's/.*version \([^ ]*\).*/\1/p')"
  release="${release:-$(uname -r)}"
  mods="${SCRIM_VM_MODULES:-/lib/modules/$release}"
  if [ -d "$mods" ]; then
    # modprobe prints each module and its dependencies in load order, or
    # "builtin" for those compiled in.
    # shellcheck disable=SC2086 # a list of module names
    for m in virtio_pci virtio_blk ext4 ${SCRIM_VM_EXTRA_MODULES:-}; do
      while read -r verb path _; do
        [ "$verb" = insmod ] || continue
        n=$((n + 1))
        out="$work/initrd/modules/$(printf '%02d' "$n")-$(basename "${path%%.ko*}").ko"
        case "$path" in
          *.zst) zstd -dqc "$path" >"$out" ;;
          *.xz) xz -dc "$path" >"$out" ;;
          *.gz) gzip -dc "$path" >"$out" ;;
          *) cp "$path" "$out" ;;
        esac
      done < <(modprobe -S "$release" --show-depends "$m" 2>/dev/null || true)
    done
  fi
  echo "kernel $kernel ($release), $n module(s) in the initramfs"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$work/initrd/init" "$root/test/ebpf/vmboot"
  (cd "$work/initrd" && find . -mindepth 1 | cpio -o -H newc --quiet) >"$work/initrd.img"
}

# vm_boot KERNEL WORK LOG [APPEND...]: boots WORK/disk.img until the guest
# powers off (SCRIM_VM_TIMEOUT, default 600 s), the console in LOG, and
# fails unless the console's last "SCRIM-VM-RESULT <code>" is 0. APPEND
# adds kernel parameters.
vm_boot() {
  local kernel=$1 work=$2 log=$3 result
  shift 3
  local accel=()
  if [ -w /dev/kvm ]; then accel=(-enable-kvm -cpu host); fi
  timeout "${SCRIM_VM_TIMEOUT:-600}" qemu-system-x86_64 "${accel[@]}" -m 2048 -smp 2 \
    -nographic -no-reboot -nodefaults -serial stdio -display none \
    -kernel "$kernel" -initrd "$work/initrd.img" \
    -drive "file=$work/disk.img,format=raw,if=virtio" \
    -append "console=ttyS0 panic=-1 quiet rdinit=/init systemd.show_status=0 systemd.log_level=warning $*" \
    | tee "$log"
  result="$(grep -ao 'SCRIM-VM-RESULT [0-9]*' "$log" | tail -1 | cut -d' ' -f2)"
  if [ "$result" != 0 ]; then
    echo "result ${result:-missing}" >&2
    return 1
  fi
}
