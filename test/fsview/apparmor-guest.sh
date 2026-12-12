#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Guest side of test/fsview/apparmor-vm-test.sh, run by scrim-vmtest.service
# in the throwaway Ubuntu 24.04 VM. Ends with "SCRIM-VM-RESULT <code>" on
# the console and powers the VM off.
#
# bob (uid 1001) has scrim in ~/.local/bin, as a user install leaves it, and
# a generated ssh key that run.fs-view-hide covers. scrim run starts its own
# daemon in the background (no service); it exits 2s after the last session.
set -euo pipefail

t=/opt/scrim-test
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
bin=/home/bob/.local/bin/scrim
key=/home/bob/.ssh/id_ed25519
out=/tmp/scrim-vmtest.out

finish() {
  code=$?
  if [ "$code" != 0 ]; then
    echo "-- diagnostics: last output, AppArmor denials"
    cat "$out" 2>/dev/null || true
    dmesg | grep -a 'apparmor="DENIED"' | tail -n 20 || true
  fi
  echo "SCRIM-VM-RESULT $code"
  sync
  systemctl --no-block poweroff
}
trap finish EXIT

log() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# asbob CMD...: CMD as bob in a clean login-like environment, output in $out
# and on the console; returns CMD's exit code.
asbob() {
  local rc=0
  runuser -u bob -- env -i HOME=/home/bob USER=bob LOGNAME=bob PATH=/home/bob/.local/bin:/usr/bin:/bin \
    XDG_RUNTIME_DIR=/tmp/bob-run SCRIM_RUN_DAEMON_IDLE_TIMEOUT=2s sh -c 'cd /home/bob/work && exec "$@"' sh "$@" >"$out" 2>&1 || rc=$?
  cat "$out"
  return "$rc"
}
has() { grep -qF -- "$1" "$out" || fail "output lacks: $1"; }
hasnt() { if grep -qF -- "$1" "$out"; then fail "output has: $1"; fi; }

# run_view BIN: BIN run with run.fs-view: namespace reads the key; sets rc.
run_view() {
  rc=0
  asbob "$1" run --run-fs-view=namespace -- cat "$key" || rc=$?
  hasnt "$secret"
}

log "host: $(uname -r), $(. /etc/os-release && echo "$PRETTY_NAME")"
[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" = 1 ] ||
  fail "kernel.apparmor_restrict_unprivileged_userns is not 1 (not an Ubuntu kernel, or AppArmor is off)"
systemctl is-active --quiet apparmor.service || fail "apparmor.service is not active"
grep -q '^unprivileged_userns ' /sys/kernel/security/apparmor/profiles || fail "the unprivileged_userns profile is not loaded"

install -d -o bob -g bob -m 0700 /tmp/bob-run
runuser -u bob -- mkdir -p -m 0700 /home/bob/.ssh /home/bob/.local/bin /home/bob/work /home/bob/elsewhere
install -o bob -g bob -m 0755 "$t/scrim" "$bin"
secret="vm-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
runuser -u bob -- sh -c 'umask 077; printf "%s\n" "$1" > "$2"' sh "$secret" "$key"

log "the restriction stops unshare too (the cause, without scrim)"
if asbob unshare -Urm true; then fail "unshare -Urm worked: the restriction is not in force"; fi

log "1. no profile: run.fs-view namespace refuses and names the cause and the fix"
run_view "$bin"
[ "$rc" = 125 ] || fail "scrim run exited $rc, want 125"
has "AppArmor restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1)"
has "no AppArmor profile allows them for $bin"
has "sudo $bin install --apparmor"
has "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"

log "1. no profile: auto falls back to the home mirror and says why"
asbob "$bin" run -- true || fail "scrim run with run.fs-view auto failed"
has "HOME points at a mirror of your home"
has "sudo $bin install --apparmor"

log "1. no profile: scrim doctor"
asbob "$bin" doctor || true
has "[warn] run-fs-view"
has "fix: sudo $bin install --apparmor"

log "2. scrim install --apparmor for the binary in ~/.local/bin"
"$bin" install --apparmor | tee "$out"
has "/etc/apparmor.d/scrim-"
has "apparmor_parser -r"
has "is owned by uid 1001"
profile="$(grep -ao '/etc/apparmor.d/scrim-[0-9a-f]*' "$out" | head -1)"
grep -q "^$(basename "$profile") (unconfined)" /sys/kernel/security/apparmor/profiles || fail "$profile is not loaded"

log "2. a second install changes nothing"
"$bin" install --apparmor | tee "$out"
hasnt "apparmor_parser -r"

log "2. with the profile: the namespace view hides the key"
run_view "$bin"
[ "$rc" = 1 ] || fail "cat in the session exited $rc, want 1 (Permission denied)"
has "$key: Permission denied"
asbob "$bin" doctor || true
hasnt "[warn] run-fs-view"
asbob "$bin" run -- true || fail "scrim run with run.fs-view auto failed"
hasnt "HOME points at a mirror"

log "3. a moved binary is not covered, and detection names the profile's path"
runuser -u bob -- cp "$bin" /home/bob/elsewhere/scrim
run_view /home/bob/elsewhere/scrim
[ "$rc" = 125 ] || fail "scrim run from the moved binary exited $rc, want 125"
has "no AppArmor profile allows them for /home/bob/elsewhere/scrim"
has "scrim's profiles cover $bin"
has "sudo /home/bob/elsewhere/scrim install --apparmor"

log "3. a profile that is written but not loaded"
apparmor_parser -R "$profile"
run_view "$bin"
[ "$rc" = 125 ] || fail "scrim run exited $rc, want 125"
has "is not loaded"
has "sudo apparmor_parser -r $profile"
apparmor_parser -r "$profile"

log "3. scrim uninstall --apparmor removes the profile"
"$bin" uninstall --apparmor | tee "$out"
[ ! -e "$profile" ] || fail "$profile is still there"
if grep -q "^$(basename "$profile") " /sys/kernel/security/apparmor/profiles; then fail "$profile is still loaded"; fi
run_view "$bin"
[ "$rc" = 125 ] || fail "scrim run after uninstall exited $rc, want 125"

# The service binds the ports bob's background daemon held: wait for it to
# exit after bob's last session.
for _ in $(seq 1 60); do [ -e /tmp/bob-run/scrim/admin.sock ] || break; sleep 0.5; done
[ ! -e /tmp/bob-run/scrim/admin.sock ] || fail "bob's background daemon did not exit after the last session"

log "4. scrim install --system writes the profile for /usr/local/bin/scrim"
"$bin" install --system --agent-user bob | tee "$out"
has "AppArmor profile: /usr/local/bin/scrim may create user namespaces"
system_profile="$(grep -ao '/etc/apparmor.d/scrim-[0-9a-f]*' "$out" | head -1)"
run_view /usr/local/bin/scrim
[ "$rc" = 1 ] || fail "cat in the session exited $rc, want 1 (Permission denied)"
has "$key: Permission denied"
/usr/local/bin/scrim uninstall --system --purge | tee "$out"
has "unload the AppArmor profile $system_profile"
[ ! -e "$system_profile" ] || fail "$system_profile is still there"

log "PASS"
