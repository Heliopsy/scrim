#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Guest side of test/e2e/acceptance/apparmor-vm.sh: the acceptance suite's
# git and ssh scenarios (TestGitWorkflow, TestSSHGit) on Ubuntu 24.04 with
# AppArmor's restriction of unprivileged user namespaces on, as a user
# install leaves scrim: in ~/.local/bin, the daemon started by `scrim run`,
# SQLite state. Ends with "SCRIM-VM-RESULT <code>" on the console and powers
# the VM off.
#
#   A. no AppArmor profile: scrim run falls back, the git workflow works;
#   B. after `scrim install --apparmor`: the git workflow works in the
#      namespace view, and ssh with the system configuration (whose
#      ssh_config.d include is root-owned) and git over ssh to a host on a
#      public address ask once, `scrim approve --always` answers, and a new
#      session on a new daemon connects without asking.
# shellcheck disable=SC2016,SC1091,SC2009 # single-quoted scripts run as bob; the guest's own files
set -euo pipefail

t=/opt/scrim-test
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
bin=/home/bob/.local/bin/scrim
out=/tmp/scrim-acc.out

finish() {
  code=$?
  if [ "$code" != 0 ]; then
    echo "-- diagnostics: last output, daemon log, AppArmor denials"
    cat "$out" 2>/dev/null || true
    tail -n 40 /home/bob/.local/state/scrim/run-daemon.log 2>/dev/null || true
    dmesg | grep -a 'apparmor="DENIED"' | tail -n 20 || true
  fi
  echo "SCRIM-VM-RESULT $code"
  sync
  systemctl --no-block poweroff
}
trap finish EXIT

log() { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# asbob CMD...: CMD as bob in a login-like environment, in DIR (default the
# project), output in $out and on the console; returns CMD's exit code.
asbob() {
  local rc=0 dir="${DIR:-/home/bob/work/billing}"
  runuser -u bob -- env -i HOME=/home/bob USER=bob LOGNAME=bob SHELL=/bin/bash TERM=xterm-256color LANG=C.UTF-8 \
    PATH=/home/bob/.local/bin:/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/tmp/bob-run \
    sh -c 'cd "$1" && shift && exec "$@"' sh "$dir" "$@" >"$out" 2>&1 || rc=$?
  cat "$out"
  return "$rc"
}
# bobbg CMD...: like asbob, in the background, output in $1.
bobbg() {
  local log=$1
  shift
  runuser -u bob -- env -i HOME=/home/bob USER=bob LOGNAME=bob SHELL=/bin/bash TERM=xterm-256color LANG=C.UTF-8 \
    PATH=/home/bob/.local/bin:/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/tmp/bob-run \
    sh -c 'cd /home/bob/work && exec "$@"' sh "$@" >"$log" 2>&1 &
}
has() { grep -qF -- "$1" "$out" || fail "output lacks: $1"; }

log "host: $(uname -r), $(. /etc/os-release && echo "$PRETTY_NAME")"
[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" = 1 ] ||
  fail "kernel.apparmor_restrict_unprivileged_userns is not 1"
systemctl is-active --quiet apparmor.service || fail "apparmor.service is not active"

install -d -o bob -g bob -m 0700 /tmp/bob-run
runuser -u bob -- mkdir -p -m 0700 /home/bob/.ssh /home/bob/.local/bin /home/bob/.config/scrim /home/bob/work
install -o bob -g bob -m 0755 "$t/scrim" "$bin"
runuser -u bob -- sh -c 'printf "[user]\n\tname = Acceptance Tester\n\temail = tester@acceptance.example\n[init]\n\tdefaultBranch = main\n[pull]\n\trebase = true\n" > ~/.gitconfig'

log "fixture: the owner's project layout, a bare remote, a colleague's commit"
runuser -u bob -- bash -euo pipefail -c '
cd /home/bob/work
git init -q --bare -b main billing.git
mkdir billing && cd billing
printf "# Secrets: plaintext never leaves this machine.\n.env\n*.agekey\n/.scrim.local.yaml\n" > .gitignore
printf "# billing\n" > README.md
mkdir -p _setup/scrim secrets
cat > _setup/scrim/config.yaml <<EOF
apiVersion: scrim.dev/v1
kind: Config
run:
  project-files:
    - "all-keys:.env"
EOF
ln -s _setup/scrim/config.yaml .scrim.yaml
# A sops-shaped committed file: ciphertext and metadata, no secret.
cat > secrets/secrets.enc.yaml <<EOF
deploy_token: ENC[AES256_GCM,data:3q2+7w==,iv:AAAAAAAAAAAAAAAAAAAAAA==,tag:AAAAAAAAAAAAAAAAAAAAAA==,type:str]
sops:
    age:
        - recipient: age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq
    lastmodified: "2026-12-01T00:00:00Z"
    mac: ENC[AES256_GCM,data:AAAA,iv:AAAAAAAAAAAAAAAAAAAAAA==,tag:AAAAAAAAAAAAAAAAAAAAAA==,type:str]
    version: 3.9.4
EOF
{
  echo "OWNER_NAME=\"Jane Q Public\""
  echo "OWNER_NAME_EXPORT=\"PUBLIC, JANE\""
  i=0
  mids=(A B C D E F G H I J K L M N O P Q R S T U V W X Y Z)
  for first in Jane John Maria Ahmed Yuki Olga Pierre Ingrid Kwame Lucia; do
    for last in Public Doe Roe Testperson Placeholder Sample Example Fakename Dummy Specimen; do
      n=$(printf %03d $i)
      r=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d " \n")
      echo "CONTACT_${n}_NAME=\"$first ${mids[$((i % 26))]} $last\""
      echo "CONTACT_${n}_EMAIL=${first,,}.${last,,}.$r@corp.acceptance.example"
      echo "SERVICE_${n}_API_KEY=ak_live_$r$(head -c 10 /dev/urandom | od -An -tx1 | tr -d " \n")"
      i=$((i + 1))
    done
  done
} > .env
git init -q -b main
git add -A
git commit -q -m initial
git remote add origin /home/bob/work/billing.git
git push -q -u origin main
[ "$(git ls-files -s .scrim.yaml | cut -c1-6)" = 120000 ]
cd /home/bob/work && git clone -q billing.git colleague && cd colleague
printf "# Changelog\n\n- colleague change\n" > CHANGELOG.md
git add CHANGELOG.md && git commit -q -m "colleague change" && git push -q origin main
'
cat > /home/bob/work/git-session.sh <<'EOF'
set -u
fail() { echo "ACCEPTANCE-FAIL: $*"; exit 1; }
porcelain() { s=$(git status --porcelain 2>&1) || fail "git status: $s"; [ -z "$s" ] || fail "git status --porcelain is not empty ($1): $s"; }
porcelain "at start"
echo "a local edit" >> README.md
git stash || fail "git stash"
porcelain "after git stash"
git stash pop || fail "git stash pop"
git pull --autostash || fail "git pull --autostash"
grep -q "colleague" CHANGELOG.md || fail "git pull did not bring the colleague's commit"
git checkout -b "feature/$1" || fail "git checkout -b"
git commit -q -am "acceptance: a change made in a session" || fail "git commit"
git push -q -u origin "feature/$1" || fail "git push"
porcelain "at the end"
git checkout -q main
echo ACCEPTANCE-OK
EOF
chmod 0755 /home/bob/work/git-session.sh

export SCRIM_CONFIG_ARG="SCRIM_CONFIG=/home/bob/work/billing/.scrim.yaml"

log "A. no AppArmor profile: the restriction stops unshare"
if DIR=/home/bob asbob unshare -Urm true; then fail "unshare -Urm worked: the restriction is not in force"; fi

log "A. no AppArmor profile: the git workflow in a session"
asbob env "$SCRIM_CONFIG_ARG" "$bin" run -- sh /home/bob/work/git-session.sh no-profile || fail "the git workflow failed without a profile"
has ACCEPTANCE-OK

log "B. scrim install --apparmor"
"$bin" install --apparmor | tee "$out"
has "/etc/apparmor.d/scrim-"

log "B. the git workflow in the namespace view"
asbob env "$SCRIM_CONFIG_ARG" "$bin" run -- sh /home/bob/work/git-session.sh profile || fail "the git workflow failed with the profile"
has ACCEPTANCE-OK
has "namespace view"
# The ssh scenarios below need the session network: a fallback to the open
# network fails here with its reason, not later as an ssh that did not ask.
has "network scrim"
[ -z "$(DIR=/home/bob/work/billing asbob git status --porcelain)" ] || fail "git status is not clean after the session"

log "B. ssh: a git host on a public address, the system configuration with a root-owned include"
ip addr add 203.0.113.10/32 dev lo
echo "203.0.113.10 git.acceptance.example" >> /etc/hosts
mkdir -p /run/sshd
ssh-keygen -A >/dev/null
cat > /etc/ssh/sshd_config.d/acceptance.conf <<'EOF'
ListenAddress 203.0.113.10
PasswordAuthentication no
EOF
/usr/sbin/sshd
runuser -u bob -- ssh-keygen -q -t ed25519 -N "" -f /home/bob/.ssh/id_ed25519
runuser -u bob -- sh -c 'cp ~/.ssh/id_ed25519.pub ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys'
runuser -u bob -- sh -c 'ssh-keyscan -t ed25519 git.acceptance.example 2>/dev/null > ~/.ssh/known_hosts'
runuser -u bob -- git init -q --bare -b main /home/bob/work/remote.git
runuser -u bob -- git -C /home/bob/work/billing push -q /home/bob/work/remote.git main

log "B. ssh -G with the system configuration, inside a session"
DIR=/home/bob/work asbob "$bin" run -- ssh -G somehost || fail "ssh -G failed in the session"

log "B. probe: a raw connection from a session (diagnostic)"
lsmod 2>/dev/null | grep -E '^nf|^nft' || true
DIR=/home/bob/work asbob "$bin" run -- bash -c 'ip -br addr; ip route; timeout 5 bash -c "echo > /dev/tcp/203.0.113.10/22" && echo PROBE-OK || echo PROBE-FAIL rc=$?' || true
DIR=/home/bob asbob "$bin" approvals list --json || true
tail -n 15 /home/bob/.local/state/scrim/run-daemon.log | grep -v 'snapshot applied' || true

log "B. first connection asks"
bobbg /tmp/ssh1.log "$bin" run -- env GIT_SSH_COMMAND="ssh -v" git clone -q ssh://bob@git.acceptance.example/home/bob/work/remote.git clone1
pid=$!
id=""
for _ in $(seq 1 300); do
  id=$(DIR=/home/bob asbob "$bin" approvals list --json 2>/dev/null | grep -o '"id": *"[0-9a-f]*"' | head -n1 | sed 's/.*"\([0-9a-f]*\)"$/\1/' || true)
  [ -n "$id" ] && break
  sleep 0.2
done
[ -n "$id" ] || {
  cat /tmp/ssh1.log
  ps -eo pid,ppid,user,args --forest | grep -E 'ssh|git|scrim' | grep -v grep || true
  ss -tnp || true
  fail "the first ssh connection did not ask"
}
DIR=/home/bob asbob "$bin" approve --always "$id" || fail "scrim approve --always"
wait "$pid" || { cat /tmp/ssh1.log; fail "git clone over ssh failed after the approval"; }
cat /tmp/ssh1.log

log "B. a new session on a new daemon connects without asking"
bobbg /tmp/ssh2.log "$bin" run -- git clone -q ssh://bob@git.acceptance.example/home/bob/work/remote.git clone2
pid=$!
asked=0
while kill -0 "$pid" 2>/dev/null; do
  pending=$(DIR=/home/bob asbob "$bin" approvals list --json 2>/dev/null | grep -o '"id": *"[0-9a-f]*"' | sed 's/.*"\([0-9a-f]*\)"$/\1/' || true)
  for i in $pending; do
    asked=1
    DIR=/home/bob asbob "$bin" deny "$i" || true
  done
  sleep 0.2
done
wait "$pid" || { cat /tmp/ssh2.log; fail "the second git clone over ssh failed"; }
[ "$asked" = 0 ] || fail "the second session asked again after approve --always and a daemon restart"
[ -d /home/bob/work/clone2/.git ] || fail "clone2 is missing"

log "PASS"
