#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Integration tests: run both playbooks against throwaway podman containers
# (Ubuntu 26.04 + systemd + Apache / nginx) and check the results with
# tools/tls_audit.py.
#
#   tests/run.sh            # build, test, clean up
#   KEEP=1 tests/run.sh     # leave the containers running afterwards
#
# Needs: podman (rootless is fine), ansible-core, python3.
set -uo pipefail
cd "$(dirname "$0")/.."

LOG=$(mktemp -d)
PASS=0
FAIL=0
export ANSIBLE_COLLECTIONS_PATH="$PWD/tests/collections"
export ANSIBLE_NOCOLOR=1 ANSIBLE_DEPRECATION_WARNINGS=0 ANSIBLE_HOST_KEY_CHECKING=0

declare -A PORT=([apache]=8443 [nginx]=9443)
declare -A PKG=([apache]=apache2 [nginx]=nginx)
declare -A SVC=([apache]=apache2 [nginx]=nginx)

say() { printf '\n== %s\n' "$*"; }

# check <description> <expected-rc> <command...>
check() {
  local desc=$1 want=$2; shift 2
  local log="$LOG/$((PASS + FAIL + 1)).log"
  "$@" >"$log" 2>&1
  local rc=$?
  if [[ $rc -eq $want ]]; then
    PASS=$((PASS + 1)); printf '  ok    %s\n' "$desc"
  else
    FAIL=$((FAIL + 1)); printf '  FAIL  %s (rc=%s, want %s; log: %s)\n' "$desc" "$rc" "$want" "$log"
  fi
}

play()  { local s=$1; shift; ansible-playbook -i tests/inventory.yml "$s-tls-hardening.yml" "$@"; }
audit() { python3 tools/tls_audit.py "$1.test:${PORT[$1]}" --connect 127.0.0.1 --no-color --profile "$2"; }
alive() { podman exec "pqc-test-$1" systemctl is-active --quiet "${SVC[$1]}"; }
# A second run must not change anything.
idempotent() { local out; out=$(play "$@") || return 1; grep -Eq 'changed=0 .*failed=0' <<<"$out"; }

cleanup() {
  if [[ -z ${KEEP:-} ]]; then podman rm -f pqc-test-apache pqc-test-nginx >/dev/null 2>&1; fi
}
trap cleanup EXIT

say "setup"
ansible-galaxy collection install -r tests/requirements.yml -p tests/collections >"$LOG/galaxy.log" 2>&1 \
  || { echo "ansible-galaxy failed, see $LOG/galaxy.log"; exit 1; }
for s in apache nginx; do
  podman build -q --build-arg SERVER="${PKG[$s]}" -t "pqc-test:${PKG[$s]}" -f tests/Containerfile tests >/dev/null \
    || { echo "image build failed for $s"; exit 1; }
  podman rm -f "pqc-test-$s" >/dev/null 2>&1
  podman run -d --name "pqc-test-$s" --hostname "$s.test" -p "127.0.0.1:${PORT[$s]}:443" "pqc-test:${PKG[$s]}" >/dev/null
done
for s in apache nginx; do
  for _ in $(seq 30); do alive "$s" && break; sleep 1; done
  alive "$s" || { echo "$s did not start"; exit 1; }
  echo "  $s up on 127.0.0.1:${PORT[$s]}"
done

for s in apache nginx; do
  say "$s"
  check "stock config fails 'hardened'"                    1 audit "$s" hardened

  # Rollback on a fresh server: skip validation so a bad group reaches the server.
  check "bad group without validation fails the play"      2 play "$s" --skip-tags validate -e '{"tls_groups":["bogus"]}'
  check "... and $s is still running"                      0 alive "$s"
  check "... with the stock config back"                   1 audit "$s" hardened

  check "apply 'hardened'"                                 0 play "$s"
  check "'hardened' passes"                                0 audit "$s" hardened
  check "second run changes nothing"                       0 idempotent "$s"

  check "bad group is caught by validation"                2 play "$s" -e '{"tls_groups":["bogus"]}'
  check "... and 'hardened' still passes"                  0 audit "$s" hardened

  # Rollback with an existing config: the previous version must come back.
  check "bad group without validation fails the play"      2 play "$s" --skip-tags validate -e '{"tls_groups":["bogus"]}'
  check "... and $s is still running"                      0 alive "$s"
  check "... with 'hardened' restored"                     0 audit "$s" hardened

  check "unknown profile is rejected"                      2 play "$s" -e tls_profile=nope

  check "apply 'compat'"                                   0 play "$s" -e tls_profile=compat
  check "'compat' passes"                                  0 audit "$s" compat
  check "'compat' fails 'hardened' (TLS 1.2 is on)"        1 audit "$s" hardened

  check "back to 'hardened'"                               0 play "$s"
  check "'hardened' passes"                                0 audit "$s" hardened
done

say "result: $PASS passed, $FAIL failed (logs: $LOG)"
[[ $FAIL -eq 0 ]]
