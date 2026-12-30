#!/usr/bin/env bash
# Offline tests: source the script, replace system commands with stubs.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/os-patch.sh"
T="$(mktemp -d)"; export T; trap 'rm -rf "${T:?}"' EXIT
fails=0
STUB='CURRENT=7.9.2009 POINT=7.9.2009
uname(){ if [[ "$1" == -m ]]; then echo x86_64; else echo 3.10.0-1160.x86_64; fi; }
rpm(){ if [[ "$*" == *INSTALLTIME* && -n "$AGE" ]]; then echo $(( $(date +%s) - AGE * 86400 )); fi; }
preflight_risk; echo "risks: ${#RISK[@]}"'
check(){ # $1 name, $2 expected number of risks, $3 package age in days, $4.. kernels
  local rc=0 boot k; boot="$(mktemp -d "$T/boot.XXXX")"
  for k in "${@:4}"; do touch "$boot/vmlinuz-$k"; done
  AGE="$3" bash -c "source '$SCRIPT'; set -euo pipefail; BOOT_DIR='$boot'; $STUB" \
    >"$T/out" 2>&1 || rc=$?
  if [[ "$rc" == 0 ]] && grep -qx "risks: $2" "$T/out"; then echo "ok   $1"
  else echo "FAIL $1 (exit $rc)"; sed 's/^/     /' "$T/out"; fails=1; fi
}
RUNNING=3.10.0-1160.x86_64
check "recently patched host" 0 10 "$RUNNING"
check "host not patched for years" 1 900 "$RUNNING"
check "no kernel in /boot" 0 10
check "no install times" 0 "" "$RUNNING"
check "rescue kernel is not the newest" 0 10 "$RUNNING" 0-rescue-abc
check "newer kernel waits for a reboot" 1 10 "$RUNNING" 3.10.0-1170.x86_64
exit "$fails"
