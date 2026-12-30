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
check "a longer build number is newer" 1 10 3.10.0-1160.el7.x86_64 3.10.0-1160.119.1.el7.x86_64

expect(){ # $1 name, $2 got, $3 wanted
  if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got '$2'"; fails=1; fi
}
parse(){ expect "$1" "$(bash -c "source '$SCRIPT'; set -euo pipefail; $2" 2>&1)" "$3"; }
run(){ # $1 name, $2 expected exit code, $3 snippet
  local rc=0
  bash -c "source '$SCRIPT'; set -euo pipefail; $3" >"$T/out" 2>&1 || rc=$?
  if [[ "$rc" == "$2" ]]; then echo "ok   $1"
  else echo "FAIL $1 (exit $rc)"; sed 's/^/     /' "$T/out"; fails=1; fi
}

# ---- fleet use: the script arrives on standard input ----------------------
expect "stdin: the command runs" "$(bash -s verify --nonsense < "$SCRIPT" 2>&1 | grep -c 'Unknown option for verify: --nonsense')" 1

# ---- small parsers --------------------------------------------------------
mkdir "$T/kernels"; touch "$T"/kernels/vmlinuz-{3.10.0-1160.el7.x86_64,3.10.0-1160.119.1.el7.x86_64,3.10.0-957.el7.x86_64,0-rescue-ab}
parse "newest kernel" 'BOOT_DIR="$T/kernels"; newest_kernel' 3.10.0-1160.119.1.el7.x86_64
REPO='[x]
baseurl=https://u:p1@repo.test/x?token=p2&arch=x
password=p3
proxy_password = p4
username=p5
gpgcheck=1'
export REPO
parse "redact: no secrets" 'redact <<<"$REPO" | grep -cE "p[1-5]" || true' 0
parse "redact: the rest stays" 'redact <<<"$REPO" | grep -cE "^\[x\]$|repo.test/x|arch=x|gpgcheck=1"' 3
export OUT='
a.x86_64   1.0   vault-base
very-long-package-name-that-wraps.noarch
           1.0   vault-base
Obsoleting Packages
b.x86_64   2.0   vault-base'
parse "pending: count" 'PKG=pkg; pkg(){ echo "$OUT"; return 100; }; pending_updates' 2
parse "pending: none" 'PKG=pkg; pkg(){ :; }; pending_updates' none
parse "pending: failure is unknown" 'PKG=pkg; pkg(){ return 1; }; pending_updates | cut -d" " -f1' unknown
export HTTPD='VirtualHost configuration:
*:80                   single.test (/etc/httpd/conf.d/a.conf:1)
*:443                  is a NameVirtualHost
         default server one.test (/etc/httpd/conf.d/b.conf:1)
         port 443 namevhost one.test (/etc/httpd/conf.d/b.conf:1)
         port 443 namevhost two.test (/etc/httpd/conf.d/c.conf:1)
ServerRoot: "/etc/httpd"'
parse "vhosts: named and single" 'httpd(){ echo "$HTTPD"; }; vhosts | paste -sd" " -' "one.test single.test two.test"
parse "vhosts: none" 'httpd(){ return 1; }; vhosts' ""
parse "foreign packages by vendor" 'rpm(){ printf "bash\t4-1\tCentOS\ngpg-pubkey\t1-1\t(none)\nagent\t2-1\tVendor Inc\nlocal\t3-1\t(none)\n"; }; foreign_packages | paste -sd"|" -' \
  "local  3-1  ((none))|agent  2-1  (Vendor Inc)"

# ---- release detection ----------------------------------------------------
release(){ # $1 name, $2 os-release, $3 centos-release, $4 wanted
  printf '%s\n' "$2" > "$T/os-release"; echo "$3" > "$T/centos-release"
  parse "release: $1" 'OS_RELEASE="$T/os-release" CENTOS_RELEASE="$T/centos-release"; yum(){ :; }; dnf(){ :; }; detect_os; echo "$CURRENT $POINT"' "$4"
}
release "CentOS 7.2" 'VERSION_ID="7"' "CentOS Linux release 7.2.1511 (Core)" "7.2.1511 7.9.2009"
release "Stream 8 is not behind" $'NAME="CentOS Stream"\nVERSION_ID="8"' "CentOS Stream release 8" "8-stream 8-stream"

# ---- whole patch run ------------------------------------------------------
RUN='OS_RELEASE="$T/os-release" CENTOS_RELEASE="$T/centos-release" REPOS_DIR="$T/repos" REPO_FILE="$T/repos/CentOS-vault-remediation.repo"
EVID_ROOT="$T/evid" BACKUP_ROOT="$T/backup" BOOT_DIR="$T/none"; need_root(){ :; }; curl(){ :; }; httpd(){ :; }; systemctl(){ :; }; ss(){ :; }
find(){ :; }; rpm(){ :; }; confirm(){ [[ "$1" != Reboot* ]]; }; preflight_risk(){ RISK=(); }
yum(){ echo "$*" >> "$T/yum"; case "$*" in *check-update*) return "$PENDING";; *" update"*) echo "CentOS Linux release $REACHED (Core)" > "$CENTOS_RELEASE";; esac; }'
setup(){
  rm -rf "${T:?}/repos"; mkdir -p "$T/repos"; : > "$T/yum"
  printf 'PRETTY_NAME="CentOS Linux 7"\nVERSION_ID="7"\n' > "$T/os-release"; echo "CentOS Linux release 7.2.1511 (Core)" > "$T/centos-release"
  printf '[base]\nmirrorlist=http://mirrorlist.centos.org/?x\n' > "$T/repos/CentOS-Base.repo"
  printf '[base]\n#mirrorlist=http://mirrorlist.centos.org/?x\nbaseurl=http://own.test/base\n' > "$T/repos/CentOS-Own.repo"
  printf '[vendor]\nbaseurl=https://u:secret@repo.test/x\npassword=secret\n' > "$T/repos/vendor.repo"
}
export PENDING=0 REACHED=7.9.2009
setup; run "patch: complete" 0 "$RUN; cmd_patch --yes"
expect "  evidence line" "$(grep -c 'No outstanding OS updates' "$T/out")" 1
expect "  only the dead repo is moved" "$(ls "$T/repos" | paste -sd' ')" "CentOS-Own.repo CentOS-vault-remediation.repo disabled-stock vendor.repo"
expect "  only vault repos are used" "$(grep -c -- "--enablerepo=vault-base,vault-updates,vault-extras.* update$" "$T/yum")" 1
expect "  no repo id is defined twice" "$(cat "$T"/repos/*.repo | grep '^\[' | sort | uniq -d)" ""
expect "  the repo file is readable for everyone" "$(stat -c %a "$T/repos/CentOS-vault-remediation.repo")" 644
expect "  no password in the evidence" "$(grep -rl secret "$T/evid" | wc -l)" 0
expect "  original in the backup" "$(cat "$T"/backup/*/vendor.repo | grep -c secret)" 2
expect "  for root only" "$(stat -c %a "$T/evid" "$T/backup" | paste -sd' ')" "700 700"
expect "  summary says where it came from" "$(grep -cE '^OS before: +7.2.1511|^OS now: .*7.9.2009' "$T/evid/latest/SUMMARY.txt")" 2
LATEST="$(readlink "$T/evid/latest")"
setup; PENDING=1 run "patch: check-update fails" 0 "$RUN; cmd_patch --yes"
expect "  is not evidence" "$(grep -cE 'No outstanding|pending updates are unknown' "$T/out")$(grep -c 'No outstanding' "$T/out" || true)" 10
setup; REACHED=7.6.1810 run "patch: final release not reached" 0 "$RUN; cmd_patch --yes"
expect "  is reported" "$(grep -c 'did not reach the final release' "$T/out")" 1
LATEST="$(readlink "$T/evid/latest")"
setup; run "patch: snapshot declined" 1 "$RUN; confirm(){ return 1; }; cmd_patch"
expect "  latest still points to the last run" "$(readlink "$T/evid/latest")" "$LATEST"
expect "  repos untouched" "$(ls "$T/repos" | paste -sd' ')" "CentOS-Base.repo CentOS-Own.repo vendor.repo"
setup; run "patch: backup fails" 1 "$RUN; cp(){ return 1; }; cmd_patch --yes"
expect "  repos untouched" "$(ls "$T/repos" | paste -sd' ')" "CentOS-Base.repo CentOS-Own.repo vendor.repo"
run "patch: unknown option" 1 "$RUN; cmd_patch --with-epl"

# ---- verify, cleanup, reports ---------------------------------------------
VER='need_root(){ :; }; detect_os(){ EL=8; PKG=dnf; CURRENT=8.4.2105; POINT=8.5.2111; PRETTY_NAME="CentOS Linux 8"; }; reboot_needed(){ return 1; }
hostname(){ if [[ "$*" == -f ]]; then return 1; fi; echo box; }
EVID_ROOT="$T/v" REPORT_DIR="$T"; systemctl(){ case "$1" in list-units) [[ -z "$FAILED" ]] || echo "$FAILED loaded failed";; is-enabled) echo "${ENABLED:-static}";; reset-failed) echo "RESET $2";; esac; }
ss(){ echo "LISTEN 0 0 *:$PORT *:*"; }; curl(){ echo "$*" > "$T/curl"; echo "$HTTP"; [[ "$HTTP" != 000 ]]; }; confirm(){ :; }'
mkdir -p "$T/v/run"; ln -s "$T/v/run" "$T/v/latest"
: > "$T/v/run/failed-before.txt"; echo "LISTEN 0 0 *:443 *:*" > "$T/v/run/ports-before.txt"
verify(){ export FAILED="$3" PORT="$4" HTTP="$5"; run "verify: $1" "$2" "$VER; cmd_verify ${*:6}"; }
verify "all well" 0 "" 443 200 https://portal.test
expect "  certificate is checked" "$(grep -c -- ' -k ' "$T/curl" || true)" 0
expect "  recorded" "$(grep -c 'HTTP 200' "$T/v/run/verify.txt")" 1
verify "insecure on request" 0 "" 443 200 https://portal.test --insecure
expect "  said in the record" "$(grep -c 'NOT checked' "$T/v/run/verify.txt")" 1
verify "failure after a clean start is new" 1 new.service 443 200
expect "  and said so" "$(grep -c 'NEW since patch/reboot: *new.service' "$T/out")" 1
verify "static units are not cleared" 1 new.service 443 200 --reset-failed
expect "  not reset" "$(grep -c RESET "$T/out" || true)" 0
ENABLED=disabled verify "disabled units are cleared" 1 new.service 443 200 --reset-failed
expect "  reset" "$(grep -c 'RESET new.service' "$T/out")" 1
verify "port gone" 1 "" 22 200
verify "portal answers 500" 1 "" 443 500 https://portal.test
verify "portal does not answer" 1 "" 443 000 https://portal.test

run "cleanup-kernels: failed query" 1 "$VER; dnf(){ return 1; }; cmd_cleanup_kernels"
run "cleanup-kernels: failed removal" 1 "$VER; dnf(){ if [[ \$1 == repoquery ]]; then echo k1; else return 1; fi; }; cmd_cleanup_kernels"
expect "  is not called skipped" "$(grep -c Skipped "$T/out" || true)" 0
run "cleanup-kernels: declined" 0 "$VER; confirm(){ return 1; }; dnf(){ if [[ \$1 == repoquery ]]; then printf 'k1\nk2\n'; else return 1; fi; }; cmd_cleanup_kernels"

run "migrate-plan: no vhosts, no FQDN" 0 "$VER"'; httpd(){ :; }; dnf(){ echo "bash.x86_64 4 @baseos"; }
rpm(){ if [[ "$*" == *VENDOR* ]]; then printf "agent\t2-1\tVendor Inc\n"; fi; }; cmd_migrate_plan'
expect "  complete" "$(grep -cE '^## Migration notes|^agent  2-1|running 8.4.2105|^\| baseos \| 1 \||RHEL 8/9' "$T/migrate-plan-box.md")" 5
mkdir -p "$T/v/run/yum.repos.d.backup"; echo secret > "$T/v/run/yum.repos.d.backup/x.repo"
run "bundle" 0 "$VER; cmd_bundle"
expect "  without originals of older versions" "$(tar -tzf "$T/v/run.tar.gz" | grep -c backup || true)" 0
expect "  for root only" "$(stat -c %a "$T/v/run.tar.gz")" 600
exit "$fails"
