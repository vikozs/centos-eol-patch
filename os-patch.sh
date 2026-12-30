#!/usr/bin/env bash
#
# os-patch.sh — remediate the "EOL CentOS without security patches" finding.
# ---------------------------------------------------------------------------
# Repoints CentOS OS repositories to vault.centos.org, installs the last
# available patches (up to EOL), collects audit evidence, and can produce a
# per-host migration-assessment report. Idempotent and production-safe.
#
# Supported (auto-detected):
#   * CentOS Linux 7.x   (yum,  base/updates/extras)     -> rolls forward to 7.9.2009
#   * CentOS Linux 8.x   (dnf,  BaseOS/AppStream/...)     -> rolls forward to 8.5.2111
#   * CentOS Stream 8    (dnf,  vault 8-stream)
# Refuses anything else (Stream 9/10 are still supported; Rocky/Alma have vendor repos).
#
# NOTE: patching = rolling to the FINAL point release (e.g. 7.2 -> 7.9.2009). That is
# the supported "install all updates" path and is required for EPEL deps to resolve.
# EPEL is opt-in (--with-epel) so a rolling EPEL cannot block OS patching on old boxes.
#
# Commands:
#   ./os-patch.sh diagnose                 # read-only overview (safe for an SSH loop)
#   ./os-patch.sh migrate-plan             # read-only migration-assessment report
#   ./os-patch.sh patch [--yes] [--with-epel] [--force]  # prep + update + interactive reboot prompt
#                                          #   default: OS repos only (EPEL is opt-in)
#                                          #   --force: proceed even if preflight flags a rebuild candidate
#   ./os-patch.sh cleanup-kernels          # remove old kernels (keep 2), with preview
#   ./os-patch.sh verify [URL] [--insecure] [--reset-failed]
#                                            # post-reboot validation (+ optional portal test);
#                                            #   exit 1 when something is wrong
#                                            #   --insecure: do not check the portal's TLS certificate
#                                            #   --reset-failed clears one-off failures of DISABLED units
#   ./os-patch.sh bundle                   # tar.gz the evidence directory for the ticket
#
# Recommended fleet workflow:
#   1) triage (safe):  for h in h1 h2 h3; do ssh root@$h 'bash -s' < os-patch.sh diagnose; done
#   2) assess (safe):  for h in h1 h2 h3; do ssh root@$h 'bash -s' < os-patch.sh migrate-plan; \
#                        scp root@$h:/root/migrate-plan-*.md ./plans/; done
#   3) per host:       scp os-patch.sh root@$h:  &&  ssh -t root@$h ./os-patch.sh patch
#   4) after reboot:   ssh root@$h ./os-patch.sh verify
#
# WARNING: CentOS 7 (EOL 2024-06-30) and CentOS 8 / Stream 8 (EOL 2021-12-31 /
# 2024-05-31) receive NO new vendor patches. This tool installs every patch that
# existed up to EOL, but vulnerabilities disclosed afterwards are not fixable by
# patching. The only durable fix is migrating to a supported OS (RHEL 8/9,
# AlmaLinux, Rocky). See README.
# ---------------------------------------------------------------------------

set -euo pipefail
export LC_ALL=C   # the output of yum and dnf is parsed below

# ---- constants ------------------------------------------------------------
OS_RELEASE="/etc/os-release"
CENTOS_RELEASE="/etc/centos-release"
REPOS_DIR="/etc/yum.repos.d"
REPO_FILE="${REPOS_DIR}/CentOS-vault-remediation.repo"
EVID_ROOT="/root/os-patch-evidence"
BACKUP_ROOT="/root/os-patch-backup"    # original repo files, may hold passwords
REPORT_DIR="/root"
KEEP_KERNELS=2
BOOT_DIR="/boot"

# ---- output helpers -------------------------------------------------------
c_blue="\033[1;34m"; c_grn="\033[1;32m"; c_red="\033[1;31m"; c_yel="\033[1;33m"; c_off="\033[0m"
info(){ echo -e "${c_blue}[*]${c_off} $*"; }
ok(){   echo -e "${c_grn}[OK]${c_off} $*"; }
warn(){ echo -e "${c_yel}[!]${c_off} $*"; }
die(){  echo -e "${c_red}[X]${c_off} $*" >&2; exit 1; }
confirm(){ local a; read -r -p "$(echo -e "${c_yel}[?]${c_off} $1 [y/N] ")" a; [[ "$a" =~ ^[yY] ]]; }
fqdn(){ hostname -f 2>/dev/null || hostname; }
redact(){ # passwords, user names and tokens in repo files and URLs
  sed -E 's#(://)[^/@[:space:]]+@#\1***@#g
          s/^([[:space:]]*[a-z_]*(password|username)[[:space:]]*[=:]).*/\1 ***/I
          s/([?&][^=&[:space:]]*(token|key|secret|password|auth)[^=&[:space:]]*=)[^&[:space:]]+/\1***/Ig'
}
need_root(){ [[ "$(id -u)" -eq 0 ]] || die "Run as root."; }

# ---- OS detection ---------------------------------------------------------
# Sets: EL, PKG, GPGKEY, CURRENT, POINT, VAULT, ENABLE_OS, VAULT_CHECK_URL
# CURRENT is what the host runs, POINT the final release it is patched to. The
# repo ids start with "vault-": yum silently picks one of two repos that share an
# id, and a "clean" check against the wrong one would be false evidence.
detect_os(){
  [[ -r "$OS_RELEASE" ]] || die "No ${OS_RELEASE}."
  # shellcheck disable=SC1090
  . "$OS_RELEASE"
  local rel="$CENTOS_RELEASE"; [[ -r "$rel" ]] || die "No $rel (is this CentOS?)."
  local relstr; relstr="$(cat "$rel")"

  local is_stream=0
  [[ "$relstr" == *Stream* || "${NAME:-}" == *Stream* ]] && is_stream=1

  case "${VERSION_ID:-}" in
    7)
      [[ "$is_stream" == 1 ]] && die "CentOS Stream 7 is unusual/unsupported here."
      EL=7; PKG=yum; GPGKEY="file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7"
      CURRENT="$(sed -n 's/^CentOS Linux release \([0-9][0-9.]*\).*/\1/p' "$rel")"
      POINT="7.9.2009"                       # roll forward to the FINAL CentOS 7 release
      VAULT="https://vault.centos.org/${POINT}"
      VAULT_CHECK_URL="${VAULT}/os/x86_64/repodata/repomd.xml"
      ENABLE_OS="vault-base,vault-updates,vault-extras"
      ;;
    8)
      EL=8; PKG=dnf; GPGKEY="file:///etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial"
      CURRENT="$(sed -n 's/^CentOS \(Linux\|Stream\) release \([0-9][0-9.]*\).*/\2/p' "$rel")"
      if [[ "$is_stream" == 1 ]]; then
        CURRENT="8-stream"; POINT="8-stream"; VAULT="https://vault.centos.org/8-stream"
      else
        POINT="8.5.2111"                      # roll forward to the FINAL CentOS 8 release
        VAULT="https://vault.centos.org/${POINT}"
      fi
      VAULT_CHECK_URL="${VAULT}/BaseOS/x86_64/os/repodata/repomd.xml"
      ENABLE_OS="vault-baseos,vault-appstream,vault-extras,vault-powertools"
      ;;
    *)
      die "Unsupported: ${PRETTY_NAME:-unknown}. This tool targets EOL CentOS 7 / 8 / Stream 8 only."
      ;;
  esac
  command -v "$PKG" >/dev/null 2>&1 || die "Package manager '$PKG' not found."
}

check_vault(){
  info "Checking vault: ${VAULT_CHECK_URL}"
  curl -sfL -o /dev/null "$VAULT_CHECK_URL" \
    || die "Vault not reachable for ${POINT} (${VAULT_CHECK_URL}). Check internet/DNS access."
  ok "Vault reachable."
}

# writes the vault repo file appropriate for the detected EL version
write_vault_repo(){
  if [[ "$EL" == 7 ]]; then
    cat > "$REPO_FILE" <<EOF
[vault-base]
name=CentOS-${POINT} - Base (Vault)
baseurl=${VAULT}/os/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[vault-updates]
name=CentOS-${POINT} - Updates (Vault)
baseurl=${VAULT}/updates/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[vault-extras]
name=CentOS-${POINT} - Extras (Vault)
baseurl=${VAULT}/extras/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1
EOF
  else
    cat > "$REPO_FILE" <<EOF
[vault-baseos]
name=CentOS-${POINT} - BaseOS (Vault)
baseurl=${VAULT}/BaseOS/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[vault-appstream]
name=CentOS-${POINT} - AppStream (Vault)
baseurl=${VAULT}/AppStream/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[vault-extras]
name=CentOS-${POINT} - Extras (Vault)
baseurl=${VAULT}/extras/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[vault-powertools]
name=CentOS-${POINT} - PowerTools (Vault)
baseurl=${VAULT}/PowerTools/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1
EOF
  fi
  chmod 644 "$REPO_FILE"
  ok "Vault repo written: ${REPO_FILE} (EL${EL})"
}

# move aside stock CentOS repo files that still point at the dead mirrors,
# without touching our vault file, EPEL, or third-party repos.
disable_dead_stock_repos(){
  local f d="${REPOS_DIR}/disabled-stock"; mkdir -p "$d"
  shopt -s nullglob
  for f in "$REPOS_DIR"/CentOS-*.repo; do
    [[ "$f" == "$REPO_FILE" ]] && continue
    if grep -qE '^[[:space:]]*(mirrorlist|baseurl|metalink)[[:space:]]*=.*mirror(list)?\.centos\.org' "$f"; then
      mv -f "$f" "$d/"; info "  moved dead stock repo: $(basename "$f")"
    fi
  done
  shopt -u nullglob
}

# ENABLE_ALL = OS repos (+ epel if present on this host)
build_enable_list(){
  ENABLE_ALL="$ENABLE_OS"   # OS repos only by default
  if [[ "${WITH_EPEL:-0}" == 1 ]] && grep -rqiE '^\[epel\]' "$REPOS_DIR"/*.repo 2>/dev/null; then
    ENABLE_ALL="${ENABLE_ALL},epel"
  fi
}

# ---- evidence -------------------------------------------------------------
private_dir(){ mkdir -p "$@" && chmod 700 "$@"; }
new_evid(){ RUN_ID="$(hostname -s)-$(date +%Y%m%d-%H%M%S)"; EVID="${EVID_ROOT}/${RUN_ID}"; private_dir "$EVID_ROOT" "$EVID"; info "Evidence: ${EVID}"; }
# "latest" moves only once the state before the update is recorded: verify and
# bundle must not pick up a run that was stopped earlier.
publish_evid(){ ln -sfn "$EVID" "${EVID_ROOT}/latest"; }
backup_repos(){ # originals for the operator, a copy without passwords as evidence
  local f b="${BACKUP_ROOT}/${RUN_ID}"
  private_dir "$BACKUP_ROOT" "$b" && mkdir -p "${EVID}/repos.redacted" && cp -a "$REPOS_DIR"/. "$b/" \
    || die "Cannot back up ${REPOS_DIR} to ${b}. Nothing was changed."
  for f in "$REPOS_DIR"/*.repo; do
    [[ ! -f "$f" ]] || redact < "$f" > "${EVID}/repos.redacted/$(basename "$f")"
  done
  ok "Original repo files backed up: ${b}"
}
latest_evid(){ EVID="$(readlink -f "${EVID_ROOT}/latest" 2>/dev/null || true)"; [[ -n "${EVID:-}" && -d "$EVID" ]] || die "No evidence dir. Run 'patch' first."; }

capture_state(){ # $1 = before|after
  local tag="$1"
  uname -r > "${EVID}/uname-${tag}.txt"
  rpm -qa | sort > "${EVID}/rpm-${tag}.txt"
  ss -tlnp > "${EVID}/ports-${tag}.txt" 2>/dev/null || true
  systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u > "${EVID}/failed-${tag}.txt" || true
  set +e
  $PKG --disablerepo='*' --enablerepo="$ENABLE_OS" check-update > "${EVID}/check-update-${tag}.txt" 2>&1
  echo "EXIT_CODE:$?" >> "${EVID}/check-update-${tag}.txt"
  set -e
  if command -v httpd >/dev/null 2>&1; then
    httpd -t 2>&1 | grep -oE 'host name [^ ]+' | sort -u > "${EVID}/httpd-unresolved-${tag}.txt" 2>/dev/null || true
  fi
}

newest_kernel(){ # by RPM's rules: 1160.119.1.el7 is newer than 1160.el7
  # sort -V puts letters after digits. "~" sorts before everything, so it does here
  # what RPM does with a letter segment.
  ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | grep -v rescue \
    | sed 's/\.el/~el/' | sort -V | sed 's/~el/.el/' | tail -n 1 || true
}
reboot_needed(){
  local newest; newest="$(newest_kernel)"
  [[ -n "$newest" && "$newest" != "$(uname -r)" ]]
}
failed_units(){ systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u || true; }

write_summary(){
  {
    echo "Remediation summary: $(fqdn)"
    echo "Date:            $(date)"
    echo "OS before:       ${CURRENT:-?} (EL${EL})"
    echo "OS now:          $(cat "$CENTOS_RELEASE" 2>/dev/null)"
    echo "Final release:   ${POINT}"
    echo "Kernel before:   $(cat "${EVID}/uname-before.txt" 2>/dev/null)"
    echo "Kernel (newest): $(newest_kernel)"
    echo "Patch source:    ${VAULT}"
    echo
    echo "Outstanding OS updates after run:"
    grep -E 'EXIT_CODE' "${EVID}/check-update-after.txt" 2>/dev/null
    echo
    echo "Key components after update:"
    cat "${EVID}/versions-after.txt" 2>/dev/null
    echo
    echo "Package count before/after:"
    wc -l "${EVID}/rpm-before.txt" "${EVID}/rpm-after.txt" 2>/dev/null
  } > "${EVID}/SUMMARY.txt"
  ok "Summary: ${EVID}/SUMMARY.txt"
}

# ---- commands -------------------------------------------------------------
pending_updates(){ # exit 0 = none, 100 = some, anything else = could not check
  local out rc=0
  out="$($PKG -q check-update 2>/dev/null)" || rc=$?
  case "$rc" in
    0)   echo none ;;
    100) awk '/^Obsoleting Packages/{exit} /^[^[:space:]]+\.(noarch|x86_64|i[3-6]86|aarch64|ppc64(le)?|s390x)([[:space:]]|$)/{n++} END{print n+0}' <<<"$out" ;;
    *)   echo "unknown (${PKG} check-update failed, the repos are probably dead)" ;;
  esac
}
cmd_diagnose(){
  need_root; detect_os
  echo "==================== DIAGNOSE: $(fqdn) ===================="
  echo "OS:            ${PRETTY_NAME}  (running: ${CURRENT:-?}, final: ${POINT}, EL${EL}, pkg: ${PKG})"
  echo "Kernel:        $(uname -r)"
  echo "Installed kernels:"; rpm -q kernel 2>/dev/null | sed 's/^/  /' || true
  echo "Last package transactions:"; $PKG history list 2>/dev/null | awk 'NR>=3 && NR<=5{print "  "$0}' || true
  echo -n "Vault reachable: "; curl -sfL -o /dev/null "$VAULT_CHECK_URL" && echo "YES" || echo "NO (needs repoint/access)"
  echo "Pending updates (current repos): $(pending_updates)"
  local bad; bad="$($PKG repolist 2>&1 | grep -iE 'error|Could not|404|403|failed' | redact | sed 's/^/  /' | awk 'NR<=10' || true)"
  echo "Repos reporting errors:"; echo "${bad:-  (none obvious)}"
  echo "Web-facing listeners:"; ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' | grep -oE '"[a-z_-]+"' | sort -u | sed 's/^/  /' || echo "  (none on 80/443)"
  preflight_risk
  if [[ ${#RISK[@]} -eq 0 ]]; then echo "Risk: none elevated"
  else echo "Risk signals:"; printf '  - %s\n' "${RISK[@]}"; fi
  if [[ ${#RISK[@]} -ge 2 ]]; then echo "  => REBUILD candidate (patch would require --force)"; fi
  echo "==============================================================="
}

cmd_patch(){
  local auto_yes=0; WITH_EPEL=0; FORCE=0
  for a in "$@"; do
    case "$a" in
      --yes)       auto_yes=1 ;;
      --with-epel) WITH_EPEL=1 ;;
      --force)     FORCE=1 ;;
      *)           die "Unknown option for patch: $a" ;;
    esac
  done
  need_root; detect_os

  echo; warn "Host: $(fqdn)  |  OS: ${PRETTY_NAME} (EL${EL})"
  if [[ -n "${CURRENT:-}" && "$CURRENT" != "$POINT" ]]; then
    warn "Host is on ${CURRENT}; it will be rolled forward to ${POINT} (final CentOS ${EL})."
  fi
  preflight_risk; preflight_gate
  confirm "Has a VMware/vCenter snapshot of this server been taken?" \
    || die "Aborted. Take a snapshot first, then re-run."
  new_evid

  info "== PHASE 1: repo preparation =="
  check_vault
  backup_repos
  write_vault_repo
  disable_dead_stock_repos
  $PKG clean all >/dev/null
  info "Repolist after repoint:"; $PKG repolist 2>/dev/null | grep -iE 'base|updates|extras|appstream|powertools|Vault' | sed 's/^/  /' || true

  info "== PHASE 2: capture BEFORE state =="
  capture_state before; publish_evid; ok "Captured."

  build_enable_list
  info "== PHASE 3: update (enabled repos: ${ENABLE_ALL}) =="
  set +e
  if [[ "$auto_yes" -eq 1 ]]; then
    $PKG --disablerepo='*' --enablerepo="$ENABLE_ALL" --setopt=epel.skip_if_unavailable=true -y update 2>&1 | tee "${EVID}/pkg-update.log"
  else
    $PKG --disablerepo='*' --enablerepo="$ENABLE_ALL" --setopt=epel.skip_if_unavailable=true update 2>&1 | tee "${EVID}/pkg-update.log"
  fi
  local rc="${PIPESTATUS[0]}"; set -e
  [[ "$rc" -eq 0 ]] || die "Update ended with exit code ${rc} (aborted or error). See ${EVID}/pkg-update.log"
  ok "Update complete."
  disable_dead_stock_repos  # centos-release update may restore stock CentOS-Base.repo

  info "== PHASE 4: capture AFTER state + validation =="
  capture_state after
  rpm -q kernel httpd mod_ssl openssl11 glibc systemd openssh-server nss curl bind-libs xmlsec1 > "${EVID}/versions-after.txt" 2>&1 || true

  if command -v httpd >/dev/null 2>&1; then
    if diff -q "${EVID}/httpd-unresolved-before.txt" "${EVID}/httpd-unresolved-after.txt" >/dev/null 2>&1; then
      ok "httpd config: no change vs before."
    else
      warn "httpd: unresolved-host list changed:"; diff "${EVID}/httpd-unresolved-before.txt" "${EVID}/httpd-unresolved-after.txt" || true
    fi
    httpd -t >/dev/null 2>&1 || warn "httpd -t reports an error — check config before reboot."
  fi

  local rpmnew; rpmnew="$(find /etc -name '*.rpmnew' -o -name '*.rpmsave' 2>/dev/null || true)"
  if [[ -n "$rpmnew" ]]; then warn "New/backup config files (review):"; echo "$rpmnew" | sed 's/^/  /'; echo "$rpmnew" > "${EVID}/rpmnew-rpmsave.txt"; else ok "No .rpmnew/.rpmsave."; fi

  local ec; ec="$(grep -oE 'EXIT_CODE:[0-9]+' "${EVID}/check-update-after.txt" | tail -1 | cut -d: -f2)"
  case "$ec" in
    0)   ok "No outstanding OS updates (check-update EXIT 0). <- key ticket evidence." ;;
    100) warn "Updates are still pending (check-update EXIT 100): review ${EVID}/check-update-after.txt" ;;
    *)   warn "check-update failed (EXIT ${ec}), so pending updates are unknown: review ${EVID}/check-update-after.txt" ;;
  esac
  if [[ "$POINT" != 8-stream ]] && ! grep -qF " ${POINT}" "$CENTOS_RELEASE"; then
    warn "The host reports '$(cat "$CENTOS_RELEASE")', not ${POINT}. It did not reach the final release."
  fi

  write_summary

  info "== PHASE 5: reboot =="
  reboot_needed && warn "A newer kernel is installed than running; reboot required to activate." \
               || info "Reboot not strictly required (newest kernel running) but advised after a large update."
  if confirm "Reboot now?"; then
    info "Rebooting. After boot run:  $0 verify [https://test-portal]"; systemctl reboot
  else
    warn "Reboot skipped. After a manual reboot run:  $0 verify [https://test-portal]"
  fi
}

web_ports(){ grep -oE ':(80|443)\b' "$1" 2>/dev/null | sort -u | paste -sd' ' - || true; }

test_portal(){ # $1 url, $2 = 1 to skip the certificate check -> 0 on HTTP 2xx/3xx
  local code="" err="" note=""
  if [[ "$2" == 1 ]]; then note=" (TLS certificate NOT checked, --insecure)"; fi
  local opt=(-sS -o /dev/null -w '%{http_code}' --max-time 30); [[ "$2" == 0 ]] || opt+=(-k)
  err="$(mktemp)"; code="$(curl "${opt[@]}" "$1" 2>"$err")" || code=""
  local rc=1
  case "$code" in
    [23][0-9][0-9]) ok "  HTTP ${code}${note}"; rc=0 ;;
    [1-9][0-9][0-9]) warn "  HTTP ${code}${note}" ;;
    *) warn "  no answer: $(tail -n 1 "$err")"
       if grep -qi certificate "$err"; then warn "  For an internal certificate add --insecure."; fi ;;
  esac
  rm -f "$err"; return "$rc"
}

cmd_verify(){
  local do_reset=0 portal="" insecure=0 a rc=0
  for a in "$@"; do case "$a" in
    --reset-failed) do_reset=1 ;; --insecure) insecure=1 ;; http://*|https://*) portal="$a" ;;
    *) die "Unknown option for verify: $a" ;;
  esac; done
  need_root; detect_os; latest_evid
  verify_checks "$do_reset" "$portal" "$insecure" 2>&1 | tee "${EVID}/verify.txt" || rc=$?
  info "Recorded in ${EVID}/verify.txt  (bundle with: $0 bundle)"
  return "$rc"
}

verify_checks(){ # $1 reset failed units, $2 portal url, $3 insecure -> 1 when something is wrong
  local do_reset="$1" portal="$2" insecure="$3" bad=0
  echo "==================== POST-REBOOT VERIFY: $(fqdn) ===================="
  echo "Date:           $(date)"
  echo "Kernel:         $(uname -r)"
  if reboot_needed; then warn "A reboot is still pending."; bad=1; fi
  echo "System state:   $(systemctl is-system-running 2>/dev/null || true)"

  local current baseline newf="" pre="" u st svc=""
  current="$(failed_units)"
  if [[ -z "$current" ]]; then ok "No failed units."
  else
    echo "Failed units:"; sed 's/^/  /' <<<"$current"
    if [[ -f "${EVID}/failed-before.txt" ]]; then
      baseline="$(sort -u "${EVID}/failed-before.txt")"
      pre="$(comm -12 <(echo "$baseline") <(echo "$current") | grep -v '^$' || true)"
      newf="$(comm -13 <(echo "$baseline") <(echo "$current") | grep -v '^$' || true)"
    else warn "  (no state from before the patch; every failure counts as new)"; newf="$current"; fi
    if [[ -n "$pre"  ]]; then warn "  Pre-existing (failed before patch): $(paste -sd' ' - <<<"$pre")"; fi
    if [[ -n "$newf" ]]; then warn "  NEW since patch/reboot:             $(paste -sd' ' - <<<"$newf")"; bad=1; fi
    for u in $current; do
      st="$(systemctl is-enabled "$u" 2>/dev/null || true)"
      if [[ "$st" != disabled ]]; then warn "  '${u}' is ${st:-unknown}: real failure, investigate."
      elif [[ "$do_reset" == 0 ]]; then info "  '${u}' is disabled; clear with:  systemctl reset-failed ${u}"
      elif confirm "  Reset failed DISABLED unit '${u}'?"; then systemctl reset-failed "$u" && ok "  reset-failed ${u}"; fi
    done
  fi

  for u in httpd php-fpm nginx; do svc+=" ${u}=$(systemctl is-active "$u" 2>/dev/null || true)"; done
  echo "Web services: ${svc}"
  ss -tlnp > "${EVID}/ports-after-reboot.txt" 2>/dev/null || true
  if [[ -f "${EVID}/ports-before.txt" ]]; then
    local was now
    was="$(web_ports "${EVID}/ports-before.txt")"; now="$(web_ports "${EVID}/ports-after-reboot.txt")"
    if [[ "$was" == "$now" ]]; then ok "  Ports 80/443: as before the patch (${now:-none listening})."
    else warn "  Ports 80/443 differ: before the patch '${was:-none}', now '${now:-none}'."; bad=1; fi
  else warn "  No port list from before the patch to compare with."; fi
  if [[ -n "$portal" ]]; then
    echo "Functional test: $(redact <<<"$portal")"; test_portal "$portal" "$insecure" || bad=1
  fi
  echo "======================================================================"
  if [[ "$bad" == 0 ]]; then ok "Verification passed."; else warn "Verification found problems, see above."; fi
  return "$bad"
}

cmd_cleanup_kernels(){
  need_root; detect_os
  if [[ "$EL" == 7 ]]; then
    if ! command -v package-cleanup >/dev/null 2>&1; then
      info "Installing yum-utils..."; build_enable_list
      yum --disablerepo='*' --enablerepo="$ENABLE_ALL" -y install yum-utils >/dev/null \
        || die "Cannot install yum-utils. Run 'patch' first, it sets up the vault repos."
    fi
    info "Preview (nothing removed):"; package-cleanup --oldkernels --count="${KEEP_KERNELS}" --assumeno || true
    if ! confirm "Remove old kernels (keep ${KEEP_KERNELS})?"; then info "Skipped."; return 0; fi
    package-cleanup --oldkernels --count="${KEEP_KERNELS}" -y || die "Removing old kernels failed, see above."
  else
    local out old
    out="$(dnf repoquery --installonly --latest-limit=-"${KEEP_KERNELS}" -q)" || die "dnf repoquery failed, see above. Surplus kernels are unknown."
    if [[ -z "$out" ]]; then ok "No surplus kernels to remove."; return 0; fi
    mapfile -t old <<<"$out"
    echo "Would remove:"; printf '  %s\n' "${old[@]}"
    if ! confirm "Remove old kernels (keep ${KEEP_KERNELS})?"; then info "Skipped."; return 0; fi
    dnf -y remove "${old[@]}" || die "Removing old kernels failed, see above."
  fi
  ok "Remaining kernels:"; rpm -q kernel | sed 's/^/  /' || true
  if command -v grubby >/dev/null 2>&1; then grubby --default-kernel | sed 's/^/  default: /' || true; fi
}

# name, version and vendor of packages CentOS did not build. The vendor is in the
# package itself, so it also covers RPMs that were installed by hand.
foreign_packages(){
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' 2>/dev/null \
    | awk -F'\t' '$1!="gpg-pubkey" && $3!="CentOS"{print $3"\t"$1"\t"$2}' | sort | awk -F'\t' '{print $2"  "$3"  ("$1")"}' || true
}
vhosts(){ # name-based hosts, and hosts that are alone on their address
  httpd -S 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="namevhost"){print $(i+1); next}} /^[^[:space:]]+:([0-9]+|\*)[[:space:]]/ && $3 ~ /^\(/{print $2}' | sort -u || true
}

cmd_migrate_plan(){
  need_root; detect_os
  local out; out="${REPORT_DIR}/migrate-plan-$(hostname -s).md"
  local h; h="$(fqdn)"
  info "Building migration-assessment report -> ${out}"

  # helpers
  have(){ command -v "$1" >/dev/null 2>&1; }

  {
    echo "# Migration assessment — ${h}"
    echo
    echo "_Generated $(date) by os-patch.sh migrate-plan_"
    echo
    echo "## System"
    echo
    echo "| Field | Value |"
    echo "|---|---|"
    echo "| Hostname | ${h} |"
    echo "| OS | ${PRETTY_NAME} (running ${CURRENT:-?}, final release ${POINT}, EL${EL}) |"
    echo "| Kernel | $(uname -r) |"
    echo "| Virtualization | $(systemd-detect-virt 2>/dev/null || echo unknown) |"
    echo "| CPU cores | $(nproc 2>/dev/null || echo '?') |"
    echo "| Memory | $(free -h 2>/dev/null | awk '/Mem:/{print $2}') |"
    echo "| Root FS used | $(df -h / 2>/dev/null | awk 'NR==2{print $3" / "$2" ("$5")"}') |"
    echo "| SELinux | $(getenforce 2>/dev/null || echo n/a) |"
    echo "| Uptime | $(uptime -p 2>/dev/null || true) |"
    echo "| IPv4 addrs | $(hostname -I 2>/dev/null | tr ' ' ',' | sed 's/,$//') |"
    echo

    echo "## Running services ($(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | wc -l))"
    echo
    echo '```'
    systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' || true
    echo '```'
    echo

    echo "## Listening sockets (TCP)"
    echo
    echo '```'
    ss -tlnp 2>/dev/null | awk 'NR>1{print $4"  "$6}' | sed -E 's/users:\(\("([^"]+)".*/\1/' | sort -u || true
    echo '```'
    echo

    echo "## Application stacks detected"
    echo
    { have httpd    && echo "- Apache httpd: $(httpd -v 2>/dev/null | head -1 | sed 's/Server version: //')";
      have nginx    && echo "- nginx: $(nginx -v 2>&1 | sed 's#.*/##')";
      have php      && echo "- PHP: $(php -v 2>/dev/null | head -1 | awk '{print $2}')";
      have php-fpm  && echo "- php-fpm present";
      have java     && echo "- Java: $(java -version 2>&1 | head -1 | sed 's/.*version //')";
      have node     && echo "- Node.js: $(node -v 2>/dev/null)";
      have docker   && echo "- Docker: $(docker --version 2>/dev/null | awk '{print $3}' | tr -d ,) ($(docker ps -q 2>/dev/null | wc -l) running containers)";
      have podman   && echo "- Podman: $(podman --version 2>/dev/null | awk '{print $3}')";
      have psql     && echo "- PostgreSQL client present";
      have mysql    && echo "- MySQL/MariaDB client present";
      have postgres && echo "- PostgreSQL server present";
      true;
    } 2>/dev/null
    have httpd || have nginx || echo "- (no web server detected)"
    echo

    if have httpd; then
      echo "### Apache virtual hosts"
      echo
      local vh; vh="$(vhosts)"
      echo "Vhost count: $(grep -c . <<<"$vh" || true)"
      echo
      echo '```'
      echo "$vh"
      echo '```'
      echo
    fi

    echo "## Package inventory"
    echo
    local total; total="$(rpm -qa | wc -l)"
    echo "- Total installed packages: **${total}**"
    echo
    echo "Packages grouped by source repository (what came from the distro base vs. must be re-provisioned on the new OS):"
    echo
    echo "| Source repo | Packages |"
    echo "|---|---|"
    $PKG -q list installed 2>/dev/null | awk '$NF ~ /^@/{print substr($NF,2)} $NF=="installed"{print "(not recorded)"}' | sort | uniq -c | sort -rn \
      | awk '{n=$1; $1=""; printf "|%s | %s |\n", $0, n}' || true
    echo

    echo "### Third-party / non-distro packages (migration attention)"
    echo
    echo "Packages with a vendor other than CentOS, RPMs installed by hand included. They will need re-provisioning or a vendor repo on the target OS:"
    echo
    echo '```'
    foreign_packages
    echo '```'
    echo

    echo "## Migration notes"
    echo
    echo "- **Recommended target:** RHEL 8/9, or AlmaLinux/Rocky Linux 8/9 (binary-compatible)."
    echo "- **In-place path:** ELevate (AlmaLinux) can convert CentOS ${EL} in place; rebuild-and-migrate is often safer for production."
    echo "- **Bridge option:** TuxCare ELS provides post-EOL security patches while migration is scheduled."
    echo "- Re-provision the third-party packages listed above via their vendor repos on the new OS."
    ! have docker || echo "- Containerized workloads present: migrate images/compose/stack definitions rather than in-place OS upgrade."
    echo
  } > "$out"

  ok "Report written: ${out}"
  echo "Collect across the fleet with, e.g.:  scp root@\$host:${out} ./plans/"
}

# Versions before 1.5 kept the original repo files, passwords included, among the evidence.
cmd_bundle(){ need_root; latest_evid; local o="${EVID}.tar.gz"; (umask 077; tar -czf "$o" --exclude='yum.repos.d.backup' -C "$(dirname "$EVID")" "$(basename "$EVID")"); ok "Bundled: ${o}"; echo "$o"; }

# ---- preflight risk assessment -------------------------------------------
declare -a RISK
preflight_risk(){
  RISK=()
  local a; a="$(uname -m)"
  case "$a" in i386|i586|i686) RISK+=("32-bit CentOS (${a}); modern EL is x86_64-only — rebuild differs") ;; esac
  local run newest
  run="$(uname -r)"
  newest="$(newest_kernel)"
  [[ -n "$newest" && "$newest" != "$run" ]] && RISK+=("running kernel ${run} is not the newest installed (${newest}) — a prior update was never rebooted")
  [[ -n "${CURRENT:-}" && "$CURRENT" != "$POINT" ]] && RISK+=("userland is ${CURRENT}, will roll forward to ${POINT} — large jump")
  local pkgs; pkgs="$(rpm -qa 2>/dev/null || true)"
  if grep -qiE '^(xorg-x11-server-Xorg|gdm|gnome-shell|libreoffice-core|plasma-workspace)' <<<"$pkgs"; then
    RISK+=("desktop packages (Xorg / GNOME / KDE / LibreOffice) present on a server")
  fi
  # last full yum update very old (> ~2 years)
  local lastupd
  lastupd="$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1 || true)"
  if [[ -n "$lastupd" ]]; then
    local age=$(( ( $(date +%s) - lastupd ) / 86400 ))
    [[ "$age" -gt 730 ]] && RISK+=("newest package is ${age} days old — system has been unpatched for years")
  fi
  return 0   # a false [[ ]] above must not end the script under set -e
}
preflight_gate(){ # honors FORCE
  if [[ ${#RISK[@]} -eq 0 ]]; then ok "Preflight: no elevated-risk signals."; return 0; fi
  warn "Preflight risk signals (${#RISK[@]}):"; printf '    - %s\n' "${RISK[@]}"
  if [[ ${#RISK[@]} -ge 2 ]]; then
    echo
    warn "This host looks like a REBUILD candidate, not a patch target."
    warn "Automated patching risks a half-updated/unbootable box; migrating to a fresh"
    warn "supported build is the sounder path."
    if [[ "${FORCE:-0}" == 1 ]]; then
      warn "--force is set — proceeding anyway. You own the risk (ensure snapshot + console access)."
    else
      warn "To override and patch anyway, re-run with --force."
      die "Stopped by preflight (high risk). Re-run with --force to override."
    fi
  fi
  return 0
}

# ---- main -----------------------------------------------------------------
main(){
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    diagnose)        cmd_diagnose ;;
    migrate-plan)    cmd_migrate_plan ;;
    patch)           cmd_patch "$@" ;;
    cleanup-kernels) cmd_cleanup_kernels ;;
    verify)          cmd_verify "$@" ;;
    bundle)          cmd_bundle ;;
    *) sed -n '/^# Commands:/,/^# WARNING/p' "$0" | sed '$d'; exit 1 ;;
  esac
}
# Run only when executed, so the tests can source the functions. BASH_SOURCE is
# empty when the script arrives on standard input (ssh host 'bash -s' < os-patch.sh).
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then main "$@"; fi
