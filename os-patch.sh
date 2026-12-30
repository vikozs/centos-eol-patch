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
#   ./os-patch.sh verify [URL] [--reset-failed]  # post-reboot validation (+ optional portal test)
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

# ---- constants ------------------------------------------------------------
REPO_FILE="/etc/yum.repos.d/CentOS-vault-remediation.repo"
EVID_ROOT="/root/os-patch-evidence"
KEEP_KERNELS=2
BOOT_DIR="/boot"

# ---- output helpers -------------------------------------------------------
c_blue="\033[1;34m"; c_grn="\033[1;32m"; c_red="\033[1;31m"; c_yel="\033[1;33m"; c_off="\033[0m"
info(){ echo -e "${c_blue}[*]${c_off} $*"; }
ok(){   echo -e "${c_grn}[OK]${c_off} $*"; }
warn(){ echo -e "${c_yel}[!]${c_off} $*"; }
die(){  echo -e "${c_red}[X]${c_off} $*" >&2; exit 1; }
confirm(){ local a; read -r -p "$(echo -e "${c_yel}[?]${c_off} $1 [y/N] ")" a; [[ "$a" =~ ^[yY] ]]; }
need_root(){ [[ "$(id -u)" -eq 0 ]] || die "Run as root."; }

# ---- OS detection ---------------------------------------------------------
# Sets: EL, PKG, GPGKEY, POINT, VAULT, OS_SECTIONS(), ENABLE_OS, VAULT_CHECK_URL
detect_os(){
  [[ -r /etc/os-release ]] || die "No /etc/os-release."
  # shellcheck disable=SC1091
  . /etc/os-release
  local rel="/etc/centos-release"; [[ -r "$rel" ]] || die "No $rel (is this CentOS?)."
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
      ENABLE_OS="base,updates,extras"
      ;;
    8)
      EL=8; PKG=dnf; GPGKEY="file:///etc/pki/rpm-gpg/RPM-GPG-KEY-centosofficial"
      CURRENT="$(sed -n 's/^CentOS \(Linux\|Stream\) release \([0-9][0-9.]*\).*/\2/p' "$rel")"
      if [[ "$is_stream" == 1 ]]; then
        POINT="8-stream"; VAULT="https://vault.centos.org/8-stream"
      else
        POINT="8.5.2111"                      # roll forward to the FINAL CentOS 8 release
        VAULT="https://vault.centos.org/${POINT}"
      fi
      VAULT_CHECK_URL="${VAULT}/BaseOS/x86_64/os/repodata/repomd.xml"
      ENABLE_OS="baseos,appstream,extras,powertools"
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
[base]
name=CentOS-${POINT} - Base (Vault)
baseurl=${VAULT}/os/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[updates]
name=CentOS-${POINT} - Updates (Vault)
baseurl=${VAULT}/updates/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[extras]
name=CentOS-${POINT} - Extras (Vault)
baseurl=${VAULT}/extras/\$basearch/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1
EOF
  else
    cat > "$REPO_FILE" <<EOF
[baseos]
name=CentOS-${POINT} - BaseOS (Vault)
baseurl=${VAULT}/BaseOS/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[appstream]
name=CentOS-${POINT} - AppStream (Vault)
baseurl=${VAULT}/AppStream/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[extras]
name=CentOS-${POINT} - Extras (Vault)
baseurl=${VAULT}/extras/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1

[powertools]
name=CentOS-${POINT} - PowerTools (Vault)
baseurl=${VAULT}/PowerTools/\$basearch/os/
gpgcheck=1
gpgkey=${GPGKEY}
enabled=1
EOF
  fi
  ok "Vault repo written: ${REPO_FILE} (EL${EL})"
}

# move aside stock CentOS repo files that still point at the dead mirrors,
# without touching our vault file, EPEL, or third-party repos.
disable_dead_stock_repos(){
  local d="/etc/yum.repos.d/disabled-stock"; mkdir -p "$d"
  shopt -s nullglob
  for f in /etc/yum.repos.d/CentOS-*.repo; do
    [[ "$f" == "$REPO_FILE" ]] && continue
    if grep -qE 'mirror(list)?\.centos\.org' "$f"; then
      mv -f "$f" "$d/"; info "  moved dead stock repo: $(basename "$f")"
    fi
  done
  shopt -u nullglob
}

# ENABLE_ALL = OS repos (+ epel if present on this host)
build_enable_list(){
  ENABLE_ALL="$ENABLE_OS"   # OS repos only by default
  if [[ "${WITH_EPEL:-0}" == 1 ]] && grep -rqiE '^\[epel\]' /etc/yum.repos.d/*.repo 2>/dev/null; then
    ENABLE_ALL="${ENABLE_ALL},epel"
  fi
}

# ---- evidence -------------------------------------------------------------
new_evid(){ EVID="${EVID_ROOT}/$(hostname -s)-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$EVID"; ln -sfn "$EVID" "${EVID_ROOT}/latest"; info "Evidence: ${EVID}"; }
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

reboot_needed(){
  local newest; newest="$(ls -1 /boot/vmlinuz-*.x86_64 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
  [[ -n "$newest" && "$newest" != "$(uname -r)" ]]
}

write_summary(){
  {
    echo "Remediation summary — $(hostname -f)"
    echo "Date:            $(date)"
    echo "OS:              ${PRETTY_NAME} (${POINT}, EL${EL})"
    echo "Kernel before:   $(cat "${EVID}/uname-before.txt" 2>/dev/null)"
    echo "Kernel (newest): $(ls -1 /boot/vmlinuz-*.x86_64 | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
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
cmd_diagnose(){
  need_root; detect_os
  echo "==================== DIAGNOSE: $(hostname -f) ===================="
  echo "OS:            ${PRETTY_NAME}  (point: ${POINT}, EL${EL}, pkg: ${PKG})"
  echo "Kernel:        $(uname -r)"
  echo "Installed kernels:"; rpm -q kernel | sed 's/^/  /'
  echo "Last package transactions:"; $PKG history list 2>/dev/null | awk 'NR>=3 && NR<=5{print "  "$0}' || true
  echo -n "Vault reachable: "; curl -sfL -o /dev/null "$VAULT_CHECK_URL" && echo "YES" || echo "NO (needs repoint/access)"
  echo "Repos reporting errors:"; $PKG repolist 2>&1 | grep -iE 'error|Could not|404|403|failed' | sed 's/^/  /' | head -10 || echo "  (none obvious)"
  echo "Web-facing listeners:"; ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' | grep -oE '"[a-z_-]+"' | sort -u | sed 's/^/  /' || echo "  (none on 80/443)"
  preflight_risk
  if [[ ${#RISK[@]} -eq 0 ]]; then echo "Risk: none elevated"
  else echo "Risk signals:"; printf '  - %s\n' "${RISK[@]}"; [[ ${#RISK[@]} -ge 2 ]] && echo "  => REBUILD candidate (patch would require --force)"; fi
  echo "==============================================================="
}

cmd_patch(){
  local auto_yes=0; WITH_EPEL=0; FORCE=0
  for a in "$@"; do
    case "$a" in
      --yes)       auto_yes=1 ;;
      --with-epel) WITH_EPEL=1 ;;
      --force)     FORCE=1 ;;
    esac
  done
  need_root; detect_os; new_evid

  echo; warn "Host: $(hostname -f)  |  OS: ${PRETTY_NAME} (EL${EL})"
  if [[ -n "${CURRENT:-}" && "$CURRENT" != "$POINT" ]]; then
    warn "Host is on ${CURRENT}; it will be rolled forward to ${POINT} (final CentOS ${EL})."
  fi
  preflight_risk; preflight_gate
  confirm "Has a VMware/vCenter snapshot of this server been taken?" \
    || die "Aborted. Take a snapshot first, then re-run."

  info "== PHASE 1: repo preparation =="
  check_vault
  local b="${EVID}/yum.repos.d.backup"; mkdir -p "$b"; cp -a /etc/yum.repos.d/*.repo "$b/" 2>/dev/null || true
  write_vault_repo
  disable_dead_stock_repos
  $PKG clean all >/dev/null
  info "Repolist after repoint:"; $PKG repolist 2>/dev/null | grep -iE 'base|updates|extras|appstream|powertools|Vault' | sed 's/^/  /' || true

  info "== PHASE 2: capture BEFORE state =="
  capture_state before; ok "Captured."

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
  [[ "$ec" == "0" ]] && ok "No outstanding OS updates (check-update EXIT 0). <- key ticket evidence." \
                     || warn "check-update EXIT ${ec}: review ${EVID}/check-update-after.txt"

  write_summary

  info "== PHASE 5: reboot =="
  reboot_needed && warn "A newer kernel is installed than running; reboot required to activate." \
               || info "Reboot not strictly required (newest kernel running) but advised after a large update."
  if confirm "Reboot now?"; then
    cp -f "${EVID}/ports-after.txt" "${EVID}/ports-before-reboot.txt" 2>/dev/null || true
    info "Rebooting. After boot run:  $0 verify [https://test-portal]"; systemctl reboot
  else
    warn "Reboot skipped. After a manual reboot run:  $0 verify [https://test-portal]"
  fi
}

cmd_verify(){
  local do_reset=0; local portal=""
  for a in "$@"; do
    case "$a" in
      --reset-failed) do_reset=1 ;;
      http*://*)      portal="$a" ;;
    esac
  done
  need_root; detect_os; latest_evid
  echo "==================== POST-REBOOT VERIFY: $(hostname -f) ===================="
  echo "Kernel:         $(uname -r)"
  echo "System state:   $(systemctl is-system-running 2>/dev/null || true)"

  # failed units: distinguish pre-existing (already failing before patch) from NEW
  local current baseline newf
  current="$(systemctl list-units --state=failed --no-legend --plain 2>/dev/null | awk '{print $1}' | sort -u)"
  baseline="$(sort -u "${EVID}/failed-before.txt" 2>/dev/null || true)"
  newf="$(comm -13 <(echo "$baseline") <(echo "$current") 2>/dev/null | grep -v '^$' || true)"

  if [[ -z "$current" ]]; then
    ok "No failed units."
  else
    echo "Failed units:"
    echo "$current" | sed 's/^/  /'
    if [[ -n "$baseline" ]]; then
      local pre; pre="$(comm -12 <(echo "$baseline") <(echo "$current") 2>/dev/null | grep -v '^$' || true)"
      [[ -n "$pre"  ]] && warn "  Pre-existing (already failed before patch): $(echo "$pre"  | paste -sd' ' -)"
      [[ -n "$newf" ]] && warn "  NEW since patch/reboot:                    $(echo "$newf" | paste -sd' ' -)"
    else
      warn "  (no pre-patch baseline captured; cannot tell new from pre-existing)"
    fi
    # offer to clear failed units that are DISABLED (won't start on next boot anyway)
    local u st
    for u in $current; do
      st="$(systemctl is-enabled "$u" 2>/dev/null || true)"
      if [[ "$st" == "disabled" || "$st" == "static" ]]; then
        if [[ "$do_reset" == 1 ]]; then
          if confirm "  Reset failed state of DISABLED unit '${u}'?"; then
            systemctl reset-failed "$u" && ok "  reset-failed ${u}"
          fi
        else
          info "  '${u}' is ${st}; clear its one-off failure with:  systemctl reset-failed ${u}   (or re-run: $0 verify --reset-failed)"
        fi
      else
        warn "  '${u}' is ${st} — a real service failure, investigate (not auto-clearable)."
      fi
    done
    # re-evaluate system state if we reset anything
    [[ "$do_reset" == 1 ]] && echo "System state:   $(systemctl is-system-running 2>/dev/null || true) (after reset)"
  fi

  echo -n "Web services:  "; systemctl is-active httpd php-fpm nginx 2>/dev/null | paste -sd' ' - || true; echo
  ss -tlnp 2>/dev/null | grep -E ':(80|443)\b' > "${EVID}/ports-after-reboot.txt" || true
  if [[ -f "${EVID}/ports-before-reboot.txt" ]]; then
    if diff -q <(grep -oE ':(80|443)\b' "${EVID}/ports-before-reboot.txt"|sort -u) \
               <(grep -oE ':(80|443)\b' "${EVID}/ports-after-reboot.txt" |sort -u) >/dev/null
    then echo "  Ports 80/443: listening as before reboot (OK)."
    else warn "  Ports 80/443 differ pre/post reboot — check."; fi
  fi
  if [[ -n "$portal" ]]; then
    echo "Functional test: ${portal}"; curl -kIs "$portal" | head -1 | sed 's/^/  /' || warn "  test failed"
    curl -kIs "$portal" | head -1 >> "${EVID}/SUMMARY.txt" 2>/dev/null || true
  fi
  echo "======================================================================"
  ok "Verification recorded. Evidence: ${EVID}  (bundle with: $0 bundle)"
}

cmd_cleanup_kernels(){
  need_root; detect_os
  if [[ "$EL" == 7 ]]; then
    command -v package-cleanup >/dev/null 2>&1 || { info "Installing yum-utils..."; build_enable_list; yum --disablerepo='*' --enablerepo="$ENABLE_ALL" -y install yum-utils >/dev/null; }
    info "Preview (nothing removed):"; package-cleanup --oldkernels --count="${KEEP_KERNELS}" --assumeno || true
    confirm "Remove old kernels (keep ${KEEP_KERNELS})?" && package-cleanup --oldkernels --count="${KEEP_KERNELS}" -y || { info "Skipped."; return 0; }
  else
    local old; old="$(dnf repoquery --installonly --latest-limit=-"${KEEP_KERNELS}" -q 2>/dev/null || true)"
    if [[ -z "$old" ]]; then ok "No surplus kernels to remove."; return 0; fi
    echo "Would remove:"; echo "$old" | sed 's/^/  /'
    confirm "Remove old kernels (keep ${KEEP_KERNELS})?" && dnf -y remove $old || { info "Skipped."; return 0; }
  fi
  ok "Remaining kernels:"; rpm -q kernel | sed 's/^/  /'
  command -v grubby >/dev/null 2>&1 && grubby --default-kernel | sed 's/^/  default: /'
}

cmd_migrate_plan(){
  need_root; detect_os
  local out="/root/migrate-plan-$(hostname -s).md"
  local h; h="$(hostname -f)"
  info "Building migration-assessment report -> ${out}"

  # helpers
  have(){ command -v "$1" >/dev/null 2>&1; }
  distro_repos="base updates extras baseos appstream powertools anaconda System commandline @commandline"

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
    echo "| OS | ${PRETTY_NAME} (point ${POINT}, EL${EL}) |"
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
    } 2>/dev/null
    have httpd || have nginx || echo "- (no web server detected)"
    echo

    if have httpd; then
      echo "### Apache virtual hosts"
      echo
      local vh; vh="$(httpd -S 2>/dev/null | grep -oE 'namevhost [^ ]+' | awk '{print $2}' | sort -u)"
      echo "Vhost count: $(echo "$vh" | grep -c . )"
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
    $PKG list installed 2>/dev/null | awk '/@/{print $NF}' | sort | uniq -c | sort -rn \
      | awk '{gsub(/^@/,"",$2); printf "| %s | %s |\n", $2, $1}'
    echo

    echo "### Third-party / non-distro packages (migration attention)"
    echo
    echo "These did NOT come from CentOS base/AppStream and will need re-provisioning or a vendor repo on the target OS:"
    echo
    echo '```'
    $PKG list installed 2>/dev/null | awk '/@/{print $NF}' | sed 's/^@//' \
      | grep -viE "^($(echo "$distro_repos" | tr ' ' '|'))$" | sort | uniq -c | sort -rn || true
    echo '```'
    echo

    echo "## Migration notes"
    echo
    echo "- **Recommended target:** RHEL ${EL}/9, or AlmaLinux/Rocky Linux $([[ "$EL" == 7 ]] && echo 8 || echo "${EL}/9") (binary-compatible)."
    echo "- **In-place path:** ELevate (AlmaLinux) can convert CentOS ${EL} in place; rebuild-and-migrate is often safer for production."
    echo "- **Bridge option:** TuxCare ELS provides post-EOL security patches while migration is scheduled."
    echo "- Re-provision the third-party packages listed above via their vendor repos on the new OS."
    have docker && echo "- Containerized workloads present — migrate images/compose/stack definitions rather than in-place OS upgrade."
    echo
  } > "$out"

  ok "Report written: ${out}"
  echo "Collect across the fleet with, e.g.:  scp root@\$host:${out} ./plans/"
}

cmd_bundle(){ need_root; latest_evid; local o="${EVID}.tar.gz"; tar -czf "$o" -C "$(dirname "$EVID")" "$(basename "$EVID")"; ok "Bundled: ${o}"; echo "$o"; }

# ---- preflight risk assessment -------------------------------------------
declare -a RISK
preflight_risk(){
  RISK=()
  local a; a="$(uname -m)"
  case "$a" in i386|i586|i686) RISK+=("32-bit CentOS (${a}); modern EL is x86_64-only — rebuild differs") ;; esac
  local run newest
  run="$(uname -r)"
  newest="$(ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | grep -v rescue | sort -V | tail -1 || true)"
  [[ -n "$newest" && "$newest" != "$run" ]] && RISK+=("running kernel ${run} is not the newest installed (${newest}) — a prior update was never rebooted")
  [[ -n "${CURRENT:-}" && "$CURRENT" != "$POINT" ]] && RISK+=("userland is ${CURRENT}, will roll forward to ${POINT} — large jump")
  if rpm -qa 2>/dev/null | grep -qiE '^(xorg-x11-server-Xorg|gdm|gnome-shell|libreoffice-core|plasma-workspace)'; then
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
    *) sed -n '2,52p' "$0"; exit 1 ;;
  esac
}
# Run only when executed, so the tests can source the functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
