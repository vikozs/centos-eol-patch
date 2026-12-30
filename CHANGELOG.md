# Changelog

## v1.5
- **Fix:** the fleet commands from the README (`ssh host 'bash -s' < os-patch.sh diagnose`)
  ended with "unbound variable" in v1.4.
- **The vault repositories have their own ids** (`vault-base`, `vault-updates`, ...). Another
  repo file with the id `base` can no longer stand in for the vault in the final check.
- **A failed `check-update` is reported as unknown**, apart from pending updates. `patch`
  also warns when `/etc/centos-release` is not the final release afterwards.
- **Evidence holds no passwords from repo files.** Originals go to `/root/os-patch-backup/`,
  the evidence gets a masked copy. `bundle` leaves out the originals that earlier versions
  kept there. If the backup fails, nothing is changed.
- **`verify` ends with exit 1 when something is wrong:** a new failed unit, a web port that
  was open before the patch and is not now, a pending reboot, or a portal that does not
  answer with HTTP 2xx or 3xx. The whole output is kept in `verify.txt`.
- **The portal test checks the TLS certificate.** Use `--insecure` for an internal one.
- `verify` compares web ports with the state before the patch, also after a manual reboot.
  A host without failed units before the patch is a valid baseline.
- `--reset-failed` offers disabled units only. A failed static unit is a real failure.
- The newest kernel is found by RPM's rules: `1160.119.1.el7` is newer than `1160.el7`.
- `migrate-plan` names the packages CentOS did not build, by vendor, RPMs installed by hand
  included. It lists virtual hosts that are alone on their address, and no longer stops
  without a host name or virtual hosts.
- `diagnose` shows the number of pending updates. Reports show the running release next to
  the final one, and Stream 8 is no longer called behind.
- `cleanup-kernels` reports a failed query or removal as an error, not as "Skipped".
- A repo file is moved aside only for an active line with a dead mirror, not for a comment.
- Unknown options are errors. Output is parsed in the C locale.

## v1.4
- **Fix:** `patch` and `diagnose` stopped without a message on hosts with a package
  installed in the last two years, which includes every second run, and on hosts
  without a kernel in `/boot`.
- The rescue kernel no longer counts as the newest installed kernel.
- Added tests and CI.

## v1.3
- **Preflight risk assessment.** `patch` now scores the host (32-bit arch, running
  kernel older than newest installed, userland far behind the final release, desktop
  packages on a server, years since last update). Two or more signals mark it a REBUILD
  candidate and stop with an explanation; re-run with `--force` to override. `diagnose`
  shows the same assessment for fleet triage.

## v1.2
- **Failed-unit baseline.** `patch` now records `systemctl --failed` before updating.
  `verify` diffs against it and separates units that are **new since the patch/reboot**
  from ones that were **already failing beforehand** — so a pre-existing failure isn't
  mistaken for patch damage.
- **`verify --reset-failed`.** Clears the one-off failed state of *disabled* units
  (e.g. an `sssd.service` that a package scriptlet started once during the update on a
  host where it was installed-but-never-configured). Enabled units that failed are
  reported as real problems and never auto-cleared.

## v1.1
- **Roll forward to the final point release.** EL7 hosts now target `7.9.2009`
  and EL8 hosts `8.5.2111`, regardless of the currently-installed point release.
  Patching an old box (e.g. 7.2.1511) means updating to the last CentOS release —
  the supported "install all updates" path — not patching within the old release.
  `patch` warns when a host will be rolled forward.
- **EPEL is now opt-in** via `--with-epel`. Default `patch` updates OS repos only.
  This prevents a rolling EPEL from blocking OS patching on old hosts (current EPEL
  packages can require a newer base than the host has yet rolled to). Recommended
  flow on old boxes: OS-only first, reboot, then `--with-epel`.

## v1.0
- Initial release: vault repoint (EL7/EL8/Stream 8), idempotent prep, snapshot gate,
  OS+EPEL update, kernel cleanup, post-reboot verify, evidence bundle, migrate-plan.
