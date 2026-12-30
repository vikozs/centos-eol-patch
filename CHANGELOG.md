# Changelog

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
