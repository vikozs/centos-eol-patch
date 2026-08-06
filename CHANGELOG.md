# Changelog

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
