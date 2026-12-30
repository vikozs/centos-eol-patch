# centos-eol-patch

Remediate the recurring vulnerability-scanner finding **"the OS is End-of-Life and has received no security patches"** on EOL CentOS servers — safely, idempotently, and with audit evidence a reviewer can accept.

When CentOS reaches End-of-Life, the mirrors behind `mirrorlist.centos.org` are switched off and the content is archived on `vault.centos.org`. `yum`/`dnf` then fail with 404s, so the box stops receiving even the *last* patches that were published before EOL. This tool repoints the OS repositories to the vault, installs everything available up to EOL, and packages the proof.

> [!WARNING]
> **This does not make an EOL OS supported.** It installs every patch that existed up to EOL. Vulnerabilities disclosed *after* EOL cannot be fixed by patching — the finding is only *durably* closed by migrating to a supported OS (RHEL 8/9, AlmaLinux, Rocky), optionally bridged by paid extended support (TuxCare ELS). The tool includes a `migrate-plan` command to help scope that work.

## Supported systems

Auto-detected from `/etc/os-release` and `/etc/centos-release`:

| OS | Package mgr | Vault target | Rolls forward to |
|---|---|---|---|
| CentOS Linux 7.x | `yum` | `os` / `updates` / `extras` | **7.9.2009** (final) |
| CentOS Linux 8.x | `dnf` | `BaseOS` / `AppStream` / `extras` / `PowerTools` | **8.5.2111** (final) |
| CentOS Stream 8 | `dnf` | `8-stream` tree | 8-stream |

Anything else (Stream 9/10 are still supported; Rocky/Alma ship vendor repos) is refused with a clear message.

**Patching rolls the host forward to the final point release.** A box on, say, 7.2.1511 is repointed to `7.9.2009` — that *is* the supported "install all updates" path (CentOS 7 point releases are cumulative), and it's required for current EPEL packages to resolve their dependencies. The tool warns when a host is behind and will be rolled forward.

## Commands

| Command | Effect | Changes the system? |
|---|---|---|
| `diagnose` | OS/version, repo health, pending updates, web listeners | No, apart from the package manager cache |
| `migrate-plan` | Per-host migration-assessment report (`/root/migrate-plan-<host>.md`) | No — read-only |
| `patch [--yes] [--with-epel] [--force]` | Snapshot gate → repoint to vault → update → validate → interactive reboot prompt. Default is **OS repos only**; `--with-epel` also updates EPEL | Yes |
| `cleanup-kernels` | Remove old kernels (keep 2), with a dry-run preview | Yes (prompted) |
| `verify [URL] [--insecure] [--reset-failed]` | Post-reboot checks + optional functional test, saved with the evidence. Exit 1 when something is wrong. Flags failed units, splitting **new since patch** from **pre-existing**; `--reset-failed` clears one-off failures of *disabled* units | No (unless `--reset-failed`) |
| `bundle` | `tar.gz` the evidence directory for attaching to the ticket | No |

## Quick start (single host)

```bash
scp os-patch.sh root@server:
ssh -t root@server './os-patch.sh diagnose'     # look before you leap
ssh -t root@server './os-patch.sh patch'        # interactive: snapshot gate + reboot prompt
# after it reboots:
ssh root@server './os-patch.sh verify https://the-portal.example'
```

## Fleet workflow

```bash
# 1) Triage — which hosts are behind / have broken repos (safe, read-only)
for h in host1 host2 host3; do ssh root@$h 'bash -s' < os-patch.sh diagnose; done

# 2) Assess migration effort (safe, read-only); collect the reports
mkdir -p plans
for h in host1 host2 host3; do
  ssh root@$h 'bash -s' < os-patch.sh migrate-plan
  scp root@$h:/root/migrate-plan-*.md ./plans/
done

# 3) Patch each host individually (snapshot gate + reboot are per-host, interactive)
for h in host1 host2 host3; do
  scp os-patch.sh root@$h: && ssh -t root@$h './os-patch.sh patch'
done

# 4) Verify after reboot
for h in host1 host2 host3; do ssh root@$h './os-patch.sh verify'; done
```

Ansible is deliberately **not** used: the snapshot gate and reboot are per-host and interactive, and you generally want to watch production DMZ boxes as they update.

## Safety model

- **Snapshot gate.** `patch` refuses to proceed until you confirm a VMware/vCenter snapshot exists. (The script cannot take a snapshot from inside the guest — do it from vCenter first.)
- **Idempotent.** Re-running is safe. The vault repo is rewritten cleanly each run, and stock `CentOS-*.repo` files are moved aside *only* if they point at the dead mirrors (custom repos are untouched). The `centos-release` update tends to restore `CentOS-Base.repo`; the tool moves it aside again after the transaction.
- **Update scope is OS-only by default.** The transaction runs with `--disablerepo='*' --enablerepo=<OS repos>`, so third-party repos (Nagios, Netdata, Symantec, …) — and EPEL — cannot cause GPG-key surprises or dependency breakage mid-update. On a very old box, a rolling EPEL can pull packages that need a newer base than the host has *yet* rolled to; keeping EPEL out avoids that. Add `--with-epel` to include EPEL (it then uses `skip_if_unavailable=true`); the clean approach on an old host is OS-only first, reboot, then EPEL.
- **Version auto-detection.** The major version and Stream are detected on the host. The target is always the final release from the table above.
- **Own repo ids.** The vault repositories are called `vault-base`, `vault-updates` and so on, so no other repo file can take their place in the final check.
- **Evidence.** Every run writes a timestamped bundle under `/root/os-patch-evidence/` (before/after package lists, `check-update` with exit code, key component versions, listening ports, unresolved Apache host names, update log, `verify.txt`, `SUMMARY.txt`). Passwords in repo files are masked. The original files are in `/root/os-patch-backup/`.

## Evidence for the ticket

The key line most scanners want — *"no outstanding security updates remain"* — is produced by the post-update check:

```
check-update-after.txt  ->  EXIT_CODE:0
```

`EXIT_CODE:0` on the OS repos means no further patches are available for that release. Attach `SUMMARY.txt` plus the `bundle` tarball. See [`docs/EOL-NOTES.md`](docs/EOL-NOTES.md) for wording you can paste into the ticket, and why patching alone cannot permanently close an EOL finding.

## Requirements

`bash`, `curl`, and the host's native `yum`/`dnf`. Internet (or proxy) access to `vault.centos.org` over HTTPS.

## Related

For EOL **Debian / Ubuntu** hosts, see the sibling repo **debian-eol-patch** — same model and commands, adapted for APT and for hosts still on sysvinit.

## License

MIT — see [`LICENSE`](LICENSE).

## Disclaimer

Provided as-is. Test on a non-production host first. You are responsible for taking snapshots and scheduling maintenance windows. Patching an EOL OS is a stopgap, not a substitute for migration.
