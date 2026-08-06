# centos-eol-patch

Remediate the recurring vulnerability-scanner finding **"the OS is End-of-Life and has received no security patches"** on EOL CentOS servers — safely, idempotently, and with audit evidence a reviewer can accept.

When CentOS reaches End-of-Life, the mirrors behind `mirrorlist.centos.org` are switched off and the content is archived on `vault.centos.org`. `yum`/`dnf` then fail with 404s, so the box stops receiving even the *last* patches that were published before EOL. This tool repoints the OS repositories to the vault, installs everything available up to EOL, and packages the proof.

> [!WARNING]
> **This does not make an EOL OS supported.** It installs every patch that existed up to EOL. Vulnerabilities disclosed *after* EOL cannot be fixed by patching — the finding is only *durably* closed by migrating to a supported OS (RHEL 8/9, AlmaLinux, Rocky), optionally bridged by paid extended support (TuxCare ELS). The tool includes a `migrate-plan` command to help scope that work.

## Supported systems

Auto-detected from `/etc/os-release` and `/etc/centos-release`:

| OS | Package mgr | Vault layout |
|---|---|---|
| CentOS Linux 7.x | `yum` | `os` / `updates` / `extras` |
| CentOS Linux 8.x | `dnf` | `BaseOS` / `AppStream` / `extras` / `PowerTools` |
| CentOS Stream 8 | `dnf` | `8-stream` tree |

Anything else (Stream 9/10 are still supported; Rocky/Alma ship vendor repos) is refused with a clear message.

## Commands

| Command | Effect | Changes the system? |
|---|---|---|
| `diagnose` | OS/version, repo health, pending updates, web listeners | No — safe for an SSH loop |
| `migrate-plan` | Per-host migration-assessment report (`/root/migrate-plan-<host>.md`) | No — read-only |
| `patch [--yes]` | Snapshot gate → repoint to vault → update → validate → interactive reboot prompt | Yes |
| `cleanup-kernels` | Remove old kernels (keep 2), with a dry-run preview | Yes (prompted) |
| `verify [URL]` | Post-reboot checks + optional functional test of a portal URL | No |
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
- **Third-party repos excluded from the update.** The transaction runs with `--disablerepo='*' --enablerepo=<OS repos>,epel`, so vendor repos (Nagios, Netdata, Symantec, …) can't cause GPG-key surprises mid-update. EPEL uses `skip_if_unavailable=true` so a temporarily unreachable mirror can't block OS patching.
- **Version auto-detection.** The vault path is built from the host's actual point release; nothing is hard-coded.
- **Evidence.** Every run writes a timestamped bundle under `/root/os-patch-evidence/` (before/after package lists, `check-update` with exit code, key component versions, listening-port diffs, Apache config diff, update log, `SUMMARY.txt`).

## Evidence for the ticket

The key line most scanners want — *"no outstanding security updates remain"* — is produced by the post-update check:

```
check-update-after.txt  ->  EXIT_CODE:0
```

`EXIT_CODE:0` on the OS repos means no further patches are available for that release. Attach `SUMMARY.txt` plus the `bundle` tarball. See [`docs/EOL-NOTES.md`](docs/EOL-NOTES.md) for wording you can paste into the ticket, and why patching alone cannot permanently close an EOL finding.

## Requirements

`bash`, `curl`, and the host's native `yum`/`dnf`. Internet (or proxy) access to `vault.centos.org` over HTTPS.

## License

MIT — see [`LICENSE`](LICENSE).

## Disclaimer

Provided as-is. Test on a non-production host first. You are responsible for taking snapshots and scheduling maintenance windows. Patching an EOL OS is a stopgap, not a substitute for migration.
