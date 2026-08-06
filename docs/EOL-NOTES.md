# EOL notes & ticket wording

## Why patching alone cannot close an EOL finding

Installing the last available patches removes every vulnerability that had a fix **before** the OS reached End-of-Life. But the headline finding — *"the OS is EOL / unsupported"* — is a property of the OS itself, not of any single missing patch. After EOL the vendor issues no new fixes, so newly disclosed CVEs remain open regardless of how diligently you patch.

This is worth stating **openly** in the ticket. A reviewer who later finds that "fully patched" still leaves the box on a dead OS will reopen the finding. Framing it honestly up front — patched to EOL + a migration plan + interim risk acceptance — is the defensible position.

## EOL dates

| OS | End-of-Life |
|---|---|
| CentOS Linux 7 | 2024-06-30 |
| CentOS Linux 8 | 2021-12-31 |
| CentOS Stream 8 | 2024-05-31 |

## Suggested ticket comment (English)

> The OS on `<host>` (`<ip>`, `<os>`) has been updated with all patches available for this release. Because the distribution mirrors were retired at End-of-Life, the system was repointed to the vendor archive (vault.centos.org) and the last published patches were installed in a maintenance window with a prior snapshot.
>
> After the update and reboot: a check for available OS updates returns none; all services are running; a functional test of the hosted portal returns HTTP 200.
>
> Note: this OS release reached End-of-Life and receives no new vendor patches. All patches up to EOL are installed, but vulnerabilities disclosed after that date are not resolvable by patching. This finding is therefore not permanently closable by patching alone — the durable fix is migration to a supported OS (RHEL 8/9, AlmaLinux, or Rocky), optionally bridged by extended support (TuxCare ELS) until migration. We recommend treating migration as a separate, scheduled activity with formal risk acceptance in the interim.
>
> Detailed evidence attached.

## Migration paths

- **Rebuild + migrate (safest for production):** stand up a new supported host, move the application, cut over.
- **In-place conversion:** AlmaLinux **ELevate** can convert CentOS 7→8 or 8→9 in place. Snapshot first; test on a clone.
- **Bridge:** **TuxCare ELS** delivers post-EOL security patches, buying time for a planned migration without leaving the scanner finding wide open.

Use `os-patch.sh migrate-plan` on each host to scope the effort: it reports what the host serves, which packages came from third-party repos (and thus need re-provisioning on the new OS), and whether containerized workloads are present.
