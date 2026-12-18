# Administrative blacklist recovery

This is an administrator-only incident procedure for the transaction journal of the reviewed release. It is not an API, a web-panel action, an automatic retry mechanism or a restore-from-backup feature. Rehearse it on a dedicated acceptance instance before relying on it in production. For production incidents, coordinate the recovery with the responsible administrator and preserve the required backup and incident evidence. Do not execute privileged code directly from a user-writable repository.

The installed entrypoint is `/usr/local/sbin/proxy-ufdb-recover.py`, installed root-owned by the administrative Python file installation step. Use `/usr/bin/python3 -I -B` to isolate Python from user-controlled module paths and avoid writing bytecode. Keep the installed directory and all imported modules root-owned and not writable by unprivileged users. Do not grant this command to `web-admin` through sudoers.

## Before recovering

Preserve the incident evidence and a protected backup/snapshot of the state directory, configuration, affected blacklist and relevant logs. Never copy these to Git. Suspend new administrative requests and external changes to the configuration or blacklist tree; the common administrative flock serializes cooperating operations, not arbitrary filesystem writers. Determine the exact intended category and operation ID from the incident record. Do not simply retry the original write/delete request. Verify disk space, filesystem health and both service states. Escalate if either service is unavailable or if the evidence is incomplete, unexpected or corrupted. Do not bypass validation, delete `pending`, rename it manually, weaken permissions, or remove reserved temporary files by wildcard.

Inspect the journal using the installed command:

```bash
sudo /usr/bin/python3 -I -B /usr/local/sbin/proxy-ufdb-recover.py status
```

The command obtains the administrative lock and validates the journal without modifying its backup contents. `idle` means no blocking journal name is currently present; it is not proof of daemon health or of a particular previous operation. `pending-update` identifies a complete update journal; `pending-delete` identifies a complete deletion journal and its ID. `clearing` indicates an already committed update whose backup cleanup remains. Any failure means stop and preserve evidence. The status output contains metadata, not the domain list itself.

## Restore an interrupted update

Only for a complete `pending-update` journal, use the exact category reported by status after verifying the intended rollback. Example category only:

```bash
sudo /usr/bin/python3 -I -B /usr/local/sbin/proxy-ufdb-recover.py restore-update Example_Blocklist --confirm
```

The command validates the category, backup properties and directory ACLs under the common lock, restores the old pair, then verifies the result. For a configured category, it requires the service active and requests one reload using the existing configured-pair verifier, daemon log evidence and service health checks. For an unconfigured category, it requires evidence that the category is not referenced or loaded, revalidates that evidence and the local pair, and does not request reload. Only after these checks does it finalize the journal. A failure does not authorize a second automatic reload or journal deletion. Inspect status again; a later explicit recovery is an administrator decision. A partially created journal cannot be restored by this command.

## Resume committed cleanup

For `clearing`, do not restore the old pair. Resume only cleanup:

```bash
sudo /usr/bin/python3 -I -B /usr/local/sbin/proxy-ufdb-recover.py resume-clear --confirm
```

This command refuses any `pending` journal. If no blocking name remains, it retries synchronization of the state directory (useful after a final `fsync` error). It never requests a reload or discards an uncommitted update/deletion.

## Recover or reconcile a deletion

For `pending-delete`, use the exact operation ID from status. For an already archived operation with an uncertain result, use its recorded ID from the original incident. Example ID only:

```bash
sudo /usr/bin/python3 -I -B /usr/local/sbin/proxy-ufdb-recover.py recover-delete 0123456789abcdef0123456789abcdef --confirm
```

The recovery function acquires the common lock itself. If the original category is unchanged, it cancels the deletion; if the category was moved or removed, it may complete deletion and archive the backup. This action does not restore a deleted category. For an already archived backup, it reconciles only when the archive and current category state agree, and does not repeat the deletion. Conflicting archives, another pending transaction or update finalization, and unexpected or corrupt evidence are rejected. No reload is executed.

## After a successful result

Run status again, verify the expected source/table hashes and permissions, check the actual daemon evidence, verify Squid and ufdbGuard health and test expected allow/block behavior from an authorized verification client. Retain deletion archives and incident evidence according to the site's protected backup policy. Do not assume a successful CLI exit proves filtering behavior. Resume administrative changes only after verification.

## Scope and failure limits

The CLI is designed for a running, observable daemon and cooperating administrative processes. Recovery with an inactive daemon, missing startup evidence after a reboot, a partially created or corrupt journal, or a hostile concurrent writer requires a separate controlled maintenance procedure. Do not manually start/reload an uncertain database just to make the command pass. The bootstrap deliberately refuses pending state; an offline recovery path is not provided by this command. A process interruption or injected `fsync` error is not proof of resistance to physical power loss. Real daemon recovery and startup failure scenarios must be included in release homologation.
