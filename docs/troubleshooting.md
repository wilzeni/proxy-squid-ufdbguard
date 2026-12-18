# Troubleshooting

Start with read-only diagnostics and keep diagnostic outputs private. For production incidents, preserve logs and backups, assess service impact, and coordinate any disruptive recovery through the organization's maintenance process. Reproduce faults and perform destructive tests on a separate, disposable validation instance with a snapshot. Do not clear active logs, remove transaction journals, relax sandboxing or restart services blindly.

| Symptom | First checks |
|---|---|
| Squid returns 407 | Client proxy settings, Kerberos ticket, DNS, time, HTTP SPN and keytab access |
| Filter unavailable | ufdbGuard unit, local TCP 3977, config validation, compiler output and daemon logs |
| Panel returns 502 | FastAPI status, loopback 8088, Nginx configuration and application logs |
| Login fails | Hostname and TLS, protected auth files, username/password, cookies and service logs |
| Administrative action rejected | Origin/Host, session, socket ownership, helper service logs and policy validation |
| Category editing fails | Root directory mode, category ACL, regular source/table files, compiler and transaction state |
| After reboot sockets missing | tmpfiles definition, socket units and permissions |
| Bootstrap fails with missing state directory | Install the shipped proxy-manager tmpfiles definition and run `sudo systemd-tmpfiles --create /etc/tmpfiles.d/proxy-manager.conf` before starting bootstrap; verify `/var/lib/proxy-ufdb-admin` is root:web-admin 0700 |

Read-only initial checks:

```bash
systemctl is-active squid ufdbguard nginx proxy-manager
systemctl status proxy-squid-admin.socket proxy-ufdb-admin.socket --no-pager
sudo journalctl -u proxy-manager -u proxy-squid-admin -u proxy-ufdb-admin -n 80 --no-pager
sudo journalctl -u ufdbguard -n 50 --no-pager
sudo ss -lntp
sudo stat -c '%a %U:%G %n' /run/proxy-manager /run/proxy-manager/*.sock
sudo getfacl -p /var/ufdbguard/blacklists/Example_Blocklist
```

If an administrative operation reports a pending transaction, preserve the journal, the original and compiled category files, and service evidence. Investigate the transaction before attempting recovery; do not remove the state directory. Do not manually truncate ufdbGuard logs: the administrative verifier relies on reload evidence. Review log retention before deployment.

For domain integration, use `klist`, `net ads testjoin`, and `wbinfo -t` in appropriate authorized service contexts. Never share keys, full ticket caches, private certificates, credentials or unredacted logs.

When reporting a failure, report which checks failed, the reference component versions and sanitized error summaries. Do not describe a successful syntax check as a complete installation test.

## Recover browsing after a filter outage

During controlled outage testing, stopping ufdbGuard blocked HTTP and HTTPS. Restarting ufdbGuard and completing bootstrap did not immediately restore browsing, even though the daemon was listening. Restarting Squid restored HTTP and HTTPS access. Automatic helper reconnection is not guaranteed.

First confirm ufdbGuard is active, listening on TCP 3977 on loopback, and has successfully loaded the intended configuration:

```bash
systemctl is-active ufdbguard
sudo ss -lntp | grep ':3977'
sudo journalctl -u proxy-ufdb-bootstrap -n 20 --no-pager
sudo tail -n 80 /var/ufdbguard/logs/ufdbguardd.log
```

If browsing remains blocked after the filter is healthy, schedule a Squid restart (it interrupts active proxy connections): `sudo systemctl restart squid`. Confirm both allowed and denied HTTP/HTTPS destinations afterward. Do not disable fail-closed to recover availability.

## Configured category deletion

A disabled or rejected delete operation for `Example_Blocklist` or another declared category is intentional. The panel cannot remove category declarations, and the validator requires at least one category. Do not delete its files or weaken administrative policy to work around this restriction. Complete category lifecycle management is planned for a later release.

## Administrative timeouts and table names

If a save/apply/update times out, inspect the helper response, journal, daemon logs and current hashes before retrying. A client timeout does not cancel an operation already started, and queued work or lock waits can exceed nominal timeouts.

Local category names may be longer than 15 bytes (the panel accepts up to 64 ASCII characters under its naming rules). The compiler truncates the internal table tag to 15 bytes. Independent filtering of two categories with an identical 15-byte prefix was confirmed in the reference validation environment; other formats and versions were not tested.
