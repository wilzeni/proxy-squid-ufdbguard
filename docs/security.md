# Security

## Service isolation

Run the web service as the dedicated web-admin account. Administrative helpers expose restricted operations through Unix domain sockets. Keep systemd filesystem restrictions and capability limits enabled. Do not replace the helpers with unrestricted shell execution or broad sudo permissions.

Application source files, the Python environment and administrative helper modules must not be writable by the web service account. Install executable administrative modules under root-owned directories.

## Administrative authentication

Generate unique administrative credentials for each installation with `proxy-manager/scripts/provision-auth.py`. Never deploy a default password or reuse another installation's session key.

The web service requires read access to authentication material, not write access. The intended installed permissions are:

| Resource | Ownership | Mode |
|---|---|---|
| /etc/proxy-manager | root:web-admin | 0750 |
| /etc/proxy-manager/admin.json | root:web-admin | 0640 |
| /etc/proxy-manager/session.key | root:web-admin | 0640 |
| /run/proxy-manager | root:web-admin | 0750 |
| Administrative sockets | root:web-admin | 0660 |

The session signing key consists of 64 lowercase hexadecimal characters generated from secure randomness. The credential generator produces a private bundle; installation of the bundle is a separate operation.

## HTTPS

Use a trusted certificate valid for the configured management hostname. Restrict management access to authorized networks. Do not expose FastAPI directly to clients. Do not disable Secure, HttpOnly, SameSite or request-origin protections to work around deployment issues.

## Filtering data and logs

Filtering data is installation-specific. Preserve required ownership and ACLs. Do not commit operational domain lists, compiled tables, user lookup caches or transaction files.

Proxy logs may contain usernames, client addresses and visited destinations. Restrict access and set retention according to operational and privacy requirements. Preserve ufdbGuard reload evidence required by administrative category verification. Do not truncate active logs manually.

## Secrets and backups

Never commit administrative passwords or hashes, signing keys, Kerberos keytabs or ticket caches, TLS private keys, production configuration backups, access logs or administrative transaction state. Keep recovery backups separately from the public repository.

Review both current repository contents and Git history before publication. A clean current tree does not establish that older commits contain no sensitive information.

## Validation status

These are intended deployment controls, not a claim of independent security certification. Verify ownership, access controls and service isolation during installation testing.

## Filtering integrity and failure policy

The example configuration denies lookups during fatal errors and database reloads. Squid does not bypass unavailable rewriting helpers. A filter failure may return an HTTP 200 block page or a failed HTTPS CONNECT; use response content and filter logs to distinguish a block from successful origin access. The default error/block page can involve the upstream block-page service.

The administrative consistency check supports local, unencrypted UFDB 2.2 tables with regular single-link source and binary files. It compares normalized compiler output, not raw file hashes of independently compiled tables, because headers contain changing metadata. It checks semantic compiled equivalence, not exact textual identity. The limits are 64 configured categories, 256 KiB per source, 2 MiB per binary and 16 MiB aggregate source/binary data. Verification uses an 8-second budget. Other table formats and larger installations need separate engineering and testing. It does not prevent privileged direct edits or guarantee atomicity against concurrent out-of-band changes.

Configured categories cannot be deleted through the panel in this release. Removing ACL selectors alone is insufficient. Category declarations are protected from panel editing. Use an administrator-managed change outside the panel to remove all references and the declaration, retaining at least one configured category; validate, apply and confirm the reload before deleting the now-unconfigured category. This restriction also applies to Example_Blocklist.
