# Debian Squid Proxy with ufdbGuard

A self-hosted web proxy and domain filtering solution for Debian, with an integrated web administration panel called Proxy Manager.

## Features

- Explicit HTTP and HTTPS forward proxy with Squid.
- Kerberos Negotiate authentication with Active Directory.
- Domain-based filtering with ufdbGuard.
- Web-based service monitoring and configuration management.
- Blacklist creation, editing and deletion of unconfigured categories.
- Source/compiled-table consistency checks and startup reload evidence.
- Fail-closed filtering defaults with a documented recovery procedure.
- Configuration validation and separate save/apply operations for service configuration.
- Local administrator authentication using Argon2id and revocable server-side sessions.
- Configuration rollback, HTTP hardening and structured administrative audit (v1.1.0 candidate).
- Privilege-separated administrative helpers communicating through Unix sockets.
- HTTPS management interface behind Nginx.
- Ansible fresh Debian 12 lab deployment candidate (see the validation scope below).

## Architecture

```mermaid
flowchart TD
    Clients --> Squid
    Squid --> Internet
    Squid --> ufdbGuard
    Squid --> AD[Active Directory / Kerberos]
    Administrator --> Nginx
    Nginx --> FastAPI
    FastAPI --> SA[Squid Admin Helper]
    FastAPI --> UA[ufdbGuard Admin Helper]
    SA --> Squid
    UA --> ufdbGuard
```

The web application runs under a dedicated unprivileged account. Administrative operations are delegated to restricted helpers. HTTPS forwarding through CONNECT does not imply TLS interception or inspection of encrypted URL paths.

## Reference environment

| Component | Reference version |
|---|---|
| Debian | 12 Bookworm |
| Squid | 5.7 |
| ufdbGuard | 1.35.8 |
| Python | 3.11 |
| Nginx | 1.22 |
| Samba / Winbind | 4.17 |
| Kerberos | 1.20 |

These are reference versions, not minimum supported versions. Individual fixes and a consolidated installation were tested on Debian 12 with IP-based client access. HTTPS login, dashboard, configuration save/apply, unconfigured-category management, logout and post-reboot filtering passed. The installation required a state-directory initialization correction, included here. Use maintained packages and review security updates before deployment.

## Repository structure

```text
ansible/                       Fresh Debian 12 lab deployment candidate
configs/                       Generic configuration examples
docs/                          Installation and architecture notes
examples/blacklists/            Single fictional category
proxy-manager/
  admin/                       Privileged administrative helpers
  backend/                     FastAPI application
  frontend/                    HTML, CSS and JavaScript
  nginx/                       Nginx template
  scripts/                     Deployment and credential generators
  systemd/                     Units, sockets and drop-in templates
  tmpfiles.d/                  Runtime and persistent state directories
  .env.example                 Example hostname setting
  requirements.txt             Python dependencies
CHANGELOG.md
LICENSE
README.md
```

## Documentation

- [Ansible deployment (Debian 12 lab candidate)](ansible/README.md)
- [Manual installation](docs/installation.md)
- [Proxy Manager installation](docs/proxy-manager.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Active Directory authentication](docs/authentication.md)
- [Architecture](docs/architecture.md)
- [Security](docs/security.md)
- [Configuration examples](configs/README.md)
- [Changelog](CHANGELOG.md)

## Customization

Each installation must supply its own DNS hostname, client network, Active Directory domain and Kerberos realm, TLS certificate and key, administrator credentials and filtering policies.

The repository includes one fictional category, `Example_Blocklist`, with `example.com` as its only entry. Compiled tables must be generated locally. Production credentials, filtering data, logs and backups are not distribution artifacts.

## Deployment status and roadmap

Version 1.0.0 is the initial generic distribution. The reference lab passed installation (with the state-directory correction), HTTPS functional checks and reboot. The manual deployment guide is not an unattended installer. Review and test locally before production use. For the v1.1.0 candidate, the pinned Ansible fresh installation, native filtering, controlled recovery, external HTTPS, authenticated API operations and browser checks passed in the isolated Debian 12 E2E lab. Repeat-run verification, reboot/persistence and dependency audit remain release gates; automatic recovery after restarting ufdbGuard remains a known limitation.

Configured categories, including `Example_Blocklist`, cannot be deleted through the panel. Removing an ACL selector alone does not remove the category declaration. Category declaration changes require an administrator-managed configuration change outside the panel; at least one category must remain for the current administrative validator. Do not delete configured files directly.

- Automated regression tests and security checks.
- Versioned delivery artifacts.
- Complete the remaining lab acceptance gates and release review.

The [Ansible deployment guide](ansible/README.md) documents the implemented single-VM, fresh-install lab candidate and its pinned application source, private inventory and TLS prerequisites. It is not an upgrade, production installer or full drift-remediation role. The manual installation remains available.

## License

See the repository LICENSE file. Third-party software and fonts remain subject to their respective licenses and distribution terms.
