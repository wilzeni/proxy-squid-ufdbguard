# Debian Squid Proxy with ufdbGuard

A self-hosted corporate web proxy and domain-filtering solution for Debian, combining Squid, ufdbGuard, optional Active Directory authentication and an integrated web administration panel called Proxy Manager.

Developed for real-world infrastructure operations, the project is in active use in a corporate production environment. This public repository provides a configurable distribution of the solution, with deployment documentation, security controls and automated validation. Organization-specific policies, credentials and infrastructure details are intentionally excluded.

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
- Ansible automation for new Debian 12 deployments, with explicit target safeguards and a documented validation scope.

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
ansible/                       Automated fresh installation and deployment verification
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

- [Ansible deployment (Debian 12)](ansible/README.md)
- [Manual installation](docs/installation.md)
- [Proxy Manager installation](docs/proxy-manager.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Active Directory authentication](docs/authentication.md)
- [Architecture](docs/architecture.md)
- [Security](docs/security.md)
- [Configuration examples](configs/README.md)
- [Changelog](CHANGELOG.md)

## Customization

Each installation must supply its own DNS hostname, client network, TLS certificate and key, administrator credentials and filtering policies. Configure the Active Directory domain and Kerberos realm when directory-based authentication is required.

The repository includes one fictional category, `Example_Blocklist`, with `example.com` as its only entry. Compiled tables must be generated locally. Production credentials, filtering data, logs and backups are not distribution artifacts.

## Production deployment

The solution is designed for managed corporate networks. Use a reviewed release and follow the [manual installation guide](docs/installation.md) and, where required, the [Active Directory/Kerberos configuration guide](docs/authentication.md). Before a production rollout, review the filtering and authentication policies, restrict management access, provision trusted TLS certificates, audit dependencies, verify expected allow/deny behavior and document backups, monitoring and recovery. Validate changes on a separate system before applying them during an approved maintenance window.

The [Ansible deployment guide](ansible/README.md) describes automation for a clean Debian 12 instance, including a pinned application revision, private inventory, TLS prerequisites and repeat-run verification. Validation to date covers a single isolated VM using IP-based client access. It is not an in-place upgrade, domain-join automation or full drift-remediation role; do not run it on an existing production proxy.

## Release validation and roadmap

Corporate production use and public-release validation are distinct: the organization's deployed configuration is maintained separately from this generic distribution, and each release must be validated for its intended environment.

- **v1.0.0:** the initial public distribution passed clean Debian 12 installation (with the state-directory correction), HTTPS functional checks and reboot with IP-based client access.
- **v1.1.0 (release candidate):** fresh deployment, end-to-end functional checks, verification-only re-execution and reboot persistence passed in an isolated IP-based Debian 12 environment. The installed application Python dependencies passed the known-vulnerability audit. The native package audit found unresolved Debian security issues and no available fixes in the configured repositories at the time of review. A new production rollout requires a separate security decision; the candidate is not a claim of a vulnerability-free deployment. The updated Ansible preflight was also verified with fact injection disabled. See [release validation](docs/release-validation.md) for the evidence, remaining security review and scope.

Automated regression tests and security checks support the release process; they do not replace environment-specific acceptance testing.

Configured categories, including `Example_Blocklist`, cannot be deleted through the panel. Removing an ACL selector alone does not remove the category declaration. Category declaration changes require an administrator-managed configuration change outside the panel; at least one category must remain for the current administrative validator. Do not delete configured files directly.

Next milestones include completing the residual security review, publishing versioned delivery artifacts, and evaluating Debian 13 and domain-enabled deployment in a separate acceptance environment.

## License

See the repository LICENSE file. Third-party software and fonts remain subject to their respective licenses and distribution terms.
