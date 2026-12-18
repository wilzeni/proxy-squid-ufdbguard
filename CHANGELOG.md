# Changelog

Public releases are planned to follow Semantic Versioning.

## [Unreleased] - v1.1.0 candidate

### Added

- Ansible fresh-install automation for a single isolated Debian 12 VM, using a pinned reviewed application source, external inventory/TLS material and a verification-only repeat run.
- Installation documentation for the Ansible controller, deployment workflow, Windows private CA trust and acceptance boundaries.
- Clarified corporate production use of the solution, public-release validation scope and operational deployment guidance.

### Validation

- Initial E2E deployment, TLS, filtering, controlled recovery, authenticated administrative blacklist lifecycle and browser checks passed in the isolated IP-only acceptance environment. Repeat-run verification, reboot/persistence and dependency audit remain pending release gates; no production or AD/Kerberos installer validation is claimed.

## [1.0.0] - Initial release

### Added

- Generic Proxy Manager frontend and backend.
- Squid and ufdbGuard monitoring and configuration management.
- Administrative blacklist creation, editing and deletion.
- Separate privileged administrative helpers and Unix sockets.
- Local Argon2id credential and session-key provisioning.
- Configurable HTTPS hostname and request-origin validation.
- Nginx and systemd templates with dynamic ufdbGuard UID/GID rendering.
- Runtime directory configuration and a fictional filtering category.
- Architecture and security documentation.

### Security

- Secure, HttpOnly and SameSite session cookies.
- No default administrative password or shared signing key.
- Restricted filesystem permissions and administrative socket access.
- Authentication files stored outside the public source tree.

- Manual installation guide and ufdbGuard service/runtime templates.

### Fixed

- Establish initial category reload evidence through a systemd bootstrap and the administrative socket (BUG-001).
- Reject deletion of configured categories in the UI, HTTP API and helper (BUG-002).
- Reject Squid parser errors even when the parser exits successfully (BUG-003).
- Default to fail-closed on filter errors, unavailability and reload; document manual Squid recovery (BUG-004).
- Recompile and compare normalized local UFDB 2.2 tables before administrative apply and configured-category updates (BUG-005).
- Document 15-byte internal table-name truncation; two categories sharing a prefix were independently filtered in the reference validation environment (REV-001).
- Consolidate bootstrap installation, helper log directory, Nginx timeouts and filtering defaults in the manual deployment guide (REV-002).
- Create persistent administrative state with tmpfiles before the first bootstrap, independent of socket activation.

### Known limitations

- After restarting ufdbGuard, Squid helpers may require a Squid restart to restore browsing.
- Integrity validation targets locally compiled unencrypted UFDB 2.2 tables, not all commercial or other table formats.
- Socket and HTTP timeouts are not transaction deadlines. Do not automatically retry an ambiguous administrative response.
- Configured-category deletion (including the example category), declaration editing and removal of the last category are not supported through the panel.
- AD/Kerberos integration was not tested during final IP-only release acceptance. No independent security audit is claimed.

### Validation

- Debian 12 clean-VM deployment completed with the state-directory initialization correction. HTTPS login, dashboard, save/apply for both services, local category create/edit/delete, logout and post-reboot filtering passed. The final archive incorporates the exact tmpfiles correction used in that validation environment; it was not installed a second time from scratch.

## Planned

- Complete category lifecycle management.
- Single-level configuration rollback.
- Full Ansible drift remediation, upgrades and separately validated domain-enabled deployment.
