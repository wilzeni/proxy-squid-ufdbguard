# v1.1.0 release validation

## Scope and reference configuration

Acceptance was performed in an isolated Debian 12 Bookworm VM using IP-based client access and the reviewed application source pinned to `a0079aa42ccb784a774705d7c5c886d06acd4bd1`. The reference controller used ansible-core 2.22.1. These results concern the public distribution and test deployment, not the organization's separate production installation. No internal hostnames, addresses, credentials, private certificates or operational logs are included here.

## Acceptance record — 18 December 2026

| Check | Result |
|---|---|
| Fresh installation, services and TLS | Passed |
| Browser login/logout, navigation, metrics, configuration viewing and unconfigured blacklist lifecycle | Passed |
| Administrative API authentication and category lifecycle | Passed |
| Allowed and denied traffic, corroborated by ufdbGuard logs | Passed |
| Filter outage: fail-closed behavior and controlled recovery | Passed; automatic recovery after restarting ufdbGuard is not guaranteed |
| Verification-only re-execution | Passed: 15 ok, 0 changed, 0 unreachable, 0 failed, 69 skipped |
| Controlled reboot | Passed: new boot ID, six required services/sockets active, ufdbGuard startup bootstrap successful |
| Persistent files | Passed: SHA-256 comparison of ten files before/after reboot, including configuration, administrative credentials, TLS material, example category source/table and the completion marker |
| HTTPS after reboot | Passed: login endpoint returned HTTP 200 with hostname and issuing CA validation |
| Filtering after reboot | Passed: allowed CONNECT 200 and denied CONNECT 503, with PASS and BLOCK decisions in the filter log |
| Installed application Python dependency consistency and vulnerability audit | Passed: `pip check` and `pip-audit 2.10.1` (no known vulnerabilities reported) |
| Debian native package audit | Collection completed; unresolved findings require security disposition |
| Updated Ansible fact access | Passed: syntax check and verification-only re-execution with `ANSIBLE_INJECT_FACT_VARS=False` on ansible-core 2.22.1; 15 ok, 0 changed, 0 unreachable, 0 failed, 69 skipped |

Verification-only re-execution is intentionally not general convergence or an upgrade. It checks the pinned application revision without reinstalling or replacing mutable site configuration. The reboot confirms startup recovery, not automatic reconnection after every possible filter outage. The updated fact-access test exercised the revised assertions and repeat-run path without relying on injected top-level facts. It does not establish compatibility with an untested future Ansible version. The controller emitted a Cryptography DSA deprecation warning; no fact-injection deprecation or execution failure was reported.

## Native dependencies and residual security risk

The installed Debian 12 packages were current according to refreshed APT indexes and a simulated upgrade. The Debian Security Analyzer (`debsecan 0.4.20.1`, Bookworm, no whitelist exceptions) reported 1,942 package/vulnerability associations, including 1,095 distinct CVE identifiers and zero associations for which a fix was reported available in that suite at the time. Multiple binary packages from a common source package can be associated with one CVE, and not every reported association implies the vulnerable feature is used. This is not a clean native security audit.

In particular, the [Debian Squid tracker](https://security-tracker.debian.org/tracker/source-package/squid), [Nginx tracker](https://security-tracker.debian.org/tracker/source-package/nginx) and [OpenSSL tracker](https://security-tracker.debian.org/tracker/source-package/openssl) report outstanding issues. [CVE-2026-61642](https://security-tracker.debian.org/tracker/CVE-2026-61642) concerns HTTP request handling in Squid; [CVE-2026-141128](https://security-tracker.debian.org/tracker/CVE-2026-141128) concerns TLS processing in Nginx. Both merit review for the intended deployment. The observed configuration did not explicitly enable the investigated optional Squid directives or NTLM, or the investigated optional Nginx directives; this does not resolve defects in core proxy or TLS functionality.

Before approving a new production rollout, evaluate applicability, obtain available vendor/distribution fixes, verify network and management access restrictions, and document any authorized residual risk decisions. Do not disable fail-closed filtering, TLS verification or other protections to make acceptance pass. Review current advisories again at deployment time. The native package scanner does not cover ufdbGuard compiled from source comprehensively; review [upstream release information](https://www.urlfilterdb.com/products/releases.html) separately. The Python audit covers the installed application environment, not the entire operating system, controller toolchain or all possible dependency resolutions.

## Release disposition

Functional acceptance of the reference deployment is complete. A stable production deployment approval is not implied: native dependency findings require mitigation or a documented, authorized residual-risk decision before a stable production rollout can be approved. The current automation remains limited to one fresh isolated Debian 12 VM; domain integration, upgrades, production policy migration and fleet drift remediation are not validated. No independent security certification is claimed.

Review dependencies and current advisory status for the target environment before each deployment; validate a separately provisioned system before production cutover.
