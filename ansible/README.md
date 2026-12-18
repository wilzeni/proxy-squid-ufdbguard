# Ansible deployment

The Ansible playbook automates the fresh installation of Squid, ufdbGuard, Nginx and Proxy Manager on Debian 12. It is intended to make deployment reproducible while preserving explicit safeguards against changes to protected systems.

**Current deployment scope:** the proxy solution is used in corporate production, but validation of this version of the automation has been limited to a single fresh, isolated Debian 12 VM with IP-based access. Use a disposable target for acceptance testing. The playbook is not a production migration, domain-join installer or general-purpose configuration-management role. The [manual installation guide](../docs/installation.md) and [Active Directory authentication guide](../docs/authentication.md) cover the separately reviewed deployment procedures.

The application source is intentionally pinned to the reviewed Git commit `a0079aa42ccb784a774705d7c5c886d06acd4bd1` in `site.yml`. Do not substitute the current branch's source archive or relabel a different archive to satisfy the revision check.

## What the playbook does

| Phase | Action |
|---|---|
| Preflight | Requires one explicitly approved Debian 12 systemd VM; rejects the controller hostname and privately listed protected hosts, checks hostname, one IPv4 /32 test client, controller input files, archive metadata, target paths and service accounts. |
| Native services | Installs dependencies without package daemon autostart; downloads ufdbGuard 1.35.8 with a pinned SHA-256, builds as an unprivileged account, installs the reviewed service and configuration, compiles a fictional blacklist and starts Squid. |
| Proxy Manager | Installs root-owned application files and privileged helpers, creates a Python virtual environment, installs dependencies, provisions a unique local administrator, renders systemd and Nginx templates and initializes state and sockets. |
| HTTPS | Installs externally supplied TLS certificate, key and CA, validates the Nginx configuration, and verifies the login endpoint against the supplied CA and hostname. |
| Completion | Checks six services/sockets and four TCP listeners, removes the temporary credential bundle and records the completed source revision. |

It uses Ansible built-in modules plus native system commands. The IP-based acceptance configuration removes Kerberos authentication from the Squid example and allows the specified IPv4 workstation (/32) and the existing localhost rule. It does not join Active Directory, issue certificates, configure DNS/firewalls or migrate an existing installation. HTTPS here protects the management interface; it does not enable TLS interception of proxied traffic.

## 1. Prerequisites

- **Controller:** Linux with Git, OpenSSH, a compatible Python interpreter and ansible-core. The reference E2E controller used Python 3.13.18 and ansible-core 2.22.1.
- **Target:** dedicated, disposable Debian 12 VM with Python 3 at `/usr/bin/python3`, systemd, SSH and working sudo. Take a clean snapshot, verify its SSH host key and ensure no existing proxy, Nginx, ufdbGuard or related state is installed.
- **Network:** working DNS, synchronized time and outbound access to Debian package mirrors, PyPI and the upstream ufdbGuard source site. On the isolated validation network, restrict inbound SSH and HTTPS to authorized administrators and TCP 3128 to the single authorized workstation. Keep internal listeners (TCP 3977 and 8088) on loopback; do not expose them externally. The playbook does not implement firewall rules.
- **TLS:** obtain the management server certificate including any required intermediate chain, its matching private key usable by Nginx, and the trusted public issuing root CA certificate. The certificate must include the management FQDN in its SAN. Use an already trusted enterprise/public CA or an approved private CA. Never use another installation's private keys.

For a new controller, install a trusted Python 3.13 interpreter first if unavailable, then create an isolated environment. The following is the reference controller version, not a claim of compatibility with every other version:

```sh
python3.13 -m venv "$HOME/.venvs/proxy-ansible"
. "$HOME/.venvs/proxy-ansible/bin/activate"
python -m pip install 'ansible-core==2.22.1'
ansible-playbook --version
```

The controller's transitive dependencies and the application's runtime dependencies are not fully locked. Review and audit the resolved environment locally before deployment.

## 2. Obtain the source and create the deployment archive

From an administrator-owned working directory on the controller, clone the repository's default branch containing the current deployment automation:

```sh
git clone https://github.com/wilzeni/proxy-squid-ufdbguard.git
cd proxy-squid-ufdbguard
```

If the repository is already cloned, work from its root and review the checked-out files first. Create the archive of the **exact pinned application commit**, outside the Git checkout:

```sh
git cat-file -e 'a0079aa42ccb784a774705d7c5c886d06acd4bd1^{commit}'
(
  umask 077
  test ! -e ../proxy-deploy-source.tar &&
    git archive --format=tar --output=../proxy-deploy-source.tar \
      a0079aa42ccb784a774705d7c5c886d06acd4bd1 \
      configs proxy-manager examples
)
git get-tar-commit-id < ../proxy-deploy-source.tar
```

The last command must show the pinned commit exactly. If an archive already exists, stop and verify its provenance and contents rather than overwriting it. By default `site.yml` expects this archive beside the checkout (one directory above the repository root); an administrator may explicitly set `proxy_source_archive` to another absolute controller path in the private inventory.

Only the three reviewed source trees are archived; no working-tree changes, Git history, tests or local private material are included. The playbook checks the archive's commit metadata and permissible member paths/types, **not an independent cryptographic signature or per-file Git object hashes**. Generate it yourself from a trusted, reviewed checkout; do not accept a relabeled third-party archive.

The ufdbGuard 1.35.8 upstream source archive is downloaded separately with TLS verification and pinned SHA-256 `9a4227ed5b3336130e793232da00765a64fc22207ff8ad43a82ae1918e903e18`. Do not bypass checksum failures. The upstream source, binaries and commercial databases are not redistributed.

## 3. Configure the private inventory

Copy the example to a directory outside Git. Do not overwrite an existing inventory.

```sh
PRIVATE="$HOME/proxy-deploy-private"
install -d -m 0700 "$PRIVATE"
test ! -e "$PRIVATE/proxy-lab.inventory.yml" &&
  install -m 0600 ansible/inventory.example.yml "$PRIVATE/proxy-lab.inventory.yml"
```

Edit that copy locally:

| Variable | Meaning |
|---|---|
| `ansible_host` | The new test VM's IP address. |
| `ansible_user` | SSH account on the test VM with authorized sudo access. |
| `proxy_expected_hostname` | The actual short hostname reported by the test VM. |
| `proxy_confirm_fresh_lab` | Set to `true` only after confirming target identity, isolation and clean snapshot. |
| `proxy_protected_hostnames` | Required nonempty YAML list of actual short hostnames to protect, including the controller, production proxies and any other excluded servers. Case-insensitive exact matching; no domains, wildcards or whitespace. Populate only in the private inventory. |
| `proxy_hostname` | The management FQDN covered by the TLS certificate. |
| `proxy_client_cidr` | Exactly one authorized IPv4 workstation in /32 notation. |
| `proxy_tls_cert` | Absolute controller path to the server certificate/chain. |
| `proxy_tls_key` | Absolute controller path to the matching private key. |
| `proxy_tls_ca` | Absolute controller path to the trusted public CA certificate. |
| `proxy_admin_username` | Local Proxy Manager administrator login (not the SSH account). |

The public example deliberately leaves `proxy_protected_hostnames: []` so it cannot authorize a deployment without operator configuration. The preflight rejects missing, empty or invalid lists, targets matching a protected hostname regardless of case, and a target whose short hostname matches the controller even if the controller is omitted from the list. Use short hostnames from the relevant machines. This guard is an additional safeguard, not a replacement for target identity verification, network isolation or the explicit fresh-VM approval.

All controller input files must be nonempty regular files; do not use symlinks. Keep TLS private keys in a protected directory with restrictive permissions (0600 for private key files), outside the repository. Do not commit real inventories, passwords, keytabs, certificate keys, CA private keys, generated credentials, operational filtering data or backups.

The playbook prompts privately and asks for confirmation of a unique 16–256-character local administrator password. The password is passed to the existing credential provisioner via standard input with logging suppressed. Do not pass plaintext passwords via CLI extra variables or place them in a public inventory.

## 4. Validate and deploy

From the repository root with the controller virtual environment active:

```sh
INVENTORY="$HOME/proxy-deploy-private/proxy-lab.inventory.yml"

ansible-inventory -i "$INVENTORY" --graph
ansible-playbook -i "$INVENTORY" ansible/site.yml --syntax-check
ansible-playbook -i "$INVENTORY" ansible/site.yml --tags preflight --ask-become-pass
```

Preflight performs input and target checks without installing the stack. Keep SSH host-key checking enabled and verify the identity of the host before accepting its key. The password prompt may also appear on preflight or repeated verification runs; those runs do not replace credentials. Inspect the preflight output before proceeding; a failed check is a stop condition, not a reason to disable the safeguard.

After confirming the clean snapshot, firewall policy and target identity, run the full playbook:

```sh
ansible-playbook -i "$INVENTORY" ansible/site.yml --ask-become-pass
```

Use `--ask-become-pass` when sudo requires a password. A fresh run installs and starts the services; do not use this procedure on an existing production proxy. Review the recap and verify that failures and unreachable hosts are both zero.

## 5. Access and validate the management interface

Configure DNS to resolve the management FQDN to the new validation instance. On an isolated test workstation only, an authorized temporary hosts-file entry is an alternative to changing corporate DNS. Use the configured hostname rather than its IP unless that IP is covered by the certificate.

On Windows, if the approved private root CA is not already trusted, transfer only its public certificate over a trusted channel, compare its SHA-256 hash to the original, and follow [the private CA trust procedure in the Proxy Manager guide](../docs/proxy-manager.md). It includes import into the current user's Trusted Root Certification Authorities store and removal of temporary trust after testing. Never bypass browser certificate or HSTS warnings. A certificate chain already trusted by the workstation normally needs no additional root import.

Open `https://<management-fqdn>` in the browser. Verify login, logout, dashboard, Squid/ufdbGuard views and the unconfigured blacklist lifecycle using fictional data. Validate that unauthorized access is denied and that configuration save, apply and rollback behave as documented. Test the proxy from the authorized workstation and verify allowed and blocked requests with filter logs; a failed CONNECT alone is not proof that a filtering policy was applied. Also verify denied access from an unauthorized client.

## 6. Repeatability, recovery and cleanup

If a first install fails, stop, preserve the diagnostic output and restore the clean VM snapshot before retrying. The playbook refuses an existing or incomplete installation instead of overwriting it. It writes `/var/lib/proxy-deploy/complete` only after basic service/socket/listener and HTTPS checks succeed. The marker is root-owned with mode 0600 and records the source revision.

Repeat the full command on the same completed revision to run health checks without reinstalling or overwriting mutable configuration, credentials, filtering or journal state. This is **verification-only re-execution**, not general Ansible convergence, drift remediation, update or upgrade support. Do not delete the marker to force a reinstall. The marker and authority confirmation are not substitutes for an isolated environment and a VM snapshot.

Before approving the automation for a production rollout, audit resolved dependencies, verify actual permissions and listener restrictions, reboot and verify service persistence and filtering, and exercise failure/recovery in a disposable snapshot. The known ufdbGuard restart limitation may require a controlled Squid restart; see [troubleshooting](../docs/troubleshooting.md). Do not add unrestricted privileges or disable fail-closed filtering to make recovery pass.

## 7. Validation status and scope

The pinned application source and playbook were exercised in an isolated Debian 12 end-to-end acceptance environment. Fresh deployment, external HTTPS, authenticated API blacklist lifecycle, fail-closed filtering, controlled proxy recovery and browser functional checks were exercised successfully. Automatic recovery after restarting ufdbGuard was not consistently successful.

The reference deployment passed verification-only re-execution with `changed=0`, a controlled reboot, checksums for ten persistent files, HTTPS verification and expected filtering behavior. The deployed Python package audit found no known vulnerabilities. Native Debian package findings remain open. The updated preflight passed syntax validation and a verification-only repeat run with `ANSIBLE_INJECT_FACT_VARS=False` on ansible-core 2.22.1; future versions still require compatibility testing. See [release validation](../docs/release-validation.md) before considering a production rollout.

AD/Kerberos installation, in-place upgrades, multiple targets, production policy migration, certificate issuance and full drift remediation are outside this playbook's validated scope. The manual installation and authentication guides remain available for those separately reviewed procedures.
