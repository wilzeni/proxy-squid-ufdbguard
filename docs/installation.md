# Manual installation (Debian 12)

This guide describes the manual installation of a new Debian 12 corporate proxy server. Provision and validate the new instance separately before making it available to production clients. Use a dedicated VM and a clean snapshot; do not run fresh-install commands on an existing production proxy. Review each command and stop on errors.

**Reference validation:** the consolidated public distribution passed installation, HTTPS functional checks and reboot on Debian 12 with IP-only client access, after the state-directory initialization correction included in this release. AD/Kerberos was not included in that final acceptance run; follow the [authentication guide](authentication.md) and validate directory integration for your environment. A separately documented [Ansible deployment](../ansible/README.md) is available for fresh Debian 12 acceptance instances.

## 1. Prerequisites

Use Debian 12, a static address or DHCP reservation, working DNS, synchronized time, an administrator with sudo and outbound access to the package and source repositories. Permit SSH from the administration network, TCP 3128 only from intended clients, and TCP 443 (optionally 80 for redirect) only from authorized administrators. Keep TCP 3977 and 8088 on loopback.

The reference versions are Squid 5.7, ufdbGuard 1.35.8, Python 3.11 and Nginx 1.22. Use maintained Debian updates. Other component versions, especially different ufdbGuard compiler output, need separate validation.

```bash
sudo apt update
sudo apt install squid squidclient nginx python3 python3-venv acl git curl \
  ca-certificates openssl build-essential zlib1g-dev libbz2-dev bzip2 \
  libssl-dev netcat-openbsd wget logrotate
```

On the new, dedicated instance only, stop Squid and Nginx until their reviewed configurations are ready:

```bash
sudo systemctl stop squid nginx
```

Clone the public repository to a user-owned working directory (after the release is available). Run subsequent commands from its root unless indicated otherwise.

```bash
git clone https://github.com/wilzeni/proxy-squid-ufdbguard.git
cd proxy-squid-ufdbguard
REPO="$PWD"
```

## 2. Build ufdbGuard

Download version 1.35.8 from the upstream distribution site. Verify the source archive against trusted upstream release information before extracting it. The repository does not redistribute the upstream binary, source archive or commercial databases.

```bash
BUILD=$(mktemp -d)
cd "$BUILD"
wget https://www.urlfilterdb.com/files/downloads/ufdbGuard-1.35.8.tar.gz
# Verify the downloaded archive before continuing.
tar -xzf ufdbGuard-1.35.8.tar.gz
cd ufdbGuard-1.35.8
./configure
make
```

Create the service account if it does not already exist; never assign a fixed UID or GID. Inspect pre-existing accounts rather than silently reusing them.

```bash
getent group ufdb || sudo groupadd --system ufdb
id ufdb || sudo useradd --system --gid ufdb --no-create-home --shell /usr/sbin/nologin ufdb
sudo make install
cd "$REPO"
```

Confirm the installation paths. The reference uses the default build configuration and `/usr/local/ufdbguard` as its prefix.

```bash
ls -l /usr/local/ufdbguard/bin/{ufdbguardd,ufdbgclient,ufdbGenTable}
ldd /usr/local/ufdbguard/bin/ufdbguardd
```

The panel expects the compiler at `/usr/local/bin/ufdbGenTable`. Create this link only if the destination is absent; otherwise verify that it resolves to the intended installed executable. Do not overwrite an unrelated executable.

```bash
sudo ln -s /usr/local/ufdbguard/bin/ufdbGenTable /usr/local/bin/ufdbGenTable
```

## 3. Initialize the filtering database

Do not copy any real filtering data from another organization. Create the directories and the one fictional category. These commands are for a new installation only; check for existing content first.

```bash
sudo install -d -o ufdb -g ufdb -m 0755 /var/ufdbguard /var/ufdbguard/blacklists /var/ufdbguard/logs
sudo install -d -o ufdb -g ufdb -m 0770 /var/ufdbguard/blacklists/cache.execlists
sudo install -d -o ufdb -g ufdb -m 0755 /var/ufdbguard/blacklists/Example_Blocklist
sudo install -o ufdb -g ufdb -m 0644 \
  examples/blacklists/Example_Blocklist/domains \
  /var/ufdbguard/blacklists/Example_Blocklist/domains
sudo -u ufdb /usr/local/bin/ufdbGenTable -W -n -F 2.2 -t Example_Blocklist \
  -d /var/ufdbguard/blacklists/Example_Blocklist/domains
sudo test -s /var/ufdbguard/blacklists/Example_Blocklist/domains.ufdb
sudo chown ufdb:ufdb /var/ufdbguard/blacklists/Example_Blocklist/domains.ufdb
sudo chmod 0644 /var/ufdbguard/blacklists/Example_Blocklist/domains.ufdb
sudo setfacl -m u:root:rwx,m::rwx /var/ufdbguard/blacklists/Example_Blocklist
getfacl -p /var/ufdbguard/blacklists/Example_Blocklist
```

Review all compiler messages; a zero exit status alone does not prove all entries were accepted. The expected category ACL is `user::rwx`, `user:root:rwx`, `group::r-x`, `mask::rwx`, `other::r-x`, with owner/group `ufdb:ufdb` and effective mode 0775. The two files must be regular, single-link files owned by ufdb:ufdb with mode 0644. The database root stays 0755; do not grant web-admin write access. Keep any upstream-generated database metadata intact; do not invent or copy a marker from a different deployment.

## 4. Configure and start ufdbGuard

Inspect and customize the example configuration. Install it only after saving any package-generated configuration outside the repository. The example uses the single local category, not directory-based user sources.

```bash
sudo install -d -o root -g root -m 0755 /usr/local/ufdbguard/etc
sudo install -o root -g root -m 0644 configs/ufdbGuard.conf /usr/local/ufdbguard/etc/ufdbGuard.conf
sudo install -o root -g root -m 0644 configs/tmpfiles.d/ufdbguard.conf /etc/tmpfiles.d/ufdbguard.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/ufdbguard.conf
sudo install -o root -g root -m 0644 configs/systemd/ufdbguard.service /etc/systemd/system/ufdbguard.service
sudo systemctl daemon-reload
sudo systemd-analyze verify /etc/systemd/system/ufdbguard.service
sudo -u ufdb /usr/local/ufdbguard/bin/ufdbguardd -c /usr/local/ufdbguard/etc/ufdbGuard.conf -C verify
```

Review validation output, including evidence that the configuration was read. This is an initial pre-start check on the fresh validation instance, not a command to execute alongside an active production daemon. The supplied unit is a candidate adapted from the reference service; inspect vendor unit and overrides, and resolve conflicts before enabling it.

```bash
sudo systemctl enable --now ufdbguard.service
sudo systemctl status ufdbguard.service --no-pager
sudo journalctl -u ufdbguard.service -n 50 --no-pager
sudo ss -lntp | grep ':3977'
sudo stat /run/ufdbguard/ufdbguardd.pid
```

Check that the process tracked by systemd is correct, the listener is local and the daemon log confirms the category loaded. A Kerberos cache is only needed when adding directory lookup policies; see [authentication](authentication.md). The example unit intentionally has no dependency on a domain-specific ticket renewal service.

## 5. Configure Squid

The distributed `configs/squid.conf` is a Kerberos example, not a working configuration with default credentials. Customize the client network and HTTP service principal. Ensure the helper binary and keytab are present and readable by the Squid account. Follow [authentication](authentication.md) for domain integration.

For an isolated non-domain smoke test only, a reviewed copy can instead remove the `auth_param negotiate` lines and the `acl authenticated proxy_auth REQUIRED` line, then change `http_access allow localnet authenticated` to `http_access allow localnet`. This grants network-based access without user authentication. Restrict the client network and firewall to the test workstation; never expose such a proxy publicly. Do not use that mode as proof of Kerberos support.

Ensure `url_rewrite_program` points to `/usr/local/ufdbguard/bin/ufdbgclient` and uses the local TCP 3977 endpoint. Review `include` files, ACL ordering, CONNECT and safe-port restrictions, and retain the fail-closed settings (`-e deny`, `url_rewrite_bypass off`) unless you explicitly accept the security consequences of a different policy. The ufdbGuard example also denies lookups during database reloads and fatal errors. The initial configuration must end in `http_access deny all`; do not add an unrestricted allow rule. Preserve the access log format consumed by the panel.

```bash
sudo install -d -o proxy -g proxy -m 0750 /var/log/squid/ufdbclient
sudo cp -a /etc/squid/squid.conf /root/squid.conf.before-proxy-manager
sudoedit /etc/squid/squid.conf
# Insert the customized example configuration, then:
sudo squid -k parse
sudo systemctl enable --now squid.service
sudo systemctl status squid.service --no-pager
```

From an authorized client, test allowed and denied destinations through the explicit proxy. For AD authentication, use a domain client with a valid service ticket and Negotiate support. For isolated IP-only acceptance testing, a request such as `curl -x http://proxy.example.test:3128 http://example.com/` should be checked against the filter logs. Replace the hostname with your own; also test an allowed destination, HTTPS CONNECT, authentication failure and an unauthorized client. HTTPS CONNECT domain filtering does not decrypt HTTPS URLs.

## 6. Install Proxy Manager

Proceed to the [panel installation guide](proxy-manager.md) after Squid and ufdbGuard work independently. The panel installation enables the bootstrap unit, which establishes reload evidence via the administrative socket on each ufdbGuard startup.

## 7. Release acceptance

A clean VM must pass startup, reboot, filtering, authentication and management operations before the generic distribution is declared validated. See [troubleshooting](troubleshooting.md). Retain a local VM snapshot and test reports privately; never publish real logs, keytabs, credentials or site-specific configurations.

Upstream release information: https://www.urlfilterdb.com/products/releases.html
