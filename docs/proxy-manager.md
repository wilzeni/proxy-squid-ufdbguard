# Install Proxy Manager

Use VM with the prerequisites in [installation](installation.md). These steps describe manual deployment, not a verified unattended installer. Run from the root of the reviewed generic repository. Do not deploy over a running installation. Keep the web account unprivileged and the installed code root-owned.

## 1. Account and files

```bash
REPO="$PWD"
getent group web-admin || sudo groupadd --system web-admin
id web-admin || sudo useradd --system --gid web-admin --no-create-home --shell /usr/sbin/nologin web-admin
id web-admin
```

If this account already exists, verify that it has no unrelated privileges. Inspect the source tree for symbolic links, secrets and unexpected files before deploying. Do not install `.git`, local configuration files, backups or generated auth bundles.

```bash
sudo install -d -o root -g root -m 0755 /opt/debian-squid-ufdbguard/proxy-manager /opt/proxy-manager
sudo cp -r proxy-manager/backend proxy-manager/frontend /opt/debian-squid-ufdbguard/proxy-manager/
sudo install -o root -g root -m 0644 proxy-manager/requirements.txt /opt/debian-squid-ufdbguard/proxy-manager/requirements.txt
sudo install -o root -g root -m 0644 proxy-manager/requirements-bootstrap.txt /opt/debian-squid-ufdbguard/proxy-manager/requirements-bootstrap.txt
sudo chown -R root:root /opt/debian-squid-ufdbguard/proxy-manager
sudo chmod -R u=rwX,go=rX /opt/debian-squid-ufdbguard/proxy-manager
sudo python3 -m venv /opt/proxy-manager/venv
sudo /opt/proxy-manager/venv/bin/python -m pip install --upgrade --no-deps --require-hashes --only-binary=:all: \
  --index-url https://pypi.org/simple -r /opt/debian-squid-ufdbguard/proxy-manager/requirements-bootstrap.txt
sudo /opt/proxy-manager/venv/bin/python -m pip install --only-binary=:all: \
  --index-url https://pypi.org/simple -r /opt/debian-squid-ufdbguard/proxy-manager/requirements.txt
sudo /opt/proxy-manager/venv/bin/python -m pip check
```

The bootstrap manifest updates the packaging tools inside the new virtual environment only. Do not continue if hash verification or dependency installation fails. The runtime requirements are still version ranges; audit the resolved environment before enabling services. Do not change the system Python or apply this procedure to a running installation.

Install all administrative Python files as root-owned files. The service runs the entrypoints through `/usr/bin/python3`; helper imports resolve from the installed directory. Verify that no existing unrelated files will be overwritten.

```bash
sudo install -o root -g root -m 0644 proxy-manager/admin/*.py /usr/local/sbin/
sudo install -d -o root -g web-admin -m 0750 /etc/proxy-manager /var/lib/proxy-manager
```

For the root-only transaction recovery command, see [administrative blacklist recovery](blacklist-recovery.md). Do not grant access to the web account.

## 2. Create credentials and render deployment files

Choose a lowercase fully qualified DNS hostname and configure its DNS record. The example hostname is fictional. Run the provisioner interactively; it requests a unique password twice without echoing it. A generated bundle is not a public artifact.

```bash
HOSTNAME_PUBLIC=proxy.example.test
PRIVATE=$(sudo mktemp -d /var/tmp/proxy-deploy-XXXXXXXX)
sudo /opt/proxy-manager/venv/bin/python proxy-manager/scripts/provision-auth.py \
  --username admin --output "$PRIVATE/auth-bundle"
sudo /usr/bin/python3 -I -B proxy-manager/scripts/render-deployment.py \
  --hostname "$HOSTNAME_PUBLIC" --output "$PRIVATE/rendered"
```

Use a fresh target; the provisioner refuses existing output. Check that both target files are absent before installation. If any exist, stop and handle migration or rotation separately.

```bash
sudo test ! -e /etc/proxy-manager/admin.json
sudo test ! -e /etc/proxy-manager/proxy-manager.env
sudo install -o root -g web-admin -m 0640 "$PRIVATE/auth-bundle/admin.json" /etc/proxy-manager/admin.json
sudo install -o root -g web-admin -m 0640 "$PRIVATE/rendered/proxy-manager.env" /etc/proxy-manager/proxy-manager.env
sudo -u web-admin test -r /etc/proxy-manager/admin.json
sudo -u web-admin test ! -w /etc/proxy-manager/admin.json
```

Do not print authentication file contents. Keep the generated directory private until deployment is verified; then securely manage or remove the staging copies according to local policy. The current release does not generate or use a session signing key.

## 3. Runtime, logs and systemd

Install the runtime and persistent state directory definitions before activating either socket or the bootstrap. Socket activation alone does not create the administrative StateDirectory until the helper starts; bootstrap needs it earlier. The generated drop-ins contain the actual ufdb account UID and GID, not fixed identifiers. Do not install `.in` templates as live units.

```bash
sudo install -m 0644 -o root -g root proxy-manager/tmpfiles.d/proxy-manager.conf /etc/tmpfiles.d/proxy-manager.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/proxy-manager.conf
sudo cp -r "$PRIVATE/rendered/systemd/." /etc/systemd/system/
sudo stat -c '%a %U:%G %n' /run/proxy-manager /var/lib/proxy-ufdb-admin /var/lib/proxy-manager/auth-state
# Expected: 750 root:web-admin (runtime), 700 root:web-admin (admin state), 700 web-admin:web-admin (auth-state).
sudo test -d /var/lib/proxy-ufdb-admin
sudo -u web-admin test -w /var/lib/proxy-manager/auth-state
sudo -u web-admin test ! -w /var/lib/proxy-manager
```

The Squid access log is read by the monitoring backend. Preserve its configured log format. Grant only required read access; verify the ACL survives rotation. Do not add web-admin to privileged groups. The reference log directory is traversable and the ufdbGuard helper obtains log access via the `ufdb` supplementary group.

```bash
sudo setfacl -m u:web-admin:r-- /var/log/squid/access.log
sudo setfacl -m d:u:web-admin:r-- /var/log/squid
sudo -u web-admin test -r /var/log/squid/access.log
sudo systemctl daemon-reload
sudo systemd-analyze verify proxy-manager.service proxy-squid-admin.service proxy-ufdb-admin.service proxy-squid-admin.socket proxy-ufdb-admin.socket proxy-ufdb-bootstrap.service
sudo systemctl enable --now proxy-squid-admin.socket proxy-ufdb-admin.socket
sudo systemctl enable --now proxy-ufdb-bootstrap.service
sudo journalctl -u proxy-ufdb-bootstrap.service -n 20 --no-pager
# Confirm successful load evidence before starting the panel.
sudo systemctl enable --now proxy-manager.service
```

The bootstrap is a oneshot service; inactive after a successful execution is normal. It is linked to ufdbguard.service and requests one administrative reload when startup evidence requires it. If it fails, inspect its journal and the daemon logs before proceeding.

The two administrative services are socket-activated and may remain inactive until first use. Do not manually chmod sockets to 0666 or grant unrestricted sudo. Confirm backend and socket status, the loopback listener and access restrictions. The helpers' transaction state is private and must not be deleted to force an operation.

```bash
sudo systemctl status proxy-manager.service proxy-squid-admin.socket proxy-ufdb-admin.socket --no-pager
sudo stat -c '%a %U:%G %n' /run/proxy-manager/*.sock
sudo ss -lntp | grep ':8088'
```

## 4. TLS and Nginx

Obtain a certificate valid for the chosen DNS hostname from a trusted internal or public CA. Place the certificate (including any required intermediate chain) at `/etc/nginx/ssl/proxy/proxy.crt` and its private key at `/etc/nginx/ssl/proxy/proxy.key`. Do not copy another installation's keys. Secure the key as root:root 0600 and trust the issuing CA on clients. The repository does not supply a certificate or key.

```bash
sudo install -d -o root -g root -m 0750 /etc/nginx/ssl/proxy
# Install your own certificate and private key here before proceeding.
sudo test -s /etc/nginx/ssl/proxy/proxy.crt
sudo test -s /etc/nginx/ssl/proxy/proxy.key
sudo chmod 0600 /etc/nginx/ssl/proxy/proxy.key
sudo install -m 0644 -o root -g root "$PRIVATE/rendered/nginx/proxy-manager" /etc/nginx/sites-available/proxy-manager
sudo ln -s /etc/nginx/sites-available/proxy-manager /etc/nginx/sites-enabled/proxy-manager
```

On the dedicated fresh VM only, remove the distribution's default enabled site symlink if it is unnecessary. Inspect all other site configurations before changing them. Keep the management interface on an administration-only network and validate the certificate before entering credentials.

```bash
sudo nginx -t
sudo systemctl enable --now nginx.service
sudo systemctl status nginx.service --no-pager
```

### 4.1. Trust a private CA on Windows

The management HTTPS certificate must be trusted by the administrator's browser before login. A certificate issued by an already trusted public or enterprise CA normally requires no additional client configuration, provided Nginx serves the necessary intermediate certificates and the certificate matches the configured hostname.

For an approved private CA that is not already trusted, configure trust on the Windows administration workstation before using Proxy Manager. This is for the management web interface; it does not enable TLS interception by Squid or require installing this CA on every proxy client.

1. Configure DNS for the chosen management hostname. For an isolated acceptance environment without DNS, an authorized administrator may temporarily map the hostname to the validation server IP in `%SystemRoot%\System32\drivers\etc\hosts`. Use the configured hostname, not the raw IP, unless the server certificate explicitly includes that IP. Remove temporary mappings when testing is complete; use managed DNS in production.
2. Obtain only the **public root CA certificate** (for example, `ca.crt`) from the administrator who provisioned the deployment, using a trusted transfer channel. Verify its subject, validity, CA basic constraints and SHA-256 file hash against the independently verified original. Never copy or publish the CA private key or the server private key.

   On the trusted provisioning host, calculate the hash of the original public CA file:

   ```bash
   sha256sum ca.crt
   ```

   On Windows, open PowerShell as the same user who runs the browser, change to the folder containing the transferred public CA certificate, and compare:

   ```powershell
   Get-FileHash -Path .\ca.crt -Algorithm SHA256
   ```

   Stop if the hashes differ or the CA identity cannot be independently confirmed.

3. With authorization under the workstation's security policy, import the verified root CA into the current user's Trusted Root Certification Authorities store. Prefer an isolated test workstation for temporary trust. Check whether the exact CA is already present before adding it; approve the Windows trust prompt only after confirming its identity.

   ```powershell
   certutil.exe -user -addstore Root .\ca.crt
   ```

   Record the certificate's exact thumbprint and whether this procedure added it. The `-user` option selects the user store instead of the machine-wide store. See [Microsoft certutil documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil).

4. Reopen the browser and access the configured HTTPS hostname. Confirm successful certificate validation and the login page before entering credentials. If `NET::ERR_CERT_AUTHORITY_INVALID` persists, verify hostname resolution, the presented certificate and its issuing chain, validity and browser/enterprise trust policy. Do not bypass certificate warnings, disable HSTS, use `curl -k`, or weaken the application's HTTPS protections.

5. After temporary acceptance testing, if you added the temporary CA in step 3 and it is no longer needed, remove only that exact certificate from the current user's store. Replace `CA_THUMBPRINT` with the recorded thumbprint:

   ```powershell
   certutil.exe -user -delstore Root CA_THUMBPRINT
   ```

   A trusted root is not restricted to the management hostname by this import. Do not remove pre-existing or organization-managed certificates. For production, use an already trusted internal or public CA or distribute approved enterprise trust through the organization's managed process.

### 4.2. Browser and functional verification

Open the configured HTTPS URL in a browser. Test the correct administrator credentials and a rejected password, logout, session invalidation, dashboard metrics, and read-only views. Test save and apply separately and verify that invalid configuration is rejected. On a separate acceptance instance, create, edit and delete fictional categories, validate compiled files, and verify that configured-category deletion is rejected; remove all references and the category declaration through an administrator-managed configuration change outside the panel, validate and apply successfully before deleting a now-unconfigured category. The validator requires at least one configured category; the panel cannot remove the example category declaration or the last category in this release. Use a snapshot and verify service integrity after each test. Reboot and check runtime directory and socket permissions, bootstrap evidence and filtering again. Exercise simulated filter outages only on the isolated acceptance instance; verify recovery after the filter returns (see troubleshooting). Never weaken origin or cookie validation to make a test pass.

## 5. Operational notes

The generic example uses no directory user-list scripts. The ufdbGuard validation code has a reference Kerberos cache path; a missing cache is not needed for the example but directory-backed policies must be provisioned and validated separately. Keep service sandboxing intact. Review [security](security.md) and [troubleshooting](troubleshooting.md).

## Configuration rollback

A successful configuration save preserves one previous version per service in a root-owned 0700 state directory. The rollback operation validates the current and previous SHA-256 hashes and the restored configuration. Restoring consumes the backup and writes the file without reloading the daemon. Review the restored file and use **Apply current file** to request a separate reload. Direct edits outside the panel may invalidate the available backup. This is not a substitute for independent system backups.

## Authentication migration and audit

The fresh-install procedure above is not an in-place upgrade. Existing v1.0.0 installations must retain their root-owned `admin.json` and use a separately reviewed migration with backups and a maintenance window. All old signed sessions are rejected by the new session store. Rotate the legacy signing key before any possible downgrade to the old authentication implementation, so old cookies cannot become valid again. Do not copy session databases between installations. Do not delete administrative rollback or blacklist transaction state.

The new backend stores opaque session digests in `/var/lib/proxy-manager/auth-state/sessions.sqlite3`. It logs structured request-level events through journald; view them with `sudo journalctl -u proxy-manager.service -o cat | grep PROXY_AUDIT`. The events do not prove daemon reload success and are not tamper-proof. Verify journal retention and permissions locally.
