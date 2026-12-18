# Configuration examples

These files provide generic configuration examples for
Squid, ufdbGuard, Kerberos and Samba on Debian.

Review and customize all settings before deployment.

## Environment

- Proxy hostname: proxy.example.test
- Active Directory domain: example.test
- Kerberos realm: EXAMPLE.TEST
- Domain controller: dc01.example.test
- Client network: 192.168.100.0/24

The example domain names and network must be replaced
with values appropriate for your environment.

## Blacklists

The repository includes one fictional blacklist:

    examples/blacklists/Example_Blocklist/domains

Its only entry is example.com.

During installation, copy the example category into the
ufdbGuard database directory and compile the domain list.

The compiled domains.ufdb file must be generated locally.

Additional categories and filtering policies can be
configured by the administrator.

## Security

Never commit production configuration files, passwords,
Kerberos keytabs, private certificates, session data,
logs or administrative backups to this repository.

Active Directory integration requires environment-specific
configuration and credentials.


## Local table format

Use ufdbGuard 1.35.8 and compile local tables with `ufdbGenTable -W -n -F 2.2`. The administrative consistency check supports this local unencrypted format. The compiler truncates internal table tags to 15 bytes; distinct full category names sharing a prefix were independently filtered in the reference validation environment.
