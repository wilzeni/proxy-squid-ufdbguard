# Architecture

## Components

Squid provides explicit HTTP and HTTPS forward proxy services. The reference configuration uses Kerberos Negotiate authentication and delegates filtering decisions to ufdbGuard.

ufdbGuard evaluates configured domain categories and filtering policies. Source domain lists must be compiled locally before use.

Proxy Manager consists of a FastAPI backend and a static HTML, CSS and JavaScript frontend. It provides monitoring and administration. Configuration save and apply are separate operations; blacklist operations use their own validation and publication workflows.

A oneshot bootstrap requests administrative reload evidence after ufdbGuard startup. Administrative apply and configured-category updates recompile local sources and compare normalized table contents before reloading. Administrative helpers are separate services reached through Unix domain sockets. They operate under restricted systemd filesystem and capability settings.

## Network endpoints

| Component | Endpoint |
|---|---|
| Squid | TCP 3128 |
| ufdbGuard | 127.0.0.1:3977 |
| FastAPI | 127.0.0.1:8088 |
| Nginx HTTP redirect | TCP 80 |
| Nginx HTTPS | TCP 443 |

Restrict the forward proxy to authorized clients and the management interface to authorized administrators. Keep internal service endpoints on loopback.

## Local administrative communication

```mermaid
flowchart LR
    Browser -->|HTTPS| Nginx
    Nginx -->|Loopback| FastAPI
    FastAPI -->|Unix socket| SquidAdmin
    FastAPI -->|Unix socket| UfdbAdmin
    SquidAdmin --> Squid
    UfdbAdmin --> ufdbGuard
```

## Filesystem layout

| Path | Purpose |
|---|---|
| /opt/debian-squid-ufdbguard/proxy-manager | Application source |
| /opt/proxy-manager/venv | Python virtual environment |
| /etc/proxy-manager | Authentication and deployment settings |
| /var/lib/proxy-manager | Application state |
| /run/proxy-manager | Administrative Unix sockets |
| /run/proxy-squid-admin | Squid helper runtime state |
| /run/proxy-ufdb-admin | ufdbGuard helper runtime state |
| /var/lib/proxy-ufdb-admin | Administrative transaction state |
| /usr/local/sbin | Installed administrative helper modules |
| /usr/local/ufdbguard | ufdbGuard installation |
| /var/ufdbguard/blacklists | Filtering database |
| /var/ufdbguard/logs | ufdbGuard logs |

## Authentication boundaries

Proxy client authentication and web administrator authentication are independent. Kerberos identifies proxy clients in the reference configuration. The management panel uses a local administrator account with an Argon2id password hash and revocable server-side sessions backed by SQLite.
