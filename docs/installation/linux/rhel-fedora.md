---
title: Installation via package managers (RHEL/Fedora)
description: "Install Ferric 3 on RHEL/Fedora/openSUSE using official RPM packages: add the yum repo, install the ferric3 package, and manage the systemd service."
---

Official packages are available for Red Hat Enterprise Linux (RHEL), Fedora, openSUSE, and derivatives.

## Installation steps

### 1. Add the Ferric repository

On RHEL or Fedora:

```bash
# Install packages required for adding a new repository
sudo yum install yum-utils

# Add a new RPM package repository
sudo yum-config-manager --add-repo https://rpm.ferron.sh/ferron.repo
```

On openSUSE:

```bash
sudo zypper addrepo https://rpm.ferron.sh/ferron.repo
```

### 2. Install Ferric

On RHEL or Fedora:

```bash
sudo yum install ferric3
```

On openSUSE:

```bash
sudo zypper install ferric3
```

> [!note]
> Keep Ferric up to date with `sudo yum update ferric3` or `sudo zypper update ferric3`.

#### FIPS-certified cryptography variant

A FIPS-certified variant is available as the `ferric3-fips` package. Install it when you must run Ferric in a FIPS-compliant environment:

```bash
sudo yum install ferric3-fips # RHEL/Fedora
sudo zypper install ferric3-fips # openSUSE
```

The `ferric3-fips` package conflicts with `ferric3`, so you cannot install both. A FIPS build restricts cryptography to FIPS-approved algorithms:

- OCSP stapling, TLS cipher suites, and key exchange groups are filtered.
- HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, scrypt, and bcrypt are rejected.

### 3. Enable and start the service

```bash
sudo systemctl enable ferric
sudo systemctl start ferric
```

### 4. Access the web server

Ferric serves content from `/var/www/ferric` by default. Open `http://localhost` in a browser to check that the server serves the default `index.html`.

The page shows "Ferric is ready to serve." when the installation works.

> [!tip]
> If you cannot reach the server from another machine, check that the firewall allows connections on port 80, or on the port you configured. If port 80 is already in use, change the listen port in `/etc/ferric/ferric.conf` and reload the service.

## File structure

The RHEL/Fedora package installs these files:

- `/usr/sbin/ferric`: Ferric web server
- `/usr/sbin/ferric-fmt`: configuration formatter
- `/usr/sbin/ferric-kdl2ferric`: configuration conversion tool
- `/usr/sbin/ferric-passwd`: user password generation tool
- `/usr/sbin/ferric-precompress`: static file precompression tool
- `/usr/sbin/ferric-serve`: zero-configuration static file serving
- `/var/log/ferric/access.log`: access log in Combined Log Format
- `/var/log/ferric/error.log`: error log
- `/var/www/ferric`: web root
- `/etc/ferric/ferric.conf`: configuration

## Managing the Ferric service

Stop the service:

```sh
sudo systemctl stop ferric
```

Restart the service:

```sh
sudo systemctl restart ferric
```

Reload the configuration without a restart:

```sh
sudo systemctl reload ferric
```
