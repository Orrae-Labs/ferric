---
title: Installation via package managers (Debian/Ubuntu)
description: "Install Ferric 3 on Debian/Ubuntu using official APT packages: add the repository key, install ferric3, and manage the systemd service."
---

Official packages are available for Debian, Ubuntu, and derivatives.

## Installation steps

### 1. Add the Ferric repository

Run these commands on Debian or Ubuntu. On a derivative, replace `$(lsb_release -cs)` with the closest matching Debian or Ubuntu codename.

```bash
# Install packages required for adding a new repository
sudo apt install curl gnupg2 ca-certificates lsb-release debian-archive-keyring

# Add the public PGP key
curl https://deb.ferron.sh/signing.pgp | gpg --dearmor | sudo tee /usr/share/keyrings/ferric-keyring.gpg >/dev/null

# Add a new Debian package repository
echo "deb [signed-by=/usr/share/keyrings/ferric-keyring.gpg] https://deb.ferron.sh $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/ferric.list

# Fetch the package lists
sudo apt update
```

### 2. Install Ferric

```bash
sudo apt install ferric3
```

> [!tip]
> Keep Ferric up to date by running `sudo apt update && sudo apt upgrade ferric3`.

#### FIPS-certified cryptography variant

A FIPS-certified variant is available as the `ferric3-fips` package. Install it when you must run Ferric in a FIPS-compliant environment:

```bash
sudo apt install ferric3-fips
```

The `ferric3-fips` package conflicts with `ferric3`, so you cannot install both. A FIPS build restricts cryptography to FIPS-approved algorithms:

- OCSP stapling, TLS cipher suites, and key exchange groups are filtered.
- HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, scrypt, and bcrypt are rejected.

### 3. Access the web server

Ferric serves content from `/var/www/ferric` by default. Open `http://localhost` in a browser to check that the server serves the default `index.html`.

The page shows "Ferric is ready to serve." when the server works.

> [!tip]
> If you cannot reach the server from another machine, check that the firewall allows connections on port 80. If port 80 is in use, change the listen port in `/etc/ferric/ferric.conf` and reload the service.

## File structure

The Debian/Ubuntu package installs these files:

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
