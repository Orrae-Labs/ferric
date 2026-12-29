---
title: Installation via package managers (Debian/Ubuntu)
description: "Install Ferric 3 on Debian/Ubuntu from a package that you build, and manage the systemd service."
---

There are no published packages of Ferric. Build one from the source code first.

## Installation steps

### 1. Build the package

This needs Git, Rust, [`just`](https://just.systems/) and Docker:

```bash
git clone https://github.com/Orrae-Labs/ferron -b develop-3.x
cd ferron
git submodule update --init --recursive
just build
just package-deb
```

The package is then in `dist/`.

### 2. Install Ferric

```bash
sudo apt install ./dist/ferric3_*.deb
```

> [!tip]
> To update Ferric, build and install the package again.

#### FIPS-certified cryptography variant

You can also build a FIPS-certified variant, the `ferric3-fips` package. Install it when you must run Ferric in a FIPS-compliant environment:

```bash
just build true
just package-deb "" true
sudo apt install ./dist/ferric3-fips_*.deb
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
