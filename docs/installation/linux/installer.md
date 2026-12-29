---
title: Installation via Linux installer
description: "Install Ferric 3 on Linux with the installer script: build it, run it, and manage the service."
---

An installer script installs Ferric on Linux from an archive. There are no published archives of Ferric, so you build both from the source code.

## Installation steps

### 1. Build the archive and the installer

This needs Git, Rust and [`just`](https://just.systems/):

```bash
git clone https://github.com/Orrae-Labs/ferron -b develop-3.x
cd ferron
git submodule update --init --recursive
just build
just package
just installer
```

The archive and `install.sh` are then in `dist/`.

### 2. Run the installer

```bash
sudo FERRIC_ARCHIVE_PATH="$(ls "$PWD"/dist/ferric-*-linux-gnu.tar.gz)" ./dist/install.sh
```

> [!note]
> On RHEL/Fedora, the installer configures SELinux contexts and booleans for Ferric. If permission errors appear, check the SELinux configuration.

### 3. Access the web server

Ferric serves content from `/var/www/ferric` by default. Open `http://localhost` in a browser to check that the server serves the default `index.html`.

The page shows "Ferric is ready to serve." when the server works.

> [!tip]
> If you cannot reach the server from another machine, check that the firewall allows connections on the configured port, port 80 by default. If port 80 is already in use, change the listen port in `/etc/ferric/ferric.conf` and reload the service.

## File structure

The Linux installer creates these files:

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

## Updating Ferric

Build a new archive, and run the installer script with it. The installer detects an existing installation and offers to update it.

## Uninstalling Ferric

```bash
sudo FERRIC_INSTALL_MODE=uninstall ./dist/install.sh
```

> [!warning]
> This also removes `/etc/ferric`, `/var/lib/ferric` with the ACME accounts and certificates in it, and `/var/log/ferric`. It keeps the websites in `/var/www/ferric`.

## Managing the Ferric service

Stop the service:

```sh
sudo systemctl stop ferric # For systemd systems
sudo /etc/init.d/ferric stop # For non-systemd systems
```

Restart the service:

```sh
sudo systemctl restart ferric # For systemd systems
sudo /etc/init.d/ferric restart # For non-systemd systems
```

Reload the configuration without a restart:

```sh
sudo systemctl reload ferric # For systemd systems
sudo /etc/init.d/ferric reload # For non-systemd systems
```

## Environment variables

Set these variables before running the installer to automate the install or change its behavior.

| Variable                | Description                                                                                                                                 | Example                                             |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| `FERRIC_ARCHIVE_PATH` | Path to the Ferric archive. Without it, the installer asks for the path. | `/tmp/ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz` |
| `FERRIC_INSTALL_MODE` | Set to `update` or `uninstall` to skip the interactive mode selection. It only applies when the installer detects an existing installation. | `update` |
| `FERRIC_REMOVE_USER`    | During uninstall, set to `yes` to automatically remove the `ferric` system user and group without prompting.                                | `yes`                                               |
| `NO_COLOR`              | Set to any value to disable colored terminal output. Follows the [NO_COLOR standard](https://no-color.org/).                                | `1`                                                 |

### Example

Update without prompts:

```bash
sudo FERRIC_INSTALL_MODE=update \
    FERRIC_ARCHIVE_PATH=/tmp/ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz \
    ./dist/install.sh
```
