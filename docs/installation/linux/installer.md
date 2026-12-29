---
title: Installation via Linux installer
description: "Install Ferric 3 on Linux using the installer script: run the command, choose your install method, and manage the service."
---

An interactive installer script installs Ferric on Linux. It detects the distribution, architecture, and C library, then offers a package manager install or a standalone archive.

## Installation steps

### 1. Run the installer

```bash
sudo bash -c "$(curl -fsSL https://get.ferron.sh/v3)"
```

The installer asks for the installation type. When packages exist for the distribution, it offers the package manager install. Otherwise it installs the archive directly.

> [!note]
> On RHEL/Fedora, the installer configures SELinux contexts and booleans for Ferric. If permission errors appear, check the SELinux configuration.

### 2. Access the web server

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

Run the installer script again to update Ferric:

```bash
sudo bash -c "$(curl -fsSL https://get.ferron.sh/v3)"
```

The installer detects an existing installation and offers to update it.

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
| `FERRIC_ARCHIVE_PATH`   | Path to a locally downloaded Ferric archive for offline installation. The installer will validate the archive and skip the download step.   | `/tmp/ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz` |
| `FERRIC_VERSION`        | Specify a particular Ferric version to install. If not set, the installer fetches the latest stable version from `dl.ferron.sh`.            | `3.0.0`                                             |
| `FERRIC_INSTALL_METHOD` | Override the detected install method. Valid values: `archive`, `debian`, `rhel`. Useful when the auto-detection fails.                      | `archive`                                           |
| `FERRIC_INSTALL_MODE`   | Set to `update` or `uninstall` to skip the interactive mode selection. It only applies when the installer detects an existing installation. | `update`                                            |
| `FERRIC_REMOVE_USER`    | During uninstall, set to `yes` to automatically remove the `ferric` system user and group without prompting.                                | `yes`                                               |
| `NO_COLOR`              | Set to any value to disable colored terminal output. Follows the [NO_COLOR standard](https://no-color.org/).                                | `1`                                                 |

### Examples

Install from a locally downloaded archive:

```bash
sudo FERRIC_ARCHIVE_PATH=/tmp/ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz \
    bash -c "$(curl -fsSL https://get.ferron.sh/v3)"
```

Install a specific version:

```bash
sudo FERRIC_VERSION=3.0.0 \
    bash -c "$(curl -fsSL https://get.ferron.sh/v3)"
```

Update without prompts:

```bash
sudo FERRIC_INSTALL_MODE=update \
    bash -c "$(curl -fsSL https://get.ferron.sh/v3)"
```
