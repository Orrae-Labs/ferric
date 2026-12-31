---
title: Manual installation from archive
description: "Install Ferric 3 from an archive: build, extract, configure, and run on Windows, macOS, or Unix-like systems."
---

You can also run Ferric from an archive on Windows, macOS, Linux, and FreeBSD. There are no published archives, so build one from the source code first.

## Prerequisites

- A supported operating system: Windows 10 or later, Windows Server 2016 or later, macOS 12 or later, or a modern Linux distribution.
- Git and Rust on the system that builds the archive.
- On Unix-like systems, `unzip` or `tar` in `PATH`.

## Building the archive

```sh
git clone https://github.com/Orrae-Labs/ferric -b main
cd ferric
git submodule update --init --recursive
cargo build --release
cargo xtask package archive
```

The archive is then in `dist/`. Its name has the version and the target:

- Windows: `.zip` archive, for example `ferric-3.0.0-x86_64-pc-windows-msvc.zip`
- macOS: `.tar.gz` archive, for example `ferric-3.0.0-aarch64-apple-darwin.tar.gz`
- Linux: `.tar.gz` archive, for example `ferric-3.0.0-x86_64-unknown-linux-gnu.tar.gz`
- FreeBSD: `.tar.gz` archive, for example `ferric-3.0.0-x86_64-unknown-freebsd.tar.gz`

> [!note]
> `cargo build --release --features fips` and `cargo xtask package archive --fips` build a FIPS-certified archive. It carries a `+fips` suffix, for example `ferric+fips-3.0.0-x86_64-unknown-linux-gnu.tar.gz`. A FIPS archive restricts cryptography to FIPS-approved algorithms:
>
> - OCSP stapling, TLS cipher suites, and key exchange groups are filtered.
> - HTTP basic auth password verification accepts only PBKDF2 hashes. Argon2, scrypt, and bcrypt are rejected.
>
> Use a FIPS archive when you must run Ferric in a FIPS-compliant environment.

`cargo xtask package sbom` builds a software bill of materials (SBOM) archive. See [Software bill of materials](#software-bill-of-materials-sbom).

## Installation steps

### 1. Extract the archive

On Windows, right-click the `.zip` file and select "Extract All...".

On macOS and Linux, open a terminal in the directory with the `.tar.gz` file and extract it:

```sh
mkdir ferric
tar -xzf ferric-*.tar.gz -C ferric
```

The directory then contains the Ferric binaries and configuration files.

### 2. Review the extracted contents

- `ferric` or `ferric.exe`: main Ferric web server executable.
- `ferric-fmt` or `ferric-fmt.exe`: configuration formatter.
- `ferric-passwd` or `ferric-passwd.exe`: generates hashed passwords for the server configuration.
- `ferric-precompress` or `ferric-precompress.exe`: precompresses static files.
- `ferric-serve` or `ferric-serve.exe`: serves static files with no configuration.
- `ferric.conf`: example configuration file.
- `wwwroot/`: web root with the default `index.html` file.

### 3. Configure Ferric

Open `ferric.conf` in a text editor and adjust it to the server. The file covers ports, logging, modules, and more. For the available directives, see the [server configuration reference](/docs/configuration/server/core-directives).

### 4. Run Ferric

On Windows, open Command Prompt in the extracted directory:

```cmd
ferric.exe
```

On macOS:

```sh
./ferric
```

> [!tip]
> On macOS, remove the quarantine attribute first if the system blocks the binary:
>
> ```sh
> xattr -d com.apple.quarantine ferric
> ```

On Linux, make the binary executable and run it:

```sh
chmod +x ferric
./ferric
```

### 5. Access the web server

Ferric serves content from `wwwroot` by default. Open `http://localhost` in a browser to verify the server works.

The page shows "Ferric is ready to serve." when the server works.

> [!tip]
> If you cannot reach the server from another machine, check that the firewall allows connections on the configured port, port 80 by default. If port 80 is in use, change the listen port in `ferric.conf` and update the firewall rules.

## Software bill of materials (SBOM)

An SBOM is a machine-readable inventory of the third-party components in a software product. Ferric builds it from the Rust crates compiled into the binaries.

### Build the SBOM archive

```sh
cargo install cargo-cyclonedx
cargo xtask package sbom
```

An SBOM archive has the same base name as the matching binary archive, with a `-sbom` suffix. The format follows the binary archive: `.tar.gz` for Unix-like systems and `.zip` for Windows.

Examples:

- `ferric-3.0.0-x86_64-unknown-linux-gnu-sbom.tar.gz`
- `ferric-3.0.0-x86_64-pc-windows-msvc-sbom.zip`
- `ferric+fips-3.0.0-x86_64-unknown-linux-gnu-sbom.tar.gz`

The archive is in `dist/`, next to the binary archive.

### Contents of the SBOM archive

Each archive contains one SBOM document per Ferric binary, in two formats:

- `.cdx.json`: CycloneDX in JSON format.
- `.cdx.xml`: CycloneDX in XML format.

Each document lists the third-party Rust crates in the binary with their versions and package URLs (purl). License information appears when the crate declares it.

### Use the SBOM

Software composition analysis tools such as Grype, Trivy, and Dependency-Track can read the SBOM. They match components against vulnerability databases and license policies. Run the scan before you deploy a release.

## Reload the configuration (Unix)

Send `SIGHUP` to the `ferric` process to reload the configuration without a restart:

```sh
kill -HUP $(pidof ferric)
```

For the signals that stop Ferric, see [Stopping the server](/docs/configuration/server/core-directives#stopping-the-server).

## Run as a systemd service

Create `/etc/systemd/system/ferric.service`, with the paths and the user of your installation:

```ini
[Unit]
Description=Ferric web server
After=network.target

[Service]
Type=notify
User=ferric
ExecStart=/usr/sbin/ferric run -c /etc/ferric/ferric.conf
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
```

- With `Type=notify`, Ferric tells systemd when it serves clients, reloads and stops. `systemctl start` waits until Ferric is ready, and `systemctl status` shows if the last reload failed. Use it with `ferric run`, not with `ferric daemon`.
- With `KillMode=mixed`, only Ferric gets the signal to stop. CGI scripts can then complete their responses. systemd ends processes that are still there after Ferric.
- `TimeoutStopSec` isn't necessary, because Ferric tells systemd how long it needs with the configured `shutdown_timeout`.

With systemd 253 or later, you can use `Type=notify-reload` without `ExecReload`. `systemctl reload` then waits until the reload has ended.

## Install as a Windows service

Run this in an elevated PowerShell session:

```powershell
path\to\ferric winservice install -c path\to\ferric.conf
```

Replace `path\to` with the path to the Ferric installation directory.

## Run as a daemon (Unix)

Run Ferric as a background daemon with a PID file:

```sh
./ferric daemon -c ferric.conf --pid-file /var/run/ferric.pid
```

Reload the daemon through its PID file:

```sh
kill -HUP $(cat /var/run/ferric.pid)
```

## Other CLI commands

```sh
./ferric validate -c ferric.conf   # validate configuration without starting
./ferric adapt -c ferric.conf      # output configuration as JSON
```
