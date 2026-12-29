---
title: Installation via Windows installer
description: "Install Ferric 3 on Windows with the setup installer: build it, run the setup wizard, and manage the Windows service."
---

The Windows installer supports x64 and ARM64 on Windows and Windows Server.

## Prerequisites

Before installing Ferric, check that you have:

- Windows 10 or later, or Windows Server 2016 or later.
- Administrator privileges to install the Windows service and modify the system PATH.
- Git, Rust, [`just`](https://just.systems/) and [Inno Setup](https://jrsoftware.org/isinfo.php) to build the installer.

## Building the installer

There is no published installer. Build it on Windows:

```powershell
git clone https://github.com/Orrae-Labs/ferron -b develop-3.x
cd ferron
git submodule update --init --recursive
just build
just package-windows
```

The installer is then in `dist`. Its name depends on the architecture:

- x64: `ferric-<version>-x86_64-pc-windows-msvc-setup.exe`
- ARM64: `ferric-<version>-aarch64-pc-windows-msvc-setup.exe`

> [!note]
> The x64 installer runs in emulation on Windows ARM devices. On ARM64 hardware, the native ARM64 installer performs better.

## Installation steps

### 1. Run the installer

Double-click the `.exe` file to start the setup wizard.

> [!tip]
> If Windows SmartScreen shows a warning, click "More info" and then "Run anyway".

### 2. Follow the setup wizard

1. License agreement: review and accept the terms.
2. Installation directory: Ferric installs to `C:\Program Files\Ferric` by default.
3. Setup options: add Ferric to the system PATH and install it as a Windows service.
4. Ready to install: review the choices and click "Install".

### 3. Finish the installation

Click "Finish" to close the wizard.

### 4. Start the web server

1. Open the Services app (`services.msc`).
2. Find and double-click the `Ferric web server` service.
3. Click Start in the Actions pane.

### 5. Access the web server

Ferric serves content from its `wwwroot` directory by default. Open `http://localhost` in a browser to verify the server works.

The page shows "Ferric is ready to serve." when the server works.

> [!tip]
> If you cannot reach the server from another machine, check that Windows Defender Firewall allows connections on port 80. If port 80 is already in use, change the listen port in `C:\ProgramData\Ferric\ferric.conf` and restart the service.

## File structure

The Windows installer installs these files:

- `C:\Program Files\Ferric\ferric.exe`: main Ferric web server executable.
- `C:\Program Files\Ferric\ferric-fmt.exe`: configuration formatter.
- `C:\Program Files\Ferric\ferric-kdl2ferric.exe`: converts Ferron 2 KDL configurations to Ferric 3 configurations.
- `C:\Program Files\Ferric\ferric-passwd.exe`: generates hashed passwords for the server configuration.
- `C:\Program Files\Ferric\ferric-precompress.exe`: precompresses static files.
- `C:\Program Files\Ferric\ferric-serve.exe`: serves static files with no configuration.

## Managing Ferric as a Windows service

Run these commands in an elevated PowerShell session.

Start the service:

```powershell
Start-Service Ferric
```

Stop the service:

```powershell
Stop-Service Ferric
```

Restart the service:

```powershell
Restart-Service Ferric
```

Reload the configuration by restarting the service:

```powershell
Restart-Service Ferric
```

Check the service status:

```powershell
Get-Service Ferric
```

Uninstall the Windows service before you remove Ferric:

```powershell
Stop-Service Ferric
ferric winservice uninstall
```

## Other CLI commands

Ferric also has commands for configuration files. Run them in Command Prompt or PowerShell:

```cmd
ferric validate -c C:\ProgramData\Ferric\ferric.conf
```

```cmd
ferric adapt -c C:\ProgramData\Ferric\ferric.conf
```
