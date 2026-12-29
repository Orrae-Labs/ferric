# Ferric Linux installer

Self-extracting shell installer for Linux. It's run as a script in `dist/install.sh` (after building) that boots the installer when run as root.

## Building

```
just installer   # runs `make` in installer/
# or, manually:
make -C installer
```

## Running

```
sudo FERRIC_ARCHIVE_PATH=<archive built with just package> ./dist/install.sh
```

See the [installation guide](../docs/installation/linux/installer.md) for usage.
