# Ferric packaging

The files for the packages of Ferric. `cargo xtask package` puts the programs of a release build into a package, which ends up in `dist/` at the repository root:

```bash
cargo build --release
cargo xtask package archive
```

| Command                       | Package                                                                                                             |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `cargo xtask package archive` | `ferric-<version>-<triple>.tar.gz`, or `.zip` for Windows. The installer for Linux installs it.                      |
| `cargo xtask package deb`     | `ferric3_<version>_<arch>.deb`, with the files in `deb/`. Runs `dpkg-deb` in Docker if it is not installed.          |
| `cargo xtask package rpm`     | `ferric3-<version>-1.<arch>.rpm`, with the files in `rpm/`. Runs `rpmbuild` in Docker if it is not installed.        |
| `cargo xtask package sbom`    | `ferric-<version>-<triple>-sbom.tar.gz` (or `.zip`), CycloneDX in JSON and XML. Needs `cargo-cyclonedx`.             |
| `cargo xtask package windows` | `ferric-<version>-<triple>-setup.exe`, with the files in `windows/`. Needs Windows and Inno Setup.                   |

- `--target <triple>` takes the programs that were built with the same `--target`.
- `--fips` is for programs that were built with `--features fips`. The names of these packages have `fips` in them.

## Nix

Nix packaging lives outside this directory, next to the root `flake.nix`. See the [NixOS installation guide](../docs/installation/linux/nixos.md) for usage.

- `nix build .#default` builds the package.
- `cargo xtask nix-pins` sets the revisions of the Git submodules in `nix/package.nix`.
