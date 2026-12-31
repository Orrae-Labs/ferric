# Ferric cross-compilation

Builds of Ferric for Linux targets, on Linux hosts of any distribution. Each build uses the libraries of a sysroot, not those of the host.

## Quick start

```bash
# 1. Create the sysroot, once
cargo xtask sysroot aarch64-unknown-linux-gnu

# 2. Build
cargo xtask cross-build aarch64-unknown-linux-gnu

# 3. Or build with a profile (PGO)
cargo xtask cross-build aarch64-unknown-linux-gnu --pgo
```

The programs, such as `ferric` or `ferric-passwd`, are then in `target/<target>/release`. `cargo xtask cross-build --help` shows all options.

## Prerequisites

### Required

- **Rust toolchain** with `rustup`
- **curl**, **ar** and **xz**: for downloading and unpacking the packages of the sysroot
- **clang** and **lld**
- **bindgen-cli**

### Optional (for PGO)

- **wrk**: HTTP benchmarking tool
- **h2load**: HTTP/2 benchmarking tool. Ferric accepts only post-quantum TLS, so `h2load` and `curl` need OpenSSL 3.5 or newer
- **openssl**: for self-signed TLS certificates
- **llvm-profdata**: for merging PGO profiles
- **curl**: for HTTP/3 (if it supports it), and for all requests to cross-compiled binaries
- **qemu-user**: for running cross-compiled binaries

### Install by distro

**Arch Linux:**

```bash
sudo pacman -S lld clang openssl llvm qemu-user qemu-user-binfmt curl
# h2load and wrk are in AUR if not found:
yay -S nghttp2 wrk
```

**Debian/Ubuntu:**

```bash
sudo apt install lld clang libclang-dev wrk nghttp2-client openssl llvm curl qemu-user
```

**Fedora:**

```bash
sudo dnf install lld clang clang-devel wrk nghttp2-client openssl llvm curl qemu-user
```

## Target Matrix

| Rust Target                      | Libc  | Status    |
| -------------------------------- | ----- | --------- |
| `x86_64-unknown-linux-gnu`       | glibc | Supported |
| `i686-unknown-linux-gnu`         | glibc | Supported |
| `aarch64-unknown-linux-gnu`      | glibc | Supported |
| `armv7-unknown-linux-gnueabihf`  | glibc | Supported |
| `riscv64gc-unknown-linux-gnu`    | glibc | Supported |
| `s390x-unknown-linux-gnu`        | glibc | Supported |
| `powerpc64le-unknown-linux-gnu`  | glibc | Supported |
| `loongarch64-unknown-linux-gnu`  | glibc | Supported |
| `x86_64-unknown-linux-musl`      | musl  | Supported |
| `i686-unknown-linux-musl`        | musl  | Supported |
| `aarch64-unknown-linux-musl`     | musl  | Supported |
| `armv7-unknown-linux-musleabihf` | musl  | Supported |
| `riscv64gc-unknown-linux-musl`   | musl  | Supported |
| `loongarch64-unknown-linux-musl` | musl  | Supported |

## Sysroots

`cargo xtask sysroot` creates `cross-build/sysroots/<target>` from packages that it downloads. `--all` creates the sysroots of all targets, and `--keep` skips those that exist.

- **GNU targets** use the libraries of a Debian release: glibc, libstdc++ and the startup objects of GCC. It is an old release if that has the architecture, so that the programs run on older systems too.
- **musl targets** use the static libraries of Alpine Linux: musl, libc++ and the startup objects of GCC. The programs are static.

## Environment variables

| Variable                 | Meaning                                                                      |
| ------------------------ | ---------------------------------------------------------------------------- |
| `CLANG`, `CLANGXX`       | The compilers, such as `clang-23`                                            |
| `LLVM_AR`, `LLVM_RANLIB` | The tools for static libraries                                               |
| `LLVM_PROFDATA`          | The tool that merges profiles. It must be as new as the LLVM version of Rust. |
| `RUSTFLAGS`              | More flags for the Rust compiler                                             |

## Profile-guided optimization (PGO)

With `--pgo`, the build has 4 steps:

1. Build Ferric with instrumentation.
2. Run it, and send requests to it for a profile.
3. Merge the files of the profile with `llvm-profdata`.
4. Build Ferric again with the profile.

The training sends these requests. `--training-time` sets how long each part with `wrk` and `h2load` takes.

| Requests             | Tool     | Protocol     |
| -------------------- | -------- | ------------ |
| Small static files   | `wrk`    | HTTP/1.1     |
| Large static files   | `wrk`    | HTTP/1.1     |
| Files from the cache | `wrk`    | HTTP/1.1     |
| Reverse proxy        | `wrk`    | HTTP/1.1     |
| Reverse proxy        | `h2load` | HTTP/2 + TLS |
| Reverse proxy        | `curl`   | HTTP/3       |

If the host cannot run the programs of the target, the training runs them with `qemu-user` and sends all requests with `curl`.
