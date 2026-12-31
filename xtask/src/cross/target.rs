use std::env;

use anyhow::Context;

pub(crate) struct Target {
    pub(crate) triple: &'static str,
    pub(crate) libc: Libc,
}

pub(crate) enum Libc {
    /// The libraries of a Debian release: the oldest one that has the architecture, so that the
    /// programs run on older systems too
    Gnu {
        debian_architecture: &'static str,
        suite: &'static str,
        gcc: &'static str,
    },
    /// The static libraries of Alpine Linux
    Musl { alpine_architecture: &'static str },
}

const fn gnu(
    triple: &'static str,
    debian_architecture: &'static str,
    suite: &'static str,
    gcc: &'static str,
) -> Target {
    Target {
        triple,
        libc: Libc::Gnu {
            debian_architecture,
            suite,
            gcc,
        },
    }
}

const fn musl(triple: &'static str, alpine_architecture: &'static str) -> Target {
    Target {
        triple,
        libc: Libc::Musl {
            alpine_architecture,
        },
    }
}

pub(crate) const ALL: [Target; 14] = [
    gnu("x86_64-unknown-linux-gnu", "amd64", "bullseye", "10"),
    gnu("i686-unknown-linux-gnu", "i386", "bullseye", "10"),
    gnu("aarch64-unknown-linux-gnu", "arm64", "bullseye", "10"),
    gnu("armv7-unknown-linux-gnueabihf", "armhf", "bullseye", "10"),
    gnu("riscv64gc-unknown-linux-gnu", "riscv64", "trixie", "12"),
    gnu("s390x-unknown-linux-gnu", "s390x", "bookworm", "11"),
    gnu("powerpc64le-unknown-linux-gnu", "ppc64el", "bookworm", "11"),
    gnu("loongarch64-unknown-linux-gnu", "loong64", "forky", "14"),
    musl("x86_64-unknown-linux-musl", "x86_64"),
    musl("i686-unknown-linux-musl", "x86"),
    musl("aarch64-unknown-linux-musl", "aarch64"),
    musl("armv7-unknown-linux-musleabihf", "armv7"),
    musl("riscv64gc-unknown-linux-musl", "riscv64"),
    musl("loongarch64-unknown-linux-musl", "loongarch64"),
];

impl Target {
    pub(crate) fn find(triple: &str) -> anyhow::Result<&'static Self> {
        const TARGETS: &[Target] = &ALL;
        TARGETS
            .iter()
            .find(|target| target.triple == triple)
            .with_context(|| {
                let known: Vec<_> = TARGETS.iter().map(|target| target.triple).collect();
                format!("unknown target {triple}, use one of: {}", known.join(", "))
            })
    }

    /// Clang does not know the architecture `riscv64gc`.
    pub(crate) fn clang_triple(&self) -> String {
        self.triple.replace("riscv64gc", "riscv64")
    }

    /// The program of `qemu-user` that runs programs for this target, if the host cannot.
    pub(crate) fn emulator(&self) -> Option<&'static str> {
        let architecture = self.triple.split('-').next()?;
        let (host_name, emulator) = match architecture {
            "i686" => ("x86", "qemu-i386"),
            "armv7" => ("arm", "qemu-arm"),
            "riscv64gc" => ("riscv64", "qemu-riscv64"),
            "powerpc64le" => ("powerpc64", "qemu-ppc64le"),
            "aarch64" => ("aarch64", "qemu-aarch64"),
            "s390x" => ("s390x", "qemu-s390x"),
            "loongarch64" => ("loongarch64", "qemu-loongarch64"),
            _ => ("x86_64", "qemu-x86_64"),
        };
        (env::consts::ARCH != host_name).then_some(emulator)
    }
}
