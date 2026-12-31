//! Builds for Linux targets that use the libraries of a sysroot, not those of the host.

mod sysroot;
mod target;
mod train;
pub(crate) mod wrapper;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};
use clap::Args;

use crate::process::{command, output, run};
use crate::workspace::Workspace;
use target::{Libc, Target};

/// Should use less memory, without a large effect on performance.
const MALLOC_CONF: &str = "narenas:2,metadata_thp:auto,dirty_decay_ms:100,muzzy_decay_ms:100";

#[derive(Args)]
pub(crate) struct SysrootOptions {
    /// The targets, such as `x86_64-unknown-linux-gnu`
    #[arg(required_unless_present = "all")]
    targets: Vec<String>,
    /// Create the sysroots of all targets
    #[arg(long, conflicts_with = "targets")]
    all: bool,
    /// Keep a sysroot that exists
    #[arg(long)]
    keep: bool,
}

#[derive(Args)]
pub(crate) struct BuildOptions {
    /// The target, such as `x86_64-unknown-linux-gnu`
    target: String,
    /// Optimize with a profile of a training run. Needs `wrk`, `h2load`, `curl`, `openssl`
    /// and `llvm-profdata`, and `qemu-user` for a target that the host cannot run.
    #[arg(long)]
    pgo: bool,
    /// Build with the FIPS module
    #[arg(long)]
    fips: bool,
    /// Build with the `dev` profile
    #[arg(long)]
    debug: bool,
    /// How long each part of the training takes
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    training_time: u32,
    /// The first of 3 ports for the training
    #[arg(long, default_value_t = 18080)]
    training_port: u16,
}

struct Build<'a> {
    root: &'a Path,
    target: &'static Target,
    options: &'a BuildOptions,
    environment: Vec<(String, OsString)>,
    rustflags: String,
}

pub(crate) fn prepare_sysroots(root: &Path, options: &SysrootOptions) -> anyhow::Result<()> {
    let targets = if options.all {
        target::ALL.iter().collect()
    } else {
        options
            .targets
            .iter()
            .map(|triple| Target::find(triple))
            .collect::<anyhow::Result<Vec<_>>>()?
    };
    for target in targets {
        let directory = sysroot_directory(root, target);
        if options.keep && directory.exists() {
            eprintln!("{} exists", directory.display());
            continue;
        }
        sysroot::create(target, &directory)
            .with_context(|| format!("cannot create the sysroot of {}", target.triple))?;
    }
    Ok(())
}

pub(crate) fn build(root: &Path, options: &BuildOptions) -> anyhow::Result<()> {
    let target = Target::find(&options.target)?;
    let sysroot = sysroot_directory(root, target);
    if !sysroot.exists() {
        bail!(
            "there is no sysroot, create it with `cargo xtask sysroot {}`",
            target.triple
        );
    }
    let installed = output(command("rustup", root).args(["target", "list", "--installed"]))?;
    if !installed.lines().any(|line| line == target.triple) {
        run(command("rustup", root).args(["target", "add", target.triple]))?;
    }

    let mut build = Build {
        root,
        target,
        options,
        environment: vec![(
            "JEMALLOC_SYS_WITH_MALLOC_CONF".to_owned(),
            MALLOC_CONF.into(),
        )],
        rustflags: env::var("RUSTFLAGS").unwrap_or_default(),
    };
    match target.libc {
        Libc::Gnu { gcc, .. } => build.use_gnu_sysroot(&sysroot, gcc)?,
        Libc::Musl { .. } => build.use_musl_sysroot(&sysroot)?,
    }

    let programs = Workspace::load(root)?
        .target_directory
        .join(target.triple)
        .join(if options.debug { "debug" } else { "release" });
    if options.pgo {
        build.run_with_profile(&programs, &sysroot)?;
    } else {
        build.run("")?;
    }
    eprintln!("the programs are in {}", programs.display());
    Ok(())
}

fn sysroot_directory(root: &Path, target: &Target) -> PathBuf {
    root.join("cross-build/sysroots").join(target.triple)
}

impl Build<'_> {
    fn use_gnu_sysroot(&mut self, sysroot: &Path, gcc: &str) -> anyhow::Result<()> {
        let gcc_directory = sysroot::gnu_gcc_directory(sysroot, gcc)?;
        let args = [
            format!("--sysroot={}", sysroot.display()),
            format!("--target={}", self.target.clang_triple()),
            format!("--gcc-install-dir={}", gcc_directory.display()),
        ];
        self.use_clang(sysroot, &args)?;

        // aws-lc has the assembly for POWER8 only if the processor has the name `powerpc64le`,
        // but CMake finds `ppc64`
        if self.target.triple.starts_with("powerpc64le") {
            let toolchain = sysroot.join("toolchain.cmake");
            let bin = wrapper::directory(sysroot);
            fs::write(
                &toolchain,
                format!(
                    "set(CMAKE_SYSTEM_NAME Linux)\n\
                     set(CMAKE_SYSTEM_PROCESSOR powerpc64le)\n\
                     set(CMAKE_C_COMPILER \"{cc}\")\n\
                     set(CMAKE_CXX_COMPILER \"{cxx}\")\n\
                     set(CMAKE_ASM_COMPILER \"{cc}\")\n",
                    cc = bin.join("cc").display(),
                    cxx = bin.join("cxx").display()
                ),
            )?;
            self.set("CMAKE_TOOLCHAIN_FILE", toolchain);
        }
        Ok(())
    }

    fn use_musl_sysroot(&mut self, sysroot: &Path) -> anyhow::Result<()> {
        let libraries = sysroot.join("lib");
        let rust_libraries = output(command("rustc", self.root).args([
            "--print",
            "target-libdir",
            "--target",
            self.target.triple,
        ]))?;
        fs::copy(
            Path::new(rust_libraries.trim_end()).join("self-contained/libunwind.a"),
            libraries.join("libunwind.a"),
        )
        .context("cannot copy libunwind.a of Rust")?;
        // Rust links with `-lgcc_s`, which is a shared library that a static program cannot use
        fs::write(
            libraries.join("libgcc_s.so"),
            "INPUT(libgcc.a libunwind.a)\n",
        )?;

        let args = [
            format!("--sysroot={}", sysroot.display()),
            format!("--target={}", self.target.clang_triple()),
            format!("-L{}", libraries.display()),
        ];
        self.use_clang(sysroot, &args)?;
        let include = sysroot.join("include");
        self.set(
            "CXXFLAGS",
            format!(
                "-nostdinc++ -isystem {0}/c++/v1 -isystem {0}",
                include.display()
            ),
        );
        self.set("CXXSTDLIB", "c++");
        // The `libc` crate assumes an older musl, where `time_t` of 32-bit targets has 32 bits
        self.environment
            .push(("CARGO_CFG_LIBC_UNSTABLE_MUSL_V1_2".to_owned(), "1".into()));
        self.rustflags
            .push_str(" -Clink-self-contained=no -Clink-arg=-lc++abi -Ctarget-feature=+crt-static");
        Ok(())
    }

    fn use_clang(&mut self, sysroot: &Path, args: &[String]) -> anyhow::Result<()> {
        let program = |variable: &str, default: &str| {
            env::var(variable).unwrap_or_else(|_missing| default.to_owned())
        };
        let cc = wrapper::create(sysroot, "cc", &program("CLANG", "clang"), args)?;
        let cxx = wrapper::create(sysroot, "cxx", &program("CLANGXX", "clang++"), args)?;
        let linker = format!(
            "CARGO_TARGET_{}_LINKER",
            self.target.triple.replace('-', "_").to_uppercase()
        );
        self.environment.push((linker, cc.clone().into()));
        self.set("CC", cc);
        self.set("CXX", cxx);
        self.set("AR", program("LLVM_AR", "llvm-ar"));
        self.set("RANLIB", program("LLVM_RANLIB", "llvm-ranlib"));
        self.set(
            "BINDGEN_EXTRA_CLANG_ARGS",
            format!(
                "{} -I{1}/include -I{1}/usr/include",
                args.join(" "),
                sysroot.display()
            ),
        );
        Ok(())
    }

    /// Sets a variable that the `cc`, `cmake` and `bindgen` crates read, for this target alone.
    fn set(&mut self, name: &str, value: impl Into<OsString>) {
        let name = format!("{name}_{}", self.target.triple.replace('-', "_"));
        self.environment.push((name, value.into()));
    }

    fn run(&self, rustflags: &str) -> anyhow::Result<()> {
        let mut cargo = command("cargo", self.root);
        cargo
            .args(["build", "--locked", "--target", self.target.triple])
            .envs(self.environment.iter().map(|(name, value)| (name, value)))
            .env("RUSTFLAGS", format!("{} {rustflags}", self.rustflags));
        if !self.options.debug {
            cargo.arg("--release");
        }
        if self.options.fips {
            cargo.args(["--features", "fips"]);
        }
        run(&mut cargo)
    }

    fn run_with_profile(&self, programs: &Path, sysroot: &Path) -> anyhow::Result<()> {
        let profiles = tempfile::Builder::new().prefix("ferric-pgo-").tempdir()?;
        let mut instrument = format!("-Cprofile-generate={}", profiles.path().display());
        if self.target.triple.starts_with("s390x") {
            let object = profiles.path().join("profiler_init_fix.o");
            run(Command::new(wrapper::directory(sysroot).join("cc"))
                .arg("-c")
                .arg(self.root.join("cross-build/profiler_init_fix.c"))
                .arg("-o")
                .arg(&object))?;
            instrument = format!("{instrument} -Clink-arg={}", object.display());
        }
        self.run(&instrument)?;

        train::run(&train::Options {
            root: self.root,
            ferric: &programs.join("ferric"),
            emulator: self.target.emulator(),
            sysroot,
            profiles: profiles.path(),
            seconds: self.options.training_time,
            port: self.options.training_port,
        })?;

        let merged = profiles.path().join("merged.profdata");
        let profdata =
            env::var("LLVM_PROFDATA").unwrap_or_else(|_missing| "llvm-profdata".to_owned());
        run(command(&profdata, self.root)
            .arg("merge")
            .arg("--output")
            .arg(&merged)
            .arg(profiles.path()))?;
        self.run(&format!("-Cprofile-use={}", merged.display()))
    }
}
