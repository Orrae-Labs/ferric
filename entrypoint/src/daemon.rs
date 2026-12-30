//! Unix daemon module for running the web server as a background service.
//!
//! This module provides functionality to daemonize the process using `fork` and `setsid`,
//! manage PID files, and handle Unix signals (SIGINT, SIGTERM, SIGHUP) for graceful shutdown
//! and reload.

#![cfg(unix)]

use std::fs;
use std::io::ErrorKind;
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use ferric_core::{log_debug, log_info, log_warn};
use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;

/// Detaches the process from its terminal: fork, `setsid`, then fork again so
/// the daemon is not a session leader and cannot reacquire a controlling
/// terminal. The daemon keeps the umask, and its standard streams point at
/// `/dev/null`.
///
/// Returns which of the three processes the caller now is. Only
/// [`ForkRole::Daemon`] should go on to run the server; the other two should
/// return without doing anything else.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn daemonize() -> Result<ForkRole> {
    use nix::unistd;

    match fork_process()? {
        unistd::ForkResult::Parent { child } => {
            log_debug!(
                "Parent process (PID {}) forking daemon, child PID: {}",
                unistd::getpid(),
                child
            );
            return Ok(ForkRole::Parent);
        }
        unistd::ForkResult::Child => {}
    }

    unistd::setsid().context("Failed to create new session")?;
    log_debug!("Created new session, SID: {}", unistd::getsid(None)?);

    match fork_process()? {
        unistd::ForkResult::Parent { child } => {
            log_debug!(
                "First child (PID {}) exiting, daemon PID: {}",
                unistd::getpid(),
                child
            );
            return Ok(ForkRole::SessionLeader);
        }
        unistd::ForkResult::Child => {}
    }

    redirect_standard_fds_to_dev_null()?;

    log_info!("Daemon process started, PID: {}", unistd::getpid());

    Ok(ForkRole::Daemon)
}

/// Which process the caller is after [`daemonize`].
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ForkRole {
    /// The original process; the daemon now runs in the background.
    Parent,
    /// The intermediate child that led the new session; it only existed to fork again.
    SessionLeader,
    /// The daemon process that runs the server.
    Daemon,
}

fn fork_process() -> Result<nix::unistd::ForkResult> {
    // SAFETY: `daemonize` runs before Ferric starts a thread: the runtimes, the
    // signal handler and the watcher of the configuration start in the daemon. Only
    // jemalloc can have threads of its own, and it takes and releases its locks around
    // a fork with `pthread_atfork`. So the child inherits no lock of another thread.
    #[expect(
        unsafe_code,
        reason = "`fork` is unsafe in nix and has no safe wrapper"
    )]
    let result = unsafe { nix::unistd::fork() };
    Ok(result?)
}

fn redirect_standard_fds_to_dev_null() -> Result<()> {
    use nix::fcntl::{OFlag, open};
    use nix::sys::stat::Mode;
    use nix::unistd::{dup2_stderr, dup2_stdin, dup2_stdout};

    let devnull =
        open("/dev/null", OFlag::O_RDWR, Mode::empty()).context("Failed to open /dev/null")?;

    dup2_stdin(&devnull).context("Failed to redirect stdin")?;
    dup2_stdout(&devnull).context("Failed to redirect stdout")?;
    dup2_stderr(&devnull).context("Failed to redirect stderr")?;

    // Close the original fd if it's not 0, 1, or 2. If it is one of them, it now
    // serves as that stdio slot, so give up ownership instead of closing it.
    if devnull.as_raw_fd() > 2 {
        drop(devnull);
    } else {
        let _kept_as_stdio = devnull.into_raw_fd();
    }

    Ok(())
}

/// The PID file of this process. It is removed when this is dropped.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PidFile {
    path: PathBuf,
}

impl PidFile {
    /// # Errors
    ///
    /// Returns an error if the file or its directory cannot be created or written.
    pub(crate) fn create(path: &str) -> Result<Self> {
        let pid = nix::unistd::getpid();
        let pid_file = Self {
            path: PathBuf::from(path),
        };
        if let Some(parent) = pid_file.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create PID file directory: {path}"))?;
        }
        fs::write(&pid_file.path, format!("{pid}\n"))
            .with_context(|| format!("Failed to write PID file: {path}"))?;
        log_info!("PID file written: {} (PID: {})", path, pid);
        Ok(pid_file)
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        let path = self.path.display();
        match fs::remove_file(&self.path) {
            Ok(()) => log_debug!("PID file removed: {}", path),
            Err(error) => log_warn!("Failed to remove PID file: {path}: {error}"),
        }
    }
}

/// Whether the PID file at `path` is there and names a running process.
///
/// # Errors
///
/// Returns an error if the file cannot be read or holds no PID.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_pid_file(path: &str) -> Result<bool> {
    let content = match fs::read_to_string(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        content => content.with_context(|| format!("Failed to read PID file: {path}"))?,
    };
    // `kill` would take 0 and negative numbers for groups of processes.
    let pid: NonZeroU32 = content
        .trim()
        .parse()
        .with_context(|| format!("Invalid PID in file: {path}"))?;
    let Ok(pid) = i32::try_from(pid.get()) else {
        return Ok(false);
    };
    // The signal 0 only tells whether there is such a process.
    match kill(Pid::from_raw(pid), None) {
        // `EPERM`: it belongs to another user.
        Ok(()) | Err(Errno::EPERM) => Ok(true),
        Err(Errno::ESRCH) => Ok(false),
        Err(error) => Err(anyhow::anyhow!("Failed to check process {pid}: {error}")),
    }
}

/// Set up Unix signal handlers for graceful shutdown and reload.
///
/// This function spawns a thread that listens for SIGINT, SIGTERM and SIGHUP signals:
/// - SIGINT and SIGTERM trigger a graceful shutdown (cancels `SHUTDOWN_TOKEN`)
/// - SIGHUP triggers a configuration reload (cancels `RELOAD_TOKEN`)
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn setup_signal_handlers() -> Result<()> {
    use ferric_core::shutdown::{RELOAD_TOKEN, SHUTDOWN_TOKEN};
    use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])
        .context("Failed to set up signal handlers for SIGINT, SIGTERM and SIGHUP")?;
    std::thread::spawn(move || {
        for signal in signals.forever() {
            match signal {
                SIGTERM => {
                    log_debug!("Received SIGTERM, initiating graceful shutdown");
                    SHUTDOWN_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                SIGINT => {
                    log_debug!("Received SIGINT, initiating graceful shutdown");
                    SHUTDOWN_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                SIGHUP => {
                    log_debug!("Received SIGHUP, initiating configuration reload");
                    RELOAD_TOKEN
                        .swap(Arc::new(tokio_util::sync::CancellationToken::new()))
                        .cancel();
                }
                other => log_debug!("Ignoring unexpected signal {}", other),
            }
        }
    });

    log_debug!("Signal handlers installed for SIGINT, SIGTERM and SIGHUP");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestFile {
        path: String,
        _dir: tempfile::TempDir,
    }

    impl TestFile {
        fn in_fresh_dir() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ferric.pid").to_str().unwrap().to_owned();
            Self { path, _dir: dir }
        }

        fn containing(content: &str) -> Self {
            let pid_file = Self::in_fresh_dir();
            fs::write(&pid_file.path, content).unwrap();
            pid_file
        }
    }

    // Requirement: the PID file is there exactly as long as the server runs.
    #[test]
    fn a_pid_file_lives_as_long_as_its_owner() {
        let file = TestFile::in_fresh_dir();
        let pid_file = PidFile::create(&file.path).unwrap();
        assert_eq!(
            fs::read_to_string(&file.path).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert!(check_pid_file(&file.path).unwrap());
        drop(pid_file);
        assert!(!std::path::Path::new(&file.path).exists());
    }

    #[test]
    fn missing_pid_file_is_not_a_running_daemon() {
        let pid_file = TestFile::in_fresh_dir();
        assert!(!check_pid_file(&pid_file.path).unwrap());
    }

    #[test]
    fn pid_of_no_process_is_not_a_running_daemon() {
        let running = TestFile::containing(&std::process::id().to_string());
        assert!(check_pid_file(&running.path).unwrap());

        // No process can have this PID: Linux caps pid_max at 2^22
        // (PID_MAX_LIMIT), and macOS and FreeBSD stop at 99999.
        let no_process = TestFile::containing(&i32::MAX.to_string());
        assert!(!check_pid_file(&no_process.path).unwrap());
    }

    #[test]
    fn malformed_pid_is_refused() {
        let valid = TestFile::containing(&format!(" {}\n", std::process::id()));
        assert!(check_pid_file(&valid.path).unwrap());

        // `kill` accepts the numbers, but they name groups of processes.
        for content in ["ferric\n", "0", "-1", ""] {
            let malformed = TestFile::containing(content);
            let error = check_pid_file(&malformed.path).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("Invalid PID in file: {}", malformed.path)
            );
        }
    }
}
