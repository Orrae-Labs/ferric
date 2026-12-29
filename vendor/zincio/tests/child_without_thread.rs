#![cfg(all(target_os = "linux", feature = "process"))]
//! Children in a process that can start no more threads.

use zincio::process::Command;
use zincio::RuntimeBuilder;

/// Sets how many bytes of address space the process may use, and returns the previous limit.
fn limit_address_space(bytes: libc::rlim_t) -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is valid for reads and writes during the calls.
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_AS, &raw mut limit), 0);
        let previous = std::mem::replace(&mut limit.rlim_cur, bytes);
        assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &raw const limit), 0);
        previous
    }
}

/// Takes the descriptors that are left, so that no pidfd can be opened.
fn use_all_descriptors() -> Vec<std::fs::File> {
    std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect()
}

#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and the caller is a test"
)]
fn used_address_space() -> libc::rlim_t {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let size = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .unwrap();
    let kibibytes: libc::rlim_t = size.trim().trim_end_matches(" kB").parse().unwrap();
    kibibytes * 1024
}

// Requirement: a child is reaped and `wait` returns its status, also if there is no thread and no
// pidfd for this. A drop does not panic then.
//
// One test, as the limits are those of the process.
#[test]
fn children_are_reaped_without_a_free_thread() {
    a_child_is_dropped_without_a_free_thread();
    for has_timer in [true, false] {
        a_wait_ends_without_a_free_thread(has_timer);
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and the caller is a test"
)]
fn a_wait_ends_without_a_free_thread(has_timer: bool) {
    let runtime = RuntimeBuilder::new()
        .enable_timer(has_timer)
        .build()
        .unwrap();
    runtime.block_on(async {
        // Starts what the runtime needs for children.
        let mut first = Command::new("true").spawn().unwrap();
        assert!(first.wait().await.unwrap().success());

        let mut command = Command::new("sh");
        command.args(["-c", "sleep 0.2; exit 7"]);
        let mut waited = command.spawn().unwrap();
        let dropped = command.spawn().unwrap();
        let process = std::path::PathBuf::from(format!("/proc/{}", dropped.id()));
        // Enough for small allocations, but not for the stack of a thread.
        let address_space = used_address_space() + 512 * 1024;
        let descriptors = use_all_descriptors();
        let previous = limit_address_space(address_space);
        let is_refused = std::thread::Builder::new().spawn(|| {}).is_err();
        drop(dropped);
        let status = waited.wait().await;
        limit_address_space(previous);
        drop(descriptors);

        assert!(is_refused);
        assert_eq!(status.unwrap().code(), Some(7));
        let start = std::time::Instant::now();
        while process.exists() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "a zombie is left"
            );
            let mut other = Command::new("true").spawn().unwrap();
            assert!(other.wait().await.unwrap().success());
        }
    });
}

#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and the caller is a test"
)]
fn a_child_is_dropped_without_a_free_thread() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let is_thread_refused = runtime.block_on(async {
        let child = Command::new("sleep").arg("0.2").spawn().unwrap();
        // Enough for small allocations, but not for the stack of a thread.
        let previous = limit_address_space(used_address_space() + 512 * 1024);
        let refused = std::thread::Builder::new().spawn(|| {}).is_err();
        drop(child);
        limit_address_space(previous);
        refused
    });
    assert!(is_thread_refused);
}
