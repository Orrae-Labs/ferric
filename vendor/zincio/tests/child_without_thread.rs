#![cfg(all(target_os = "linux", feature = "process"))]
//! Dropping a child in a process that can start no more threads.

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

fn used_address_space() -> Option<libc::rlim_t> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let size = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))?;
    let kibibytes: libc::rlim_t = size.trim().trim_end_matches(" kB").parse().ok()?;
    Some(kibibytes * 1024)
}

// Requirement: a drop does not panic, also if no thread can wait for the child.
#[test]
fn a_child_is_dropped_without_a_free_thread() {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let is_thread_refused = runtime.block_on(async {
        let child = Command::new("sleep").arg("0.2").spawn().unwrap();
        // Enough for small allocations, but not for the stack of a thread.
        let previous = limit_address_space(used_address_space().unwrap() + 512 * 1024);
        let refused = std::thread::Builder::new().spawn(|| {}).is_err();
        drop(child);
        limit_address_space(previous);
        refused
    });
    assert!(is_thread_refused);
}
