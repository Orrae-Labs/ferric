#![cfg(all(target_os = "linux", feature = "process"))]
//! Children in a process that can start no more threads.

use zincio::process::{Command, Stdio};
use zincio::RuntimeBuilder;

/// Sets how many bytes of address space the process may use, and returns the previous limit.
fn limit_address_space(bytes: libc::rlim_t) -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // SAFETY: `limit` is valid for writes during the call.
    let result = unsafe { libc::getrlimit(libc::RLIMIT_AS, &raw mut limit) };
    assert_eq!(result, 0);
    let previous = std::mem::replace(&mut limit.rlim_cur, bytes);
    #[expect(
        unsafe_code,
        reason = "system call through libc, which has no safe wrapper"
    )]
    // SAFETY: `limit` is valid for reads during the call.
    let result = unsafe { libc::setrlimit(libc::RLIMIT_AS, &raw const limit) };
    assert_eq!(result, 0);
    previous
}

/// Takes the descriptors that are left, so that no pidfd can be opened.
fn use_all_descriptors() -> Vec<std::fs::File> {
    std::iter::from_fn(|| std::fs::File::open("/dev/null").ok()).collect()
}

/// Threads that keep others from starting, until the drop ends them.
struct AllThreads(Vec<std::thread::JoinHandle<()>>);

impl AllThreads {
    /// Starts threads until the system refuses one. Without enough address space for a stack, these
    /// are as many as the ended threads that left theirs to be used again.
    fn use_all() -> Self {
        Self(
            std::iter::from_fn(|| std::thread::Builder::new().spawn(std::thread::park).ok())
                .collect(),
        )
    }
}

impl Drop for AllThreads {
    fn drop(&mut self) {
        for thread in self.0.drain(..) {
            thread.thread().unpark();
            let _a_parked_thread_does_not_panic = thread.join();
        }
    }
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
    other_tasks_run_while_many_children_do();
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
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 0.2; exit 7"]);
        let mut waited = command.spawn().unwrap();
        let dropped = command.spawn().unwrap();
        let process = std::path::PathBuf::from(format!("/proc/{}", dropped.id()));
        // Enough for small allocations, but not for the stack of a thread.
        let address_space = used_address_space() + 512 * 1024;
        let descriptors = use_all_descriptors();
        let previous = limit_address_space(address_space);
        let threads = AllThreads::use_all();
        drop(dropped);
        let status = waited.wait().await;
        limit_address_space(previous);
        drop(descriptors);
        drop(threads);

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
    runtime.block_on(async {
        let child = Command::new("sleep").arg("0.2").spawn().unwrap();
        // Enough for small allocations, but not for the stack of a thread.
        let previous = limit_address_space(used_address_space() + 512 * 1024);
        let threads = AllThreads::use_all();
        drop(child);
        limit_address_space(previous);
        drop(threads);
    });
}

// Requirement: how long another task waits for its turn does not depend on the number of children.
#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and the caller is a test"
)]
fn other_tasks_run_while_many_children_do() {
    const CHILDREN: usize = 50;
    const TURNS: usize = 5;
    // A turn needs 10 ms, and it would need 500 ms if each child added its own pause.
    const LONGEST: std::time::Duration = std::time::Duration::from_secs(1);

    let runtime = RuntimeBuilder::new().enable_timer(false).build().unwrap();
    runtime.block_on(async {
        let (children, inputs): (Vec<_>, Vec<_>) = (0..CHILDREN)
            .map(|_| {
                let mut command = Command::new("cat");
                let mut child = command.stdin(Stdio::piped()).spawn().unwrap();
                let input = child.stdin.take().unwrap();
                (child, input)
            })
            .unzip();
        let processes: Vec<_> = children
            .iter()
            .map(|child| std::path::PathBuf::from(format!("/proc/{}", child.id())))
            .collect();
        let address_space = used_address_space() + 512 * 1024;
        let descriptors = use_all_descriptors();
        let previous = limit_address_space(address_space);
        let threads = AllThreads::use_all();
        drop(children);
        // The reaper and its tasks get the children.
        yield_times(TURNS).await;
        let start = std::time::Instant::now();
        yield_times(TURNS).await;
        let elapsed = start.elapsed();
        limit_address_space(previous);
        drop(descriptors);
        drop(threads);

        assert!(processes.iter().all(|process| process.exists()));
        assert!(elapsed < LONGEST, "{TURNS} turns took {elapsed:?}");
        drop(inputs);
        let start = std::time::Instant::now();
        while processes.iter().any(|process| process.exists()) {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "a zombie is left"
            );
            yield_times(1).await;
        }
    });
}

async fn yield_times(times: usize) {
    let mut left = times;
    std::future::poll_fn(|cx| {
        if left == 0 {
            return std::task::Poll::Ready(());
        }
        left -= 1;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await;
}
