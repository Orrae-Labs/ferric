#![cfg(all(unix, feature = "process"))]
//! A main future that is always ready, next to tasks that wait for I/O.

use std::cell::Cell;
use std::io::Write;
use std::rc::Rc;
use std::time::{Duration, Instant};

use zincio::io::AsyncRead;
use zincio::net::UnixStream;
use zincio::{DriverKind, RuntimeBuilder};

/// Lets the runtime go on once, and is ready again at once.
async fn yield_once() {
    let mut has_yielded = false;
    std::future::poll_fn(|cx| {
        if has_yielded {
            return std::task::Poll::Ready(());
        }
        has_yielded = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await;
}

/// Returns whether a task gets the data of a peer while the main future is busy.
///
/// With `wakes_a_task`, the main future gives another task something to do in each turn.
#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and the caller is a test"
)]
fn a_task_reads(driver: fn() -> DriverKind, has_timer: bool, wakes_a_task: bool) -> Option<bool> {
    const PATIENCE: Duration = Duration::from_secs(10);

    let runtime = RuntimeBuilder::new()
        .driver(driver())
        .enable_timer(has_timer)
        .build()
        .ok()?;
    Some(runtime.block_on(async move {
        let (ours, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut ours = UnixStream::from_std(ours).unwrap();
        let has_read = Rc::new(Cell::new(false));
        let reader_has_read = Rc::clone(&has_read);
        drop(zincio::spawn(async move {
            let (result, _) = ours.read(vec![0; 1]).await;
            reader_has_read.set(result.unwrap() == 1);
        }));
        let (work, next_work) = async_channel::unbounded::<()>();
        drop(zincio::spawn(async move {
            while next_work.recv().await.is_ok() {}
        }));
        // The reader waits by the time the data comes.
        for _ in 0..10 {
            yield_once().await;
        }
        peer.write_all(b"!").unwrap();

        let start = Instant::now();
        while !has_read.get() && start.elapsed() < PATIENCE {
            if wakes_a_task {
                work.try_send(()).unwrap();
            }
            yield_once().await;
        }
        has_read.get()
    }))
}

// Requirement: tasks get their I/O also while the future of `block_on` is always ready.
#[test]
fn a_busy_main_future_does_not_keep_tasks_from_their_io() {
    for driver in [|| DriverKind::Mio, || DriverKind::IoUring] {
        for has_timer in [true, false] {
            for wakes_a_task in [true, false] {
                let has_read = a_task_reads(driver, has_timer, wakes_a_task);
                assert_ne!(
                    has_read,
                    Some(false),
                    "timer {has_timer}, wakes a task {wakes_a_task}"
                );
            }
        }
    }
}
