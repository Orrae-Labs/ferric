#![cfg(all(target_os = "linux", feature = "fs", feature = "time"))]
//! What the kernel still works on must stay valid, and what it finishes must reach its task.

use std::future::{poll_fn, Future};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use zincio::io::{AsyncRead, AsyncReadPoll, AsyncWrite, AsyncWritePoll, IoBuf, IoBufMut};
use zincio::net::{PollUnixStream, TcpListener, TcpStream};
use zincio::time::{sleep, timeout};
use zincio::{DriverKind, Runtime, RuntimeBuilder};

const SOON: Duration = Duration::from_millis(20);
const TOO_LONG: Duration = Duration::from_secs(5);

/// `None` if the system has no `io_uring`.
fn runtime() -> Option<Runtime> {
    runtime_with(DriverKind::IoUring)
}

fn runtime_with(driver: DriverKind) -> Option<Runtime> {
    RuntimeBuilder::new()
        .enable_timer(true)
        .enable_fs_offload(false)
        .driver(driver)
        .build()
        .ok()
}

/// Polls `operation`, which cannot finish at once, for the first time.
async fn begin<F: Future>(operation: &mut Pin<Box<F>>) {
    poll_fn(|cx| {
        assert!(operation.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}

/// A connection of the runtime, and the client.
#[expect(
    clippy::unwrap_used,
    reason = "a test without its fixture cannot run, and every caller is a test"
)]
fn connection() -> (TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    (TcpStream::from_std(server).unwrap(), client)
}

/// A directory of one test, which is removed at its end.
struct Directory(PathBuf);

impl Directory {
    #[expect(
        clippy::unwrap_used,
        reason = "a test without its fixture cannot run, and every caller is a test"
    )]
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("zincio-{name}-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _best_effort = std::fs::remove_dir_all(&self.0);
    }
}

#[expect(
    clippy::unwrap_used,
    reason = "a failed step must fail the test, and every caller is a test"
)]
fn open_descriptors_of(path: &Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target == path)
        .count()
}

/// A buffer that drops `T` when it is freed.
struct Tracked<T> {
    bytes: Vec<u8>,
    _dropped_with_it: T,
}

impl<T> Tracked<T> {
    fn new(dropped_with_it: T) -> Self {
        Self {
            bytes: vec![0; 64],
            _dropped_with_it: dropped_with_it,
        }
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: each method passes on what the vector says, which fulfills the contract itself.
unsafe impl<T: Send + 'static> IoBuf for Tracked<T> {
    fn as_buf_ptr(&self) -> *const u8 {
        self.bytes.as_buf_ptr()
    }

    fn buf_len(&self) -> usize {
        self.bytes.buf_len()
    }

    fn buf_capacity(&self) -> usize {
        self.bytes.buf_capacity()
    }
}

#[expect(
    unsafe_code,
    reason = "the operations need a promise about the memory of the buffer"
)]
// SAFETY: as for `IoBuf`.
unsafe impl<T: Send + 'static> IoBufMut for Tracked<T> {
    fn as_buf_mut_ptr(&mut self) -> *mut u8 {
        self.bytes.as_buf_mut_ptr()
    }

    unsafe fn set_buf_init(&mut self, len: usize) {
        // SAFETY: the caller promises the same for this buffer.
        unsafe { self.bytes.set_buf_init(len) }
    }
}

// Requirement: a write that is given up must not go to the connection that gets the number of the
// closed descriptor.
#[test]
fn a_dropped_write_reaches_no_other_connection() {
    let Some(runtime) = runtime() else { return };
    runtime.block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let _alice = std::net::TcpStream::connect(address).unwrap();
        let (for_alice, _) = listener.accept().unwrap();
        let mut bob = std::net::TcpStream::connect(address).unwrap();
        let mut for_alice = TcpStream::from_std(for_alice).unwrap();
        let number = for_alice.as_raw_fd();

        let mut write = Box::pin(for_alice.write(b"for alice".to_vec()));
        begin(&mut write).await;
        drop(write);
        drop(for_alice);
        // Other tests open descriptors too, so take the number by force.
        let (for_bob, _) = listener.accept().unwrap();
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: if somebody else has the number by now, `F_DUPFD` picks a higher one.
        let copy = unsafe { libc::fcntl(for_bob.as_raw_fd(), libc::F_DUPFD_CLOEXEC, number) };
        assert!(copy >= number);

        sleep(SOON).await;
        #[expect(
            unsafe_code,
            reason = "system call through libc, which has no safe wrapper"
        )]
        // SAFETY: `copy` was opened above and is not used after this.
        unsafe {
            libc::close(copy)
        };
        bob.set_nonblocking(true).unwrap();
        let received = bob.read(&mut [0; 16]);
        assert_eq!(received.unwrap_err().kind(), ErrorKind::WouldBlock);
    });
}

// Requirement: a client that connects while an accept is given up is served by the next one.
#[test]
fn a_dropped_accept_hands_on_its_client() {
    let Some(runtime) = runtime() else { return };
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        // The client is there before the accept is dropped,
        let mut accept = Box::pin(listener.accept());
        begin(&mut accept).await;
        let early = std::net::TcpStream::connect(address).unwrap();
        sleep(SOON).await;
        drop(accept);
        let (_, peer) = timeout(TOO_LONG, listener.accept()).await.unwrap().unwrap();
        assert_eq!(peer, early.local_addr().unwrap());

        // or it comes after that.
        let mut accept = Box::pin(listener.accept());
        begin(&mut accept).await;
        sleep(SOON).await;
        drop(accept);
        let late = std::net::TcpStream::connect(address).unwrap();
        let (_, peer) = timeout(TOO_LONG, listener.accept()).await.unwrap().unwrap();
        assert_eq!(peer, late.local_addr().unwrap());
    });
}

// Requirement: opening a file that nobody waits for any more must not use up a descriptor.
#[test]
fn a_dropped_open_closes_its_file() {
    let Some(runtime) = runtime() else { return };
    let directory = Directory::new("dropped-open");
    let path = directory.0.join("file");
    std::fs::write(&path, "text").unwrap();
    let opened = path.clone();
    runtime.block_on(async move {
        for pause in [SOON, Duration::ZERO] {
            let mut open = Box::pin(zincio::fs::File::open(&opened));
            begin(&mut open).await;
            sleep(pause).await;
            drop(open);
        }
        sleep(SOON).await;
    });
    assert_eq!(open_descriptors_of(&path), 0);
}

// Requirement: the kernel uses the path that the caller gave, also if the caller is gone.
#[test]
fn a_dropped_operation_uses_no_other_path() {
    let Some(runtime) = runtime() else { return };
    let directory = Directory::new("dropped-path");
    let wanted = directory.0.join("wanted");
    let other = directory.0.join("others");
    let other_text = other.to_str().unwrap().to_owned();
    runtime.block_on(async move {
        let mut create = Box::pin(zincio::fs::create_dir(&wanted));
        begin(&mut create).await;
        drop(create);
        // The allocator is likely to hand out the memory of the first path again.
        let reused: Vec<_> = (0..64)
            .map(|_| std::ffi::CString::new(other_text.as_str()).unwrap())
            .collect();
        sleep(SOON).await;
        drop(reused);
    });
    assert!(!other.exists());
}

// Requirement: memory use must not grow with reads that finish as they are given up.
#[test]
fn a_finished_read_that_is_dropped_frees_its_buffer() {
    let Some(runtime) = runtime() else { return };
    runtime.block_on(async {
        let (mut server, mut client) = connection();
        let owner = Arc::new(());
        let buffer = Arc::downgrade(&owner);
        let mut read = Box::pin(server.read(Tracked::new(owner)));
        begin(&mut read).await;
        client.write_all(b"text").unwrap();
        sleep(SOON).await;
        drop(read);
        assert_eq!(buffer.strong_count(), 0);
    });
}

// Requirement: a buffer stays allocated while the kernel can write to it, wherever its future is
// dropped.
#[test]
fn a_read_dropped_outside_of_its_runtime_keeps_its_buffer() {
    let Some(runtime) = runtime() else { return };
    let owner = Arc::new(());
    let buffer = Arc::downgrade(&owner);
    let (read, _client) = runtime.block_on(async {
        let (mut server, client) = connection();
        let mut read = Box::pin(async move { server.read(Tracked::new(owner)).await });
        begin(&mut read).await;
        sleep(SOON).await;
        (read, client)
    });
    drop(read);
    assert_eq!(buffer.strong_count(), 1);
    runtime.block_on(sleep(SOON));
    assert_eq!(buffer.strong_count(), 0);
}

// Requirement: a runtime that ends waits for the kernel before it frees a buffer.
#[test]
fn a_runtime_that_ends_leaves_nothing_in_flight() {
    let Some(runtime) = runtime() else { return };
    let owner = Arc::new(());
    let buffer = Arc::downgrade(&owner);
    let (read, _client, last) = runtime.block_on(async {
        let (mut server, client) = connection();
        let mut read = Box::pin(async move { server.read(Tracked::new(owner)).await });
        begin(&mut read).await;
        (read, client, connection())
    });
    drop(runtime);
    drop(read);
    assert_eq!(buffer.strong_count(), 1);
    let begun = Instant::now();
    // The last stream takes the driver with it.
    drop(last);
    assert_eq!(buffer.strong_count(), 0);
    assert!(begun.elapsed() < Duration::from_millis(500));
}

// Requirement: a client learns at once that its connection was closed, even if a task has waited
// for both directions.
#[test]
fn a_closed_stream_with_two_waits_is_closed_for_the_peer() {
    let Some(runtime) = runtime() else { return };
    runtime.block_on(async {
        let (server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        while (&server).write(&[0; 4096]).is_ok() {}
        let server = PollUnixStream::from_std(server).unwrap();
        poll_fn(|cx| {
            assert!(server.poll_readable(cx).is_pending());
            assert!(server.poll_writable(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        sleep(SOON).await;
        drop(server);
        sleep(SOON).await;
        assert_eq!(
            client.write(b"text").unwrap_err().kind(),
            ErrorKind::BrokenPipe
        );
    });
}

// Requirement: a task that is always ready must not keep the other connections waiting.
#[test]
fn a_busy_task_leaves_the_others_their_input() {
    let Some(runtime) = runtime() else { return };
    runtime.block_on(async {
        let (mut server, mut client) = connection();
        let read = zincio::spawn(async move {
            let (result, _) = server.read(vec![0; 16]).await;
            result.unwrap();
            Instant::now()
        });
        sleep(SOON).await;
        client.write_all(b"text").unwrap();
        let begun = Instant::now();
        let _busy = zincio::spawn(poll_fn(move |cx| {
            if begun.elapsed() > Duration::from_secs(2) {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }));
        assert!(read.await - begun < Duration::from_secs(1));
    });
}

// Requirement: more operations than the queues have room for all come to their end.
#[test]
fn a_small_ring_loses_no_completion() {
    let Some(runtime) = runtime_with(DriverKind::IoUringEntries(2)) else {
        return;
    };
    let read_all = async {
        let mut clients = Vec::new();
        let mut reads = Vec::new();
        for _ in 0..200 {
            let (mut server, client) = connection();
            clients.push(client);
            reads.push(zincio::spawn(async move {
                let (result, _) = server.read(vec![0; 16]).await;
                result.unwrap()
            }));
        }
        sleep(SOON).await;
        for client in &mut clients {
            client.write_all(b"text").unwrap();
        }
        for read in reads {
            assert_eq!(read.await, 4);
        }
    };
    runtime.block_on(async { timeout(TOO_LONG, read_all).await.unwrap() });
}

// Requirement: a file that is larger than the buffers of the connection arrives whole and in
// order, and the transfer starts at the position of the file.
#[cfg(feature = "splice")]
#[test]
fn a_large_file_is_sent_whole() {
    const SKIPPED: usize = 5;
    let directory = Directory::new("sendfile");
    let path = directory.0.join("file");
    let content: Vec<u8> = (0..=250).cycle().take(8 << 20).collect();
    std::fs::write(&path, &content).unwrap();
    for driver in [DriverKind::IoUring, DriverKind::Mio] {
        let Some(runtime) = runtime_with(driver) else {
            continue;
        };
        let mut file = std::fs::File::open(&path).unwrap();
        file.read_exact(&mut [0; SKIPPED]).unwrap();
        let rest = content.len() - SKIPPED;
        let received = runtime.block_on(async move {
            let (server, mut client) = connection();
            let received = std::thread::spawn(move || {
                let mut received = Vec::new();
                client.read_to_end(&mut received).unwrap();
                received
            });
            let sent = zincio::io::sendfile_exact(&file, &server, rest as u64);
            let sent = timeout(TOO_LONG, sent).await.unwrap().unwrap();
            assert_eq!(sent, rest as u64);
            received
        });
        assert!(received.join().unwrap() == content[SKIPPED..]);
    }
}

// Requirement: reads at an offset return what the file has there, also at and behind its end,
// whether the system has the data in memory or not.
#[test]
fn a_file_is_read_at_any_offset() {
    let Some(runtime) = runtime() else { return };
    let directory = Directory::new("read-at");
    let path = directory.0.join("file");
    let content: Vec<u8> = (0..=250_u8).cycle().take(10_000).collect();
    std::fs::write(&path, &content).unwrap();
    runtime.block_on(async move {
        let opened = zincio::fs::File::open(&path).await.unwrap();
        for offset in [0, 1, 4095, 9_999, 10_000, 20_000] {
            let expected = content.get(offset..).unwrap_or_default();
            let mut read = Vec::new();
            loop {
                let at = u64::try_from(offset + read.len()).unwrap();
                let (len, buf) = opened.read_at(vec![0; 3000], at).await;
                match len.unwrap() {
                    0 => break,
                    len => read.extend_from_slice(&buf[..len]),
                }
            }
            assert_eq!(read, expected, "from {offset}");
        }
    });
}
