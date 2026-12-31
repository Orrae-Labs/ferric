//! Buffers that the kernel picks for received data.
//!
//! A read that waits for its peer needs no buffer until there is data, so all sockets of a
//! runtime share these.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::cell::Cell;
use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU16, Ordering};

use io_uring::types::BufRingEntry;
use io_uring::IoUring;

/// The number of buffers. The kernel takes powers of two.
const COUNT: u16 = 256;
/// The size of a buffer. Most requests fit.
const SIZE: u32 = 4096;

/// The ring in the form that the kernel reads. It starts at a page, which has up to 64 KiB.
#[repr(C, align(65536))]
struct Entries([BufRingEntry; COUNT as usize]);

#[repr(C, align(4096))]
struct Buffers([[u8; SIZE as usize]; COUNT as usize]);

/// A ring of free buffers. The kernel takes them from its head, and gets them back at its tail.
///
/// # Invariants
///
/// - `entries` and `buffers` come from `allocate`, and nothing else frees them.
/// - The kernel only reads the entries. It writes to a buffer only between the `offer` for it and
///   the completion of the read that took it.
/// - Every buffer that the kernel does not have is in exactly one [`Received`].
pub(super) struct ReceiveBuffers {
    entries: NonNull<Entries>,
    buffers: NonNull<Buffers>,
    tail: Cell<u16>,
}

/// The part of a buffer that has not been read yet.
pub(super) struct Received {
    buffer: u16,
    start: usize,
    end: usize,
}

impl Received {
    pub(super) const fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

impl ReceiveBuffers {
    /// The number that reads name the buffers by.
    pub(super) const GROUP: u16 = 0;

    /// Allocates the buffers, and registers them with `ring`.
    ///
    /// # Safety
    ///
    /// The result is dropped only once `ring` is closed and no read is in flight.
    #[expect(
        unsafe_code,
        reason = "the kernel keeps the address of the entries, and writes to the buffers"
    )]
    pub(super) unsafe fn register(ring: &IoUring) -> io::Result<Self> {
        let this = Self {
            entries: allocate(),
            buffers: allocate(),
            tail: Cell::new(0),
        };
        for buffer in 0..COUNT {
            this.offer(buffer);
        }
        let address = this.entries.as_ptr().expose_provenance() as u64;
        let submitter = ring.submitter();
        #[cfg(io_uring_0_7)]
        // SAFETY: the entries stay allocated until the ring is closed, as the caller promises.
        unsafe {
            submitter.register_buf_ring_with_flags(address, COUNT, Self::GROUP, 0)?;
        }
        #[cfg(not(io_uring_0_7))]
        // SAFETY: as above.
        unsafe {
            submitter.register_buf_ring(address, COUNT, Self::GROUP)?;
        }
        Ok(this)
    }

    /// Takes over a buffer that the kernel has filled.
    ///
    /// # Safety
    ///
    /// A read has completed with `len` bytes in this `buffer` of the only ring, and its completion
    /// was not used for this before.
    #[expect(
        unsafe_code,
        reason = "only the driver knows which completion the numbers are from"
    )]
    pub(super) unsafe fn received(buffer: u16, len: usize) -> Received {
        assert!(
            buffer < COUNT && len <= SIZE as usize,
            "the kernel has only the buffers that it was given"
        );
        Received {
            buffer,
            start: 0,
            end: len,
        }
    }

    /// Takes up to `max` bytes from the start of `received`.
    pub(super) fn take<'a>(&'a self, received: &'a mut Received, max: usize) -> &'a [u8] {
        let len = max.min(received.end - received.start);
        #[expect(unsafe_code, reason = "the buffer is shared with the kernel")]
        // SAFETY: `received` checked that this is in `buffers`.
        let start = unsafe { self.buffer(received.buffer).add(received.start) };
        received.start += len;
        #[expect(unsafe_code, reason = "the buffer is shared with the kernel")]
        // SAFETY: the bytes are allocated and initialized. The kernel does not have the buffer
        // while `received` exists, and `give_back` takes that by value.
        unsafe {
            std::slice::from_raw_parts(start, len)
        }
    }

    /// Lets the kernel use the buffer again.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the caller must not use the buffer after this"
    )]
    pub(super) fn give_back(&self, received: Received) {
        self.offer(received.buffer);
    }

    /// The start of a buffer. `buffer` is less than `COUNT`.
    const fn buffer(&self, buffer: u16) -> *mut u8 {
        self.buffers
            .as_ptr()
            .cast::<u8>()
            .wrapping_add(buffer as usize * SIZE as usize)
    }

    /// Puts a buffer that the kernel does not have into the ring.
    #[expect(unsafe_code, reason = "the ring is shared with the kernel")]
    fn offer(&self, buffer: u16) {
        let tail = self.tail.get();
        let first = self.entries.as_ptr().cast::<BufRingEntry>();
        // SAFETY: the remainder is less than `COUNT`, so the entry is in `entries`.
        let entry = unsafe { first.add(usize::from(tail % COUNT)) };
        // SAFETY: the entry is initialized. The kernel does not read it before the new tail: there
        // are as many entries as buffers, so it is done with what was there.
        let entry = unsafe { &mut *entry };
        entry.set_addr(self.buffer(buffer).expose_provenance() as u64);
        entry.set_len(SIZE);
        entry.set_bid(buffer);

        let tail = tail.wrapping_add(1);
        self.tail.set(tail);
        // SAFETY: `first` is the first entry, and initialized.
        let shared_tail = unsafe { BufRingEntry::tail(first) }.cast_mut();
        // SAFETY: the pointer is aligned and valid while `self` is, and both sides only access it
        // atomically.
        let shared_tail = unsafe { AtomicU16::from_ptr(shared_tail) };
        // The kernel sees the entry before the tail.
        shared_tail.store(tail, Ordering::Release);
    }
}

impl Drop for ReceiveBuffers {
    #[expect(unsafe_code, reason = "no owned type keeps this memory")]
    fn drop(&mut self) {
        // SAFETY: from `allocate`, with the same type. `register` says that the kernel is done.
        unsafe { dealloc(self.entries.as_ptr().cast(), Layout::new::<Entries>()) };
        // SAFETY: as above.
        unsafe { dealloc(self.buffers.as_ptr().cast(), Layout::new::<Buffers>()) };
    }
}

/// Allocates a `T` of zeros. The system gives it memory once it is used.
fn allocate<T>() -> NonNull<T> {
    let layout = Layout::new::<T>();
    assert!(layout.size() > 0, "there is nothing to allocate");
    #[expect(unsafe_code, reason = "a `Box` may not be shared with the kernel")]
    // SAFETY: the size is not zero.
    let memory = unsafe { alloc_zeroed(layout) };
    NonNull::new(memory.cast()).unwrap_or_else(|| handle_alloc_error(layout))
}
