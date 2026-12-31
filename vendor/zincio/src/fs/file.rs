use std::future::poll_fn;
use std::io::{self, ErrorKind};
use std::path::Path;

use mio::Interest;

#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, RawFd};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, IntoRawHandle, RawHandle};

use crate::fs::Metadata;
use crate::io::{iobuf_to_slice, iobufmut_to_slice, IoBuf, IoBufMut, IoBufWithCursor};
use crate::{
    driver::RegistrationMode,
    executor::{completion_driver, current_driver},
    fd_inner::InnerRawHandle,
    io::{AsyncRead, AsyncWrite},
    op::{ReadAtOp, WriteAtOp},
};

#[cfg(windows)]
use crate::fd_inner::RawOsHandle;

use crate::fs::open_options::OpenOptions;

enum FileIo {
    Completion(InnerRawHandle),
    Blocking,
}

/// A file handle for asynchronous file I/O operations.
///
/// This struct provides async versions of common file operations like reading,
/// writing, and syncing. It supports both `io_uring` completion-based I/O on Linux
/// and blocking thread pool fallback for other platforms.
///
/// # Examples
///
/// ```ignore
/// use zincio::fs::File;
///
/// // Open a file for reading
/// let file = File::open("hello.txt").await?;
///
/// // Read from the file
/// let mut buf = [0u8; 1024];
/// let (read, buf) = file.read_at(buf, 0).await;
/// let read = read?;
///
/// println!("Read {} bytes", read);
/// ```
pub struct File {
    /// Declared first: the registration ends before the descriptor is closed.
    io: FileIo,
    inner: std::fs::File,
    cursor: u64,
}

impl File {
    /// Opens a file for reading.
    ///
    /// This is the async version of [`std::fs::File::open`].
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `openat` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to [`std::fs::File::open`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - `path` does not exist
    /// - The process lacks permissions to read the file
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::open("hello.txt").await?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new().read(true).open(path).await
    }

    /// Opens a file for writing, creating it if it does not exist.
    ///
    /// This is the async version of [`std::fs::File::create`].
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `openat` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to [`std::fs::File::create`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The file cannot be created
    /// - The process lacks permissions to create the file
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::create("hello.txt").await?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .await
    }

    /// Returns a new `OpenOptions` builder.
    ///
    /// This is a convenience method equivalent to `OpenOptions::new()`.
    #[inline]
    #[must_use]
    pub fn options() -> OpenOptions {
        OpenOptions::new()
    }

    /// Creates a new `File` from a standard library file.
    ///
    /// This is a convenience method equivalent to `File::from_std_with_cursor(inner, 0)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying file cannot be wrapped for async I/O.
    #[inline]
    pub fn from_std(inner: std::fs::File) -> io::Result<Self> {
        Ok(Self::from_std_with_cursor(inner, 0))
    }

    /// Creates a new `File` from a standard library file with a specified cursor position.
    ///
    /// This is an internal method used to create a `File` with a custom cursor position.
    #[inline]
    pub(crate) fn from_std_with_cursor(inner: std::fs::File, cursor: u64) -> Self {
        #[cfg(unix)]
        let raw_handle = inner.as_raw_fd();
        #[cfg(windows)]
        let raw_handle = RawOsHandle::Handle(inner.as_raw_handle());

        let io = completion_driver()
            .and_then(|driver| {
                InnerRawHandle::new_with_driver_and_mode(
                    &driver,
                    raw_handle,
                    Interest::READABLE | Interest::WRITABLE,
                    RegistrationMode::Completion,
                )
                .ok()
            })
            .map_or(FileIo::Blocking, FileIo::Completion);

        Self { io, inner, cursor }
    }

    /// Converts the `File` back into a standard library `std::fs::File`.
    #[inline]
    #[must_use]
    pub fn into_std(self) -> std::fs::File {
        self.inner
    }

    /// Returns the completion handle if this file is using `io_uring` completion.
    #[inline]
    const fn completion_handle(&self) -> Option<&InnerRawHandle> {
        match &self.io {
            FileIo::Completion(handle) => Some(handle),
            FileIo::Blocking => None,
        }
    }

    /// Reads bytes from the file at a specific offset.
    ///
    /// This method reads into the provided buffer starting at the given offset.
    /// The cursor position of the file is not modified.
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses `io_uring` for data that is not in memory.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to synchronous reading.
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The read operation fails
    /// - The offset is invalid
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::open("hello.txt").await?;
    /// let mut buf = [0u8; 1024];
    /// let (read, buf) = file.read_at(buf, 0).await;
    /// let read = read?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn read_at<B: IoBufMut>(&self, mut buf: B, offset: u64) -> (io::Result<usize>, B) {
        if buf.buf_len() == 0 {
            return (Ok(0), buf);
        }

        if let Some(handle) = self.completion_handle() {
            #[cfg(target_os = "linux")]
            if let Some(read) = read_cached_at(&self.inner, iobufmut_to_slice(&mut buf), offset) {
                return (Ok(read), buf);
            }
            let mut op = ReadAtOp::new(handle, buf, offset);
            let result = poll_fn(|cx| handle.poll_op(cx, &mut op)).await;
            (result, op.take_bufs())
        } else if crate::executor::offload_fs() && current_driver().is_some() {
            read_at_in_blocking_pool(&self.inner, buf, offset).await
        } else {
            let slice = iobufmut_to_slice(&mut buf);
            (read_at_blocking(&self.inner, slice, offset), buf)
        }
    }

    /// Reads bytes from the file at a specific offset, filling the entire buffer.
    ///
    /// This method reads into the provided buffer starting at the given offset,
    /// ensuring the entire buffer is filled. The cursor position of the file is not modified.
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `readv` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to synchronous reading.
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The read operation fails
    /// - The offset is invalid
    /// - The file does not contain enough data to fill the buffer
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::open("hello.txt").await?;
    /// let mut buf = [0u8; 1024];
    /// let (result, buf) = file.read_exact_at(buf, 0).await;
    /// result?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn read_exact_at<B: IoBufMut>(&self, buf: B, mut offset: u64) -> (io::Result<()>, B) {
        let mut buf = IoBufWithCursor::new(buf);
        while buf.buf_len() > 0 {
            let (read, mut buf_returned) = self.read_at(buf, offset).await;
            let read = match read {
                Ok(read) => read,
                Err(err) => {
                    return (Err(err), buf_returned.into_inner());
                }
            };
            if read == 0 {
                return (
                    Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer",
                    )),
                    buf_returned.into_inner(),
                );
            }

            offset = offset.saturating_add(read as u64);
            buf_returned.advance(read);
            buf = buf_returned;
        }

        (Ok(()), buf.into_inner())
    }

    /// Writes bytes to the file at a specific offset.
    ///
    /// This method writes from the provided buffer starting at the given offset.
    /// The cursor position of the file is not modified.
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `writev` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to synchronous writing.
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The write operation fails
    /// - The offset is invalid
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::create("hello.txt").await?;
    /// let buf = b"Hello, world!";
    /// let (written, buf) = file.write_at(buf.to_vec(), 0).await;
    /// let written = written?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn write_at<B: IoBuf>(&self, buf: B, offset: u64) -> (io::Result<usize>, B) {
        if buf.buf_len() == 0 {
            return (Ok(0), buf);
        }

        if let Some(handle) = self.completion_handle() {
            let mut op = WriteAtOp::new(handle, buf, offset);
            let result = poll_fn(|cx| handle.poll_op(cx, &mut op)).await;
            (result, op.take_bufs())
        } else if crate::executor::offload_fs() && current_driver().is_some() {
            write_at_in_blocking_pool(&self.inner, buf, offset).await
        } else {
            let slice = iobuf_to_slice(&buf);
            (write_at_blocking(&self.inner, slice, offset), buf)
        }
    }

    /// Writes bytes to the file at a specific offset, writing the entire buffer.
    ///
    /// This method writes from the provided buffer starting at the given offset,
    /// ensuring the entire buffer is written. The cursor position of the file is not modified.
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `writev` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to synchronous writing.
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The write operation fails
    /// - The offset is invalid
    /// - The write operation fails to write the entire buffer
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::create("hello.txt").await?;
    /// let buf = b"Hello, world!";
    /// let (result, buf) = file.write_exact_at(buf.to_vec(), 0).await;
    /// result?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn write_exact_at<B: IoBuf>(&self, buf: B, mut offset: u64) -> (io::Result<()>, B) {
        let mut buf = IoBufWithCursor::new(buf);
        while buf.buf_len() > 0 {
            let (written, mut buf_returned) = self.write_at(buf, offset).await;
            let written = match written {
                Ok(written) => written,
                Err(err) => {
                    return (Err(err), buf_returned.into_inner());
                }
            };
            if written == 0 {
                return (
                    Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "failed to write whole buffer",
                    )),
                    buf_returned.into_inner(),
                );
            }

            offset = offset.saturating_add(written as u64);
            buf_returned.advance(written);
            buf = buf_returned;
        }

        (Ok(()), buf.into_inner())
    }

    /// Synchronizes all data and metadata to disk.
    ///
    /// This is the async version of [`std::fs::File::sync_all`].
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `fsync` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to [`std::fs::File::sync_all`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The sync operation fails
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::create("hello.txt").await?;
    /// file.sync_all().await?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn sync_all(&self) -> io::Result<()> {
        if let Some(handle) = self.completion_handle() {
            #[cfg(target_os = "linux")]
            {
                let mut op = crate::op::FsyncOp::new(handle, false);
                poll_fn(move |cx| handle.poll_op(cx, &mut op)).await
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = handle;
                sync_all_in_blocking_pool(&self.inner).await
            }
        } else if crate::executor::offload_fs() && current_driver().is_some() {
            sync_all_in_blocking_pool(&self.inner).await
        } else {
            sync_all_blocking(&self.inner)
        }
    }

    /// Synchronizes file data to disk without necessarily syncing metadata.
    ///
    /// This is the async version of [`std::fs::File::sync_data`].
    ///
    /// # Platform-specific behavior
    ///
    /// - On Linux with `io_uring` support, this uses the `fsync` syscall directly.
    /// - On other platforms, this either offloads to a blocking thread pool or falls back
    ///   to [`std::fs::File::sync_data`].
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The sync operation fails
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::create("hello.txt").await?;
    /// file.sync_data().await?;
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn sync_data(&self) -> io::Result<()> {
        if let Some(handle) = self.completion_handle() {
            #[cfg(target_os = "linux")]
            {
                let mut op = crate::op::FsyncOp::new(handle, true);
                poll_fn(move |cx| handle.poll_op(cx, &mut op)).await
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = handle;
                sync_data_in_blocking_pool(&self.inner).await
            }
        } else if crate::executor::offload_fs() && current_driver().is_some() {
            sync_data_in_blocking_pool(&self.inner).await
        } else {
            sync_data_blocking(&self.inner)
        }
    }

    /// Returns the metadata for this file.
    ///
    /// This is the async version of [`std::fs::File::metadata`].
    ///
    /// This either offloads to a blocking thread pool or falls back to
    /// [`std::fs::File::metadata`]. `io_uring` is not used: it gives every `statx` to a thread of
    /// the kernel, and the metadata of an open file is almost always in memory.
    ///
    /// # Errors
    ///
    /// This function will return an error in the following situations:
    /// - The metadata operation fails
    ///
    /// # Examples
    ///
    /// ```ignore
    /// use zincio::fs::File;
    ///
    /// let file = File::open("hello.txt").await?;
    /// let metadata = file.metadata().await?;
    /// println!("File size: {} bytes", metadata.len());
    /// ```
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    pub async fn metadata(&self) -> io::Result<Metadata> {
        if crate::executor::offload_fs() && current_driver().is_some() {
            metadata_in_blocking_pool(&self.inner).await
        } else {
            metadata_blocking(&self.inner)
        }
    }
}

#[cfg(unix)]
#[inline]
fn read_at_blocking(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

/// Reads data that the system has in memory, without waiting for the disk.
///
/// `None` if there is none. That is also the end of the file, because kernels before Linux 5.11
/// can report it where there is data.
#[cfg(target_os = "linux")]
#[inline]
#[expect(
    unsafe_code,
    reason = "system call through libc, which has no safe wrapper"
)]
fn read_cached_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> Option<usize> {
    let iovec = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: `iovec` is one buffer that is valid for writes of its length, and `file` is open. The
    // kernel takes the offset as two halves, of which it ignores the high one if a long has 64 bits.
    let read = unsafe {
        libc::syscall(
            libc::SYS_preadv2,
            file.as_raw_fd(),
            &raw const iovec,
            1 as libc::c_ulong,
            offset as libc::c_ulong,
            (offset >> 32) as libc::c_ulong,
            libc::RWF_NOWAIT,
        )
    };
    usize::try_from(read).ok().filter(|read| *read > 0)
}

#[cfg(windows)]
#[inline]
fn read_at_blocking(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(unix)]
#[inline]
fn write_at_blocking(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.write_at(buf, offset)
}

#[cfg(windows)]
#[inline]
fn write_at_blocking(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_write(buf, offset)
}

#[inline]
fn sync_all_blocking(file: &std::fs::File) -> io::Result<()> {
    file.sync_all()
}

#[inline]
fn sync_data_blocking(file: &std::fs::File) -> io::Result<()> {
    file.sync_data()
}

#[inline]
fn metadata_blocking(file: &std::fs::File) -> io::Result<Metadata> {
    Ok(Metadata::from_std(file.metadata()?))
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn blocking_pool_io_error() -> io::Error {
    io::Error::other("can't spawn blocking task for file I/O")
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn read_at_in_blocking_pool<B: IoBufMut>(
    file: &std::fs::File,
    buf: B,
    offset: u64,
) -> (io::Result<usize>, B) {
    let file = match file.try_clone() {
        Ok(file) => file,
        Err(e) => return (Err(e), buf),
    };
    let (result, buf) = crate::io::run_blocking_with_state(buf, move |buf| {
        let temp_slice = iobufmut_to_slice(buf);
        read_at_blocking(&file, temp_slice, offset)
    })
    .await;
    (
        result
            .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
            .flatten(),
        buf,
    )
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn write_at_in_blocking_pool<B: IoBuf>(
    file: &std::fs::File,
    buf: B,
    offset: u64,
) -> (io::Result<usize>, B) {
    let file = match file.try_clone() {
        Ok(file) => file,
        Err(e) => return (Err(e), buf),
    };

    let (result, buf) = crate::io::run_blocking_with_state(buf, move |buf| {
        let temp_slice = iobuf_to_slice(buf);
        write_at_blocking(&file, temp_slice, offset)
    })
    .await;
    (
        result
            .map_err(|_| io::Error::other("can't spawn blocking task for stdio I/O"))
            .flatten(),
        buf,
    )
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn sync_all_in_blocking_pool(file: &std::fs::File) -> io::Result<()> {
    let file = file.try_clone()?;
    crate::spawn_blocking(move || sync_all_blocking(&file))
        .await
        .map_err(|_| blocking_pool_io_error())?
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn sync_data_in_blocking_pool(file: &std::fs::File) -> io::Result<()> {
    let file = file.try_clone()?;
    crate::spawn_blocking(move || sync_data_blocking(&file))
        .await
        .map_err(|_| blocking_pool_io_error())?
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
)]
async fn metadata_in_blocking_pool(file: &std::fs::File) -> io::Result<Metadata> {
    let file = file.try_clone()?;
    crate::spawn_blocking(move || metadata_blocking(&file))
        .await
        .map_err(|_| blocking_pool_io_error())?
}

impl AsyncRead for File {
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn read<B: IoBufMut>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
        let (read, buf) = self.read_at(buf, self.cursor).await;
        if let Ok(read) = read {
            self.cursor = self.cursor.saturating_add(read as u64);
        }
        (read, buf)
    }
}

impl AsyncWrite for File {
    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "the runtime polls each future on the thread that spawned it, so it never moves between threads"
    )]
    async fn write<B: IoBuf>(&mut self, buf: B) -> (Result<usize, io::Error>, B) {
        let (written, buf) = self.write_at(buf, self.cursor).await;
        if let Ok(written) = written {
            self.cursor = self.cursor.saturating_add(written as u64);
        }
        (written, buf)
    }
}

#[cfg(unix)]
impl AsRawFd for File {
    #[inline]
    fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

#[cfg(unix)]
impl AsFd for File {
    #[inline]
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

#[cfg(unix)]
impl IntoRawFd for File {
    #[inline]
    fn into_raw_fd(self) -> RawFd {
        self.into_std().into_raw_fd()
    }
}

#[cfg(windows)]
impl AsRawHandle for File {
    #[inline]
    fn as_raw_handle(&self) -> RawHandle {
        self.inner.as_raw_handle()
    }
}

#[cfg(windows)]
impl IntoRawHandle for File {
    #[inline]
    fn into_raw_handle(self) -> RawHandle {
        self.into_std().into_raw_handle()
    }
}
