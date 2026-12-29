//! Reads from the first frame of an HTTP/2 backend whether it does extended
//! CONNECT (RFC 8441 section 3).
//!
//! `hyper` knows this too, but only tells it to whoever owns the connection,
//! and not when it learns it.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

const FRAME_HEADER_LENGTH: usize = 9;
const SETTING_LENGTH: usize = 6;
const SETTINGS_FRAME: u8 = 4;
const ENABLE_CONNECT_PROTOCOL: u16 = 8;

/// How much of the first frame has come.
enum Progress {
    Header {
        bytes: [u8; FRAME_HEADER_LENGTH],
        length: usize,
    },
    Settings {
        /// What is left of the frame, with the setting in `bytes`.
        left: usize,
        bytes: [u8; SETTING_LENGTH],
        length: usize,
        is_enabled: bool,
    },
    Done,
}

impl Progress {
    /// Reads the next byte. Returns the result with the last one.
    fn push(&mut self, byte: u8) -> Option<bool> {
        match self {
            Self::Header { bytes, length } => {
                if let Some(place) = bytes.get_mut(*length) {
                    *place = byte;
                }
                *length += 1;
                if *length < FRAME_HEADER_LENGTH {
                    return None;
                }
                let [a, b, c, kind, ..] = *bytes;
                let left = usize::try_from(u32::from_be_bytes([0, a, b, c])).unwrap_or(usize::MAX);
                // Every other frame is an error here (RFC 9113 section 3.4),
                // which `hyper` reports.
                if kind != SETTINGS_FRAME || left == 0 {
                    *self = Self::Done;
                    return Some(false);
                }
                *self = Self::Settings {
                    left,
                    bytes: [0; SETTING_LENGTH],
                    length: 0,
                    is_enabled: false,
                };
                None
            }
            Self::Settings {
                left,
                bytes,
                length,
                is_enabled,
            } => {
                if let Some(place) = bytes.get_mut(*length) {
                    *place = byte;
                }
                *length += 1;
                *left -= 1;
                if *length == SETTING_LENGTH {
                    let [id_high, id_low, value @ ..] = *bytes;
                    if u16::from_be_bytes([id_high, id_low]) == ENABLE_CONNECT_PROTOCOL {
                        *is_enabled = u32::from_be_bytes(value) == 1;
                    }
                    *length = 0;
                }
                if *left > 0 {
                    return None;
                }
                let is_enabled = *is_enabled;
                *self = Self::Done;
                Some(is_enabled)
            }
            Self::Done => None,
        }
    }
}

/// The connection to an HTTP/2 backend, passed through as it is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FirstSettings<I> {
    io: I,
    progress: Progress,
    result: watch::Sender<Option<bool>>,
}

impl<I> FirstSettings<I> {
    /// The receiver gets whether the backend does extended CONNECT.
    pub(crate) fn watch(io: I) -> (Self, watch::Receiver<Option<bool>>) {
        let (result, receiver) = watch::channel(None);
        let progress = Progress::Header {
            bytes: [0; FRAME_HEADER_LENGTH],
            length: 0,
        };
        (
            Self {
                io,
                progress,
                result,
            },
            receiver,
        )
    }

    fn read(&mut self, bytes: &[u8]) {
        match self.progress {
            Progress::Done => return,
            Progress::Header { .. } | Progress::Settings { .. } => {}
        }
        for &byte in bytes {
            if let Some(is_enabled) = self.progress.push(byte) {
                self.result.send_replace(Some(is_enabled));
                return;
            }
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for FirstSettings<I> {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let filled = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        this.read(buf.filled().get(filled..).unwrap_or_default());
        Poll::Ready(Ok(()))
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for FirstSettings<I> {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, settings: &[(u16, u32)]) -> Vec<u8> {
        let length = u8::try_from(settings.len() * SETTING_LENGTH).unwrap();
        let mut frame = vec![0, 0, length, kind, 0, 0, 0, 0, 0];
        for (id, value) in settings {
            frame.extend(id.to_be_bytes());
            frame.extend(value.to_be_bytes());
        }
        frame
    }

    // Requirement: only the first SETTINGS frame counts, in whatever pieces it
    // comes.
    #[test]
    fn the_first_settings_tell_whether_extended_connect_works() {
        for (first, expected) in [
            (frame(SETTINGS_FRAME, &[(8, 1)]), true),
            (frame(SETTINGS_FRAME, &[(3, 100), (8, 1), (4, 1)]), true),
            (frame(SETTINGS_FRAME, &[(8, 1), (8, 0)]), false),
            (frame(SETTINGS_FRAME, &[(1, 8), (3, 1)]), false),
            (frame(SETTINGS_FRAME, &[]), false),
            (frame(7, &[]), false),
        ] {
            for piece in [1, 4, 100] {
                let (mut connection, result) = FirstSettings::watch(());
                let (last, start) = first.split_last().unwrap();
                for bytes in start.chunks(piece) {
                    connection.read(bytes);
                    assert_eq!(*result.borrow(), None);
                }
                connection.read(&[*last]);
                assert_eq!(*result.borrow(), Some(expected), "{first:?}");
                connection.read(&frame(SETTINGS_FRAME, &[(8, u32::from(!expected))]));
                assert_eq!(*result.borrow(), Some(expected), "{first:?}");
            }
        }
    }
}
