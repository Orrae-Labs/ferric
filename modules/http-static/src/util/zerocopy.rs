//! Zero-copy sending of a whole file as a response body.
//!
//! zincio-http sends a body with `sendfile` when the response carries a
//! descriptor and the connection supports it, and streams the body
//! otherwise. The response owns a duplicate of the file's descriptor, so
//! no `unsafe` lifetime promise is needed.

use bytes::Bytes;
use ferric_http::file_descriptor::ReusedFile;
use http::Response;
use http_body_util::combinators::UnsyncBoxBody;

/// A descriptor the response can own while it is sent.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type ZerocopyFd = std::os::fd::OwnedFd;
/// zincio-http has no zero-copy sending off Unix, so there is never a
/// descriptor to install.
#[cfg(not(unix))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type ZerocopyFd = std::convert::Infallible;

/// A second descriptor for `file`, for zero-copy sending. The duplicate
/// shares the file cursor with `file` and with later users of the pooled
/// handle, but zincio-http sends with an offset of its own. `None` when the
/// descriptor cannot be duplicated; the body is then streamed.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn zerocopy_fd(file: &ReusedFile) -> Option<ZerocopyFd> {
    std::os::fd::AsFd::as_fd(&**file).try_clone_to_owned().ok()
}

/// No zero-copy sending off Unix.
#[cfg(not(unix))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn zerocopy_fd(_file: &ReusedFile) -> Option<ZerocopyFd> {
    None
}

/// Offers `fd` to the connection for sending the body of `response`.
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn install_zerocopy(
    response: &mut Response<UnsyncBoxBody<Bytes, std::io::Error>>,
    fd: Option<ZerocopyFd>,
) {
    if let Some(fd) = fd {
        zincio_http::install_zerocopy_fd(response, fd);
    }
}

/// No zero-copy sending off Unix.
#[cfg(not(unix))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const fn install_zerocopy(
    _response: &mut Response<UnsyncBoxBody<Bytes, std::io::Error>>,
    fd: Option<ZerocopyFd>,
) {
    if let Some(never) = fd {
        match never {}
    }
}
