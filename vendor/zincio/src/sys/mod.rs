//! What the operations share to call the system.

mod address;
#[cfg(unix)]
mod descriptor;
mod result;
#[cfg(windows)]
mod windows;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use address::{
    address_len, empty_address, socket_addr_from_raw, socket_addr_to_raw, AddressLen,
    AddressStorage, ADDRESS_STORAGE_LEN,
};
#[cfg(all(target_os = "linux", feature = "splice"))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use descriptor::duplicate;
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use descriptor::set_cloexec;
#[cfg(any(
    feature = "pipe",
    feature = "process",
    feature = "signal",
    all(target_os = "linux", any(feature = "splice", test))
))]
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use descriptor::set_nonblocking;
#[cfg(unix)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use result::syscall_result;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use result::{completion_result, read_completion_result};
#[cfg(all(windows, feature = "fs"))]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use windows::set_offset;
#[cfg(windows)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use windows::{
    extension_function, file_submitted, last_socket_error, new_stream_socket, os_error_code,
    read_submitted, size_u32, socket_buffer, socket_recv, socket_result, socket_send,
    socket_submitted, start_socket_recv, start_socket_send, to_socket,
};
