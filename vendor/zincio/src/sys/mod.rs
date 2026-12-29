//! What the operations share to call the system.

mod address;
#[cfg(unix)]
mod descriptor;
mod result;
#[cfg(windows)]
mod windows;

pub(crate) use address::{
    address_len, empty_address, socket_addr_from_raw, socket_addr_to_raw, AddressLen,
    AddressStorage, ADDRESS_STORAGE_LEN,
};
#[cfg(all(target_os = "linux", feature = "splice"))]
pub(crate) use descriptor::duplicate;
#[cfg(unix)]
pub(crate) use descriptor::set_cloexec;
#[cfg(any(
    feature = "pipe",
    feature = "process",
    feature = "signal",
    all(target_os = "linux", any(feature = "splice", test))
))]
#[cfg(unix)]
pub(crate) use descriptor::set_nonblocking;
#[cfg(unix)]
pub(crate) use result::syscall_result;
pub(crate) use result::{completion_result, read_completion_result};
#[cfg(all(windows, feature = "fs"))]
pub(crate) use windows::set_offset;
#[cfg(windows)]
pub(crate) use windows::{
    extension_function, file_submitted, last_socket_error, new_stream_socket, os_error_code,
    read_submitted, size_u32, socket_buffer, socket_recv, socket_result, socket_send,
    socket_submitted, start_socket_recv, start_socket_send, to_socket,
};
