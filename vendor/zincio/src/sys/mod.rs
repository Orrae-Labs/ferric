//! What the operations share to call the system.

mod address;
#[cfg(unix)]
mod descriptor;

#[cfg(unix)]
pub(crate) use address::address_len;
pub(crate) use address::{
    empty_address, socket_addr_from_raw, socket_addr_to_raw, AddressLen, AddressStorage,
    ADDRESS_STORAGE_LEN,
};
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
