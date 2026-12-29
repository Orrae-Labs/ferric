//! What the operations share to call the system.

mod address;

pub(crate) use address::{
    empty_address, socket_addr_from_raw, socket_addr_to_raw, AddressLen, AddressStorage,
    ADDRESS_STORAGE_LEN,
};
