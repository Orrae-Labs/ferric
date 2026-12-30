use std::{
    convert::TryInto,
    iter, mem,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use aws_lc_rs::hmac;
use bytes::{Bytes, BytesMut};
use hex_literal::hex;
use rand::Rng;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{
    AlertDescription, RootCertStore,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::assert_matches;
use tracing::info;

use super::*;
use crate::{
    Duration, Instant,
    cast::to_usize,
    cid_generator::{ConnectionIdGenerator, RandomConnectionIdGenerator},
    crypto::rustls::QuicServerConfig,
    frame::FrameStruct,
    transport_parameters::TransportParameters,
};

mod acks;
mod close;
mod datagrams;
mod endpoint;
mod flow_control;
mod handshake;
mod hostile;
mod keys;
mod loss;
mod mtu;
mod path;
mod reset;
mod reset_at;
mod streams;
mod token;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches the unit tests; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod util;
mod zero_rtt;

use util::*;
