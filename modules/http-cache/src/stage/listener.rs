//! The part of a cache key that tells apart what one URL means on different
//! listeners.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
};
use parking_lot::RwLock;
use xxhash_rust::xxh3::Xxh3;

/// The IP addresses that have host blocks of their own, per loaded
/// configuration.
///
/// A configuration is recognized by its global block. While a reload runs, or
/// after one failed, listeners can still route with an older configuration than
/// the one loaded last, and its addresses must not be guessed from another one.
#[derive(Default)]
pub struct IpScopes(RwLock<Vec<ConfiguredIps>>);

struct ConfiguredIps {
    /// Keeps the allocation, so no other block can get its address.
    global: Weak<ServerConfigurationBlock>,
    ips: Vec<IpAddr>,
}

impl IpScopes {
    pub(crate) fn load(&self, config: &ServerConfiguration) {
        let ips = config
            .ports
            .get("http")
            .into_iter()
            .flatten()
            .flat_map(|port| &port.hosts)
            .filter_map(|(filters, _)| filters.ip)
            .map(|ip| ip.to_canonical())
            .collect();
        let mut loaded = self.0.write();
        loaded.retain(|configured| configured.global.strong_count() > 0);
        loaded.push(ConfiguredIps {
            global: Arc::downgrade(&config.global_config),
            ips,
        });
    }

    /// Whether `ip` can select other host blocks than another address can.
    fn is_scoped(&self, ip: IpAddr, global: Option<&Arc<ServerConfigurationBlock>>) -> bool {
        let loaded = self.0.read();
        let Some(configured) = global.and_then(|global| {
            loaded
                .iter()
                .find(|configured| Weak::as_ptr(&configured.global) == Arc::as_ptr(global))
        }) else {
            return true;
        };
        // Routing takes a block for one loopback address for all of them.
        configured
            .ips
            .iter()
            .any(|scoped| *scoped == ip || (scoped.is_loopback() && ip.is_loopback()))
    }

    /// Names what the listener of a request adds to the choice of its host
    /// block: the port, and the local IP address where host blocks depend on it.
    ///
    /// `proxied_configuration` is the hash of the selected configuration, for a
    /// listener whose local address comes from a PROXY protocol header.
    pub(super) fn listener_name(
        &self,
        local_address: Option<SocketAddr>,
        configuration: &LayeredConfiguration,
        proxied_configuration: Option<u128>,
    ) -> String {
        // All Unix sockets share one set of host blocks.
        let Some(address) = local_address else {
            return "unix".to_owned();
        };
        let mut name = address.port().to_string();
        let ip = address.ip().to_canonical();
        // Writing to a `String` cannot fail.
        if self.is_scoped(ip, configuration.layers.first()) {
            let _infallible = if ip.is_loopback() {
                write!(name, "@loopback")
            } else {
                write!(name, "@{ip}")
            };
        }
        if let Some(hash) = proxied_configuration {
            let _infallible = write!(name, "#{hash:032x}");
        }
        name
    }
}

/// Whether the PROXY protocol can be on for the listener that selected
/// `configuration`. The global block or the host block without a name turns it
/// on, and both are layers of every request.
pub(super) fn may_use_proxy_protocol(configuration: &LayeredConfiguration) -> bool {
    configuration
        .layers
        .iter()
        .filter_map(|layer| layer.directives.get("http"))
        .flatten()
        .filter_map(|http| http.children.as_ref())
        .any(|http| http.get_flag("protocol_proxy"))
}

/// Hashes the content of the selected configuration. It is the same after a
/// restart, and source positions do not count.
pub(super) fn configuration_hash(configuration: &LayeredConfiguration) -> u128 {
    let mut hasher = Xxh3::new();
    for layer in configuration.layers.iter() {
        hash_block(&mut hasher, layer);
    }
    hasher.digest128()
}

// Each value starts with a tag and each sequence with its length, so different
// configurations never give the same input to the hash.

fn hash_len(hasher: &mut Xxh3, len: usize) {
    hasher.update(&(len as u64).to_le_bytes());
}

fn hash_str(hasher: &mut Xxh3, text: &str) {
    hash_len(hasher, text.len());
    hasher.update(text.as_bytes());
}

/// Named matchers are left out: the blocks that they select are layers.
fn hash_block(hasher: &mut Xxh3, block: &ServerConfigurationBlock) {
    let mut directives: Vec<_> = block.directives.iter().collect();
    directives.sort_unstable_by_key(|(name, _)| *name);
    hash_len(hasher, directives.len());
    for (name, entries) in directives {
        hash_str(hasher, name);
        hash_len(hasher, entries.len());
        for entry in entries {
            hash_entry(hasher, entry);
        }
    }
}

fn hash_entry(hasher: &mut Xxh3, entry: &ServerConfigurationDirectiveEntry) {
    hash_len(hasher, entry.args.len());
    for value in &entry.args {
        hash_value(hasher, value);
    }
    hasher.update(&[u8::from(entry.children.is_some())]);
    if let Some(children) = &entry.children {
        hash_block(hasher, children);
    }
}

fn hash_value(hasher: &mut Xxh3, value: &ServerConfigurationValue) {
    match value {
        ServerConfigurationValue::String(text, _) => {
            hasher.update(&[0]);
            hash_str(hasher, text);
        }
        ServerConfigurationValue::Number(number, _) => {
            hasher.update(&[1]);
            hasher.update(&number.to_le_bytes());
        }
        ServerConfigurationValue::Float(number, _) => {
            hasher.update(&[2]);
            hasher.update(&number.to_le_bytes());
        }
        ServerConfigurationValue::Boolean(flag, _) => hasher.update(&[3, u8::from(*flag)]),
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            hasher.update(&[4]);
            hash_len(hasher, parts.len());
            for part in parts {
                let (tag, text) = match part {
                    ServerConfigurationInterpolatedStringPart::String(text) => (0, text),
                    ServerConfigurationInterpolatedStringPart::Variable(name) => (1, name),
                };
                hasher.update(&[tag]);
                hash_str(hasher, text);
            }
        }
    }
}
