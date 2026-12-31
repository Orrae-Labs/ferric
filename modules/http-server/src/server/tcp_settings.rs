//! The global `tcp` block.

use std::net::{IpAddr, SocketAddr};

use ferric_core::config::validator::ConfigurationValidationError;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};

use super::tcp::TcpListenerOptions;
use super::{backlog_size, default_address};

enum Listen {
    /// This address with the port of each listener.
    EveryPort(IpAddr),
    Socket(SocketAddr),
}

/// What all TCP listeners have in common.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TcpSettings {
    listen: Vec<(Listen, Option<ServerConfigurationSpan>)>,
    send_buffer_size: Option<usize>,
    recv_buffer_size: Option<usize>,
    backlog: Option<i32>,
    multipath: bool,
    /// `None` without the directive.
    kernel_tls: Option<bool>,
}

/// The value of the last `directive` in `tcp`, as `parse` reads it.
fn setting<T, E: std::fmt::Display>(
    tcp: &ServerConfigurationBlock,
    directive: &str,
    parse: impl FnOnce(&ServerConfigurationValue) -> Result<T, E>,
) -> Result<Option<T>, ConfigurationValidationError> {
    let entries = tcp.directives.get(directive);
    let Some(entry) = entries.and_then(|entries| entries.last()) else {
        return Ok(None);
    };
    entry
        .get_value()
        .map(parse)
        .transpose()
        .map_err(|error| refusal(entry, format!("`{directive}` in the `tcp` block {error}")))
}

fn refusal(
    entry: &ServerConfigurationDirectiveEntry,
    message: String,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(message).with_span(entry.span.clone())
}

/// `setsockopt` takes the size as a C `int`.
fn buffer_size(value: &ServerConfigurationValue) -> Result<usize, String> {
    value
        .as_number()
        .and_then(|size| i32::try_from(size).ok())
        .and_then(|size| usize::try_from(size).ok())
        .ok_or_else(|| format!("must be an integer between 0 and {}", i32::MAX))
}

fn listen_address(value: &ServerConfigurationValue) -> Option<Listen> {
    let text = value.as_str()?;
    let socket = text.parse().map(Listen::Socket);
    socket
        .or_else(|_not_a_socket| text.parse().map(Listen::EveryPort))
        .ok()
}

impl TcpSettings {
    /// # Errors
    ///
    /// Returns an error for a value that no listener could use.
    pub(crate) fn from_global(
        global_config: &ServerConfigurationBlock,
    ) -> Result<Self, ConfigurationValidationError> {
        let Some(tcp) = global_config
            .directives
            .get("tcp")
            .and_then(|entries| entries.last())
            .and_then(|entry| entry.children.as_ref())
        else {
            return Ok(Self::default());
        };
        let mut listen = Vec::new();
        for entry in tcp.directives.get("listen").into_iter().flatten() {
            for value in &entry.args {
                let address = listen_address(value).ok_or_else(|| {
                    let message = "`listen` in the `tcp` block needs IP addresses, such as \
                                   `127.0.0.1`, or IP addresses with a port, such as `[::1]:8080`";
                    refusal(entry, message.to_owned())
                })?;
                listen.push((address, entry.span.clone()));
            }
        }
        Ok(Self {
            listen,
            send_buffer_size: setting(tcp, "send_buf", buffer_size)?,
            recv_buffer_size: setting(tcp, "recv_buf", buffer_size)?,
            backlog: setting(tcp, "backlog", backlog_size)?,
            multipath: tcp.get_flag("multipath"),
            kernel_tls: tcp
                .has_directive("kernel_tls")
                .then(|| tcp.get_flag("kernel_tls")),
        })
    }

    /// The addresses to listen on for `port`. Without `listen`, these are all of the system.
    ///
    /// # Errors
    ///
    /// Returns an error if `listen` names another port.
    pub(crate) fn addresses(
        &self,
        port: u16,
    ) -> Result<Vec<SocketAddr>, ConfigurationValidationError> {
        let mut addresses = Vec::new();
        for (listen, span) in &self.listen {
            let address = match *listen {
                Listen::EveryPort(ip) => SocketAddr::new(ip, port),
                Listen::Socket(address) if address.port() == port => address,
                Listen::Socket(address) => {
                    return Err(ConfigurationValidationError::from(format!(
                        "`listen {address}` in the `tcp` block does not fit the HTTP port {port}. \
                         Leave out its port to use the address for all HTTP ports"
                    ))
                    .with_span(span.clone()));
                }
            };
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        if addresses.is_empty() {
            let defaults = default_address::default_addresses().iter();
            addresses.extend(defaults.map(|address| SocketAddr::new(*address, port)));
        }
        Ok(addresses)
    }

    /// The listeners of `port`, one for each of the [`addresses`](Self::addresses).
    ///
    /// # Errors
    ///
    /// Returns an error if `listen` names another port.
    pub(super) fn listeners(
        &self,
        port: u16,
    ) -> Result<Vec<TcpListenerOptions>, ConfigurationValidationError> {
        let options = |address| TcpListenerOptions {
            address,
            send_buffer_size: self.send_buffer_size,
            recv_buffer_size: self.recv_buffer_size,
            backlog: self.backlog,
            multipath: self.multipath,
            kernel_tls: self.kernel_tls,
        };
        Ok(self.addresses(port)?.into_iter().map(options).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(
        directive: &str,
        value: ServerConfigurationValue,
    ) -> Result<TcpSettings, ConfigurationValidationError> {
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((name.to_owned(), vec![entry])).collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let setting = ServerConfigurationDirectiveEntry {
            args: vec![value],
            ..ServerConfigurationDirectiveEntry::default()
        };
        let tcp = ServerConfigurationDirectiveEntry {
            children: Some(block(directive, setting)),
            ..ServerConfigurationDirectiveEntry::default()
        };
        TcpSettings::from_global(&block("tcp", tcp))
    }

    // Requirement: a value that the socket cannot have is an error of the configuration.
    #[test]
    fn numbers_must_fit_the_socket_option() {
        let largest = i64::from(i32::MAX);
        for (directive, smallest) in [("backlog", -1), ("send_buf", 0), ("recv_buf", 0)] {
            for (number, is_valid) in [
                (smallest - 1, false),
                (smallest, true),
                (largest, true),
                (largest + 1, false),
            ] {
                let settings = settings(directive, ServerConfigurationValue::Number(number, None));
                assert_eq!(settings.is_ok(), is_valid, "{directive} {number}");
            }
        }
    }

    #[test]
    fn listen_needs_an_ip_address_with_the_port_of_the_listener() {
        let text = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        for (listen, address) in [
            ("127.0.0.1", "127.0.0.1:8080"),
            ("::1", "[::1]:8080"),
            ("[::1]:8080", "[::1]:8080"),
        ] {
            let addresses = settings("listen", text(listen)).unwrap().addresses(8080);
            assert_eq!(addresses.unwrap(), [address.parse().unwrap()]);
        }
        for listen in ["localhost", "127.0.0.1:", "*:8080"] {
            assert!(settings("listen", text(listen)).is_err(), "{listen}");
        }
        let error = settings("listen", text("127.0.0.1:8081"))
            .unwrap()
            .addresses(8080)
            .unwrap_err()
            .to_string();
        assert!(error.contains("127.0.0.1:8081"), "{error}");
    }
}
