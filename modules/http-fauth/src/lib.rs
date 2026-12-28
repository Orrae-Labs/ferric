#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferron_http::HttpContext;
use http_body_util::combinators::UnsyncBoxBody;

use crate::client::ForwardedAuthClient;
use crate::config::ForwardedAuthConfig;
use crate::validator::ForwardedAuthenticationConfigurationValidator;

use crate::client::SendRequestWrapper;

mod client;
mod config;
mod stage;
mod validator;

const DEFAULT_CONCURRENT_CONNECTIONS: usize = 16384;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type ProxyBody = UnsyncBoxBody<bytes::Bytes, std::io::Error>;

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct ConnpoolKey {
    url: String,
    unix_socket: Option<String>,
    /// Part of the key, so that a backend that needs a verified certificate never
    /// gets a connection opened without verification.
    no_verification: bool,
}

impl ConnpoolKey {
    fn new(config: &ForwardedAuthConfig) -> Self {
        Self {
            url: config.backend_url.clone(),
            unix_socket: config.unix_socket.clone(),
            no_verification: config.no_verification,
        }
    }
}

type ConnpoolItem = connpool::Item<ConnpoolKey, ConnpoolItemInner>;

struct ConnpoolItemInner {
    client: SendRequestWrapper,
}

pub struct ForwardedAuthenticationModuleLoader {
    client: ForwardedAuthClient,
}

impl Default for ForwardedAuthenticationModuleLoader {
    fn default() -> Self {
        Self {
            client: ForwardedAuthClient::new(Some(DEFAULT_CONCURRENT_CONNECTIONS)),
        }
    }
}

/// The value of `auth_to_concurrent_conns`. `None`, for `false`, means no limit.
fn concurrent_connections(global_config: &ServerConfigurationBlock) -> Option<usize> {
    match global_config.get_value("auth_to_concurrent_conns") {
        Some(ServerConfigurationValue::Boolean(false, _)) => None,
        value => Some(
            value
                .and_then(ServerConfigurationValue::as_number)
                .filter(|&limit| limit > 0)
                .map_or(DEFAULT_CONCURRENT_CONNECTIONS, |limit| {
                    usize::try_from(limit).unwrap_or(usize::MAX)
                }),
        ),
    }
}

impl ferron_core::loader::ModuleLoader for ForwardedAuthenticationModuleLoader {
    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "auth_to",
                    usage: "auth_to <url> | auth_to { ... }",
                    description: "This directive enables forwarded authentication proxying with backend, copy, and timeout settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_auth_to")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "auth_to_concurrent_conns",
                    usage: "auth_to_concurrent_conns <limit>",
                    description: "This directive sets the global limit for concurrent auth-to backend connections.",
                    applicable_protocols: Some(&["http"]),
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            );
        register_subblock_directives(registry);
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(ForwardedAuthenticationConfigurationValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(ForwardedAuthenticationConfigurationValidator));
    }

    fn register_stages(
        &mut self,
        registry: ferron_core::registry::RegistryBuilder,
    ) -> ferron_core::registry::RegistryBuilder {
        let client = Arc::new(self.client.clone());
        registry.with_stage::<HttpContext, _>(move || {
            Arc::new(stage::ForwardedAuthenticationStage::new(client.clone()))
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferron_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferron_core::Module>>,
        config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.client
            .set_global_limit(concurrent_connections(&config.global_config));
        let hosts = config.ports.values().flatten().flat_map(|port| &port.hosts);
        let mut blocks = hosts
            .map(|(_, block)| block)
            .chain([&*config.global_config]);
        if blocks.any(|block| block.has_directive("auth_to")) {
            self.client.load_system_certificates();
        }
        Ok(())
    }
}

/// Registers the connection directives inside an `auth_to { ... }` block.
fn register_subblock_directives(registry: &mut ferron_core::directives::DirectiveRegistry) {
    use ferron_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "url",
                usage: "url <url>",
                description: "This directive sets the forwarded authentication backend URL.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "unix",
                usage: "unix <path>",
                description: "This directive sets the Unix socket path for the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "limit",
                usage: "limit <count>",
                description: "This directive sets the per-backend connection limit for auth.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "idle_timeout",
                usage: "idle_timeout <duration>",
                description: "This directive sets the idle timeout for auth backend connections.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "no_verification",
                usage: "no_verification [bool]",
                description:
                    "This directive disables TLS certificate verification for the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        );
    register_request_directives(registry);
}

/// Registers the request and response handling directives inside an `auth_to { ... }` block.
fn register_request_directives(registry: &mut ferron_core::directives::DirectiveRegistry) {
    use ferron_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "copy",
                usage: "copy <header>...",
                description: "This directive copies headers from the auth response to the original request.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "request_header",
                usage: "request_header +Name <value> | request_header -Name | request_header Name <value>",
                description: "This directive adds, removes, or replaces a header on the request sent to the auth backend.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "last",
                usage: "last [bool]",
                description: "This directive skips the auth_to entries that follow in the same block.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "intercept_errors",
                usage: "intercept_errors [bool]",
                description: "This directive enables interception of upstream error responses for custom handling.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "append_uri",
                usage: "append_uri [bool]",
                description: "This directive enables appending the URI to the backend URL.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        )
        .register(
            Directive {
                name: "method",
                usage: "method <method>",
                description: "This directive sets the HTTP method used for forwarded authentication. Default: GET",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_auth_to"),
        );
}

#[cfg(test)]
mod tests {
    use ferron_core::config::{ServerConfiguration, ServerConfigurationDirectiveEntry};
    use ferron_core::loader::ModuleLoader;

    use super::*;

    fn config(limit: ServerConfigurationValue) -> Arc<ServerConfiguration> {
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![limit],
            children: None,
            span: None,
        };
        Arc::new(ServerConfiguration {
            global_config: Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once(("auth_to_concurrent_conns".to_string(), vec![entry]))
                        .collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    // Requirement: `auth_to_concurrent_conns` limits the connections to all
    // backends together, for stages that exist already as well.
    #[test]
    fn the_global_limit_is_applied_at_each_load() {
        let mut loader = ForwardedAuthenticationModuleLoader::default();
        let registry = ferron_core::registry::RegistryBuilder::new().build();
        let client = loader.client.clone();
        let mut load = |config| {
            loader
                .register_modules(Arc::clone(&registry), &mut Vec::new(), config)
                .unwrap();
            client.take_connections(3).len()
        };
        assert_eq!(load(config(ServerConfigurationValue::Number(2, None))), 2);
        assert_eq!(load(config(ServerConfigurationValue::Number(1, None))), 1);
        for unlimited in [
            ServerConfigurationValue::Boolean(false, None),
            ServerConfigurationValue::Number(i64::MAX, None),
        ] {
            assert_eq!(load(config(unlimited)), 3);
        }
        assert_eq!(load(Arc::default()), 3);
    }
}
