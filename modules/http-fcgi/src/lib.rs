#![forbid(unsafe_code)]

use std::sync::Arc;

use cegla_fcgi::client::SendRequest;
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_http::{HttpContext, HttpFileContext};
use http_body_util::combinators::UnsyncBoxBody;

use crate::stages::{FcgiFileStage, FcgiPassStage};

mod client;
mod config;
mod stages;
mod util;
mod validator;

const DEFAULT_CONCURRENT_CONNECTIONS: usize = 16384;

pub type ProxyBody = UnsyncBoxBody<bytes::Bytes, std::io::Error>;

/// Pooled `FastCGI` connection, keyed by backend URL.
pub type ConnpoolItem = connpool::Item<String, SendRequest<ProxyBody>>;

pub struct FcgiModuleLoader {
    client: Arc<client::FcgiClient>,
}

impl Default for FcgiModuleLoader {
    fn default() -> Self {
        Self {
            client: Arc::new(client::FcgiClient::new(Some(
                DEFAULT_CONCURRENT_CONNECTIONS,
            ))),
        }
    }
}

/// The value of `fcgi_concurrent_conns`. `None`, for `false`, means no limit.
fn concurrent_connections(global_config: &ServerConfigurationBlock) -> Option<usize> {
    match global_config.get_value("fcgi_concurrent_conns") {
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

impl ferric_core::loader::ModuleLoader for FcgiModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "fcgi",
                    usage: "fcgi [bool] | fcgi { ... }",
                    description: "This directive enables FastCGI proxying with backend, extension, environment, and connection settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_fcgi")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "fcgi_php",
                    usage: "fcgi_php <url> | fcgi_php false",
                    description: "This directive enables PHP-FPM support as a shorthand for fcgi with .php extension.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "fcgi_concurrent_conns",
                    usage: "fcgi_concurrent_conns <limit>",
                    description: "This directive sets the global limit for concurrent FastCGI connections.",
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
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(validator::FcgiConfigurationValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(validator::FcgiConfigurationValidator));
    }

    fn register_stages(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let client = self.client.clone();
        let client2 = client.clone();
        registry
            .with_stage::<HttpContext, _>(move || Arc::new(FcgiPassStage::new(client.clone())))
            .with_stage::<HttpFileContext, _>(move || Arc::new(FcgiFileStage::new(client2.clone())))
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferric_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.client
            .set_global_limit(concurrent_connections(&config.global_config));
        Ok(())
    }
}

/// Registers the directives inside an `fcgi { ... }` block.
fn register_subblock_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
                Directive {
                    name: "backend",
                    usage: "backend <url>",
                    description: "This directive specifies the FastCGI backend URL.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "extension",
                    usage: "extension <.ext>...",
                    description: "This directive registers file extensions as FastCGI script handlers.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "environment",
                    usage: "environment <name> <value>",
                    description: "This directive sets a FastCGI environment variable.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "pass",
                    usage: "pass [bool]",
                    description: "This directive passes files that match extensions to the backend for processing.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "keepalive",
                    usage: "keepalive [bool]",
                    description: "This directive enables keepalive connections to the FastCGI backend.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "limit",
                    usage: "limit <count>",
                    description: "This directive sets the per-backend connection pool limit for FastCGI.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "request_buffer",
                    usage: "request_buffer <bytes>",
                    description: "This directive sets the largest request body without a length that Ferric keeps in the memory to find out its length.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            )
            .register(
                Directive {
                    name: "pass_authorization",
                    usage: "pass_authorization [bool]",
                    description: "This directive passes the Authorization header to the FastCGI application also when Ferric authenticated the request with it.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_fcgi"),
            );
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{ServerConfiguration, ServerConfigurationDirectiveEntry};
    use ferric_core::loader::ModuleLoader;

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
                    std::iter::once(("fcgi_concurrent_conns".to_string(), vec![entry])).collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    // Requirement: `fcgi_concurrent_conns` limits the connections to all
    // backends together, for stages that exist already as well.
    #[test]
    fn the_global_limit_is_applied_at_each_load() {
        let mut loader = FcgiModuleLoader::default();
        let registry = ferric_core::registry::RegistryBuilder::new().build();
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
