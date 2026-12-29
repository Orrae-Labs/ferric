#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_http::HttpContext;

use crate::stage::ScgiStage;

mod config;
mod stage;
mod util;
mod validator;

#[cfg(test)]
mod socket_tests;

pub struct ScgiModuleLoader;

impl ferric_core::loader::ModuleLoader for ScgiModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(validator::ScgiConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "scgi",
                    usage: "scgi <url> | scgi { ... }",
                    description: "This directive enables SCGI proxying with backend and environment settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_scgi")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "backend",
                    usage: "backend <url>",
                    description: "This directive specifies the SCGI backend URL (tcp:// or unix://).",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_scgi"),
            )
            .register(
                Directive {
                    name: "environment",
                    usage: "environment <name> <value>",
                    description: "This directive sets an SCGI environment variable.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_scgi"),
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
                DirectiveSubblock::custom("http_scgi"),
            )
            .register(
                Directive {
                    name: "pass_authorization",
                    usage: "pass_authorization [bool]",
                    description: "This directive passes the Authorization header to the SCGI application also when Ferric authenticated the request with it.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_scgi"),
            );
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
            .push(Box::new(validator::ScgiConfigurationValidator));
    }

    fn register_stages(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| Arc::new(ScgiStage))
    }
}
