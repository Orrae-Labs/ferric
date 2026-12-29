#![forbid(unsafe_code)]

use std::sync::Arc;

use ferric_http::{HttpContext, HttpFileContext};

use crate::stages::{CgiInjectStage, CgiStage};

mod config;
mod output_timeout;
mod process;
#[cfg(unix)]
mod process_group;
mod stages;
mod util;
mod validator;

pub struct CgiModuleLoader;

impl ferric_core::loader::ModuleLoader for CgiModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(validator::CgiConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "cgi",
                    usage: "cgi [bool] | cgi { ... }",
                    description: "This directive enables CGI execution and configures extension, interpreter, and environment settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_cgi")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "extension",
                    usage: "extension <.ext>",
                    description: "This directive registers a file extension as a CGI script handler.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cgi"),
            )
            .register(
                Directive {
                    name: "interpreter",
                    usage: "interpreter <.ext> <command>...",
                    description: "This directive maps a file extension to a CGI interpreter command.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cgi"),
            )
            .register(
                Directive {
                    name: "environment",
                    usage: "environment <name> <value>",
                    description: "This directive sets a CGI environment variable.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cgi"),
            )
            .register(
                Directive {
                    name: "output_timeout",
                    usage: "output_timeout <duration|false>",
                    description: "This directive sets how long a CGI program can go without output before Ferric stops it.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cgi"),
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
                DirectiveSubblock::custom("http_cgi"),
            )
            .register(
                Directive {
                    name: "pass_authorization",
                    usage: "pass_authorization [bool]",
                    description: "This directive passes the Authorization header to the script also when Ferric authenticated the request with it.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_cgi"),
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
            .push(Box::new(validator::CgiConfigurationValidator));
    }

    fn register_stages(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        registry
            .with_stage::<HttpFileContext, _>(|| Arc::new(CgiStage))
            .with_stage::<HttpContext, _>(|| Arc::new(CgiInjectStage))
    }
}
