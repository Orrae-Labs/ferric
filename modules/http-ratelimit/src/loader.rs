//! Module loader implementation for HTTP rate limiting.

use std::collections::HashMap;
use std::sync::Arc;

use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;
use parking_lot::Mutex;

use crate::backends::runtime::capture_secondary_handle;
use crate::backends::{ValkeyBackend, check};
use crate::config::{RateLimitConfig, configured_limits};
use crate::stage::{RateLimitEngine, RateLimitStage, ValkeyServers};
use crate::validator::RateLimitValidator;

#[derive(Default)]
pub struct HttpRateLimitModuleLoader {
    /// Shared with the stages, which stay the same when a configuration is loaded.
    engine: Arc<RateLimitEngine>,
}

/// Runtime module that captures the secondary Tokio handle for Valkey I/O, and
/// checks the Valkey servers.
pub struct HttpRateLimitModule {
    engine: Arc<RateLimitEngine>,
    rules: Vec<RateLimitConfig>,
    /// The engine takes them at the start.
    servers: Mutex<ValkeyServers>,
}

impl ferric_core::Module for HttpRateLimitModule {
    #[inline]
    fn name(&self) -> &'static str {
        "http-ratelimit"
    }

    #[inline]
    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Not before this, because Ferric could still refuse the configuration.
        let servers = std::mem::take(&mut *self.servers.lock());
        let servers = self.engine.load(&self.rules, servers);
        let handle = capture_secondary_handle(runtime);
        // The server starts without waiting, because it also works while Valkey is down.
        for server in servers {
            handle.spawn(async move {
                if let Err(message) = check(&server).await {
                    ferric_core::log_error!("{message}");
                }
            });
        }
        Ok(())
    }
}

#[cfg(test)]
impl HttpRateLimitModuleLoader {
    pub(crate) const fn engine(&self) -> &Arc<RateLimitEngine> {
        &self.engine
    }
}

impl ModuleLoader for HttpRateLimitModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        register_rate_limit_directives(registry);
        register_backend_directives(registry);
        register_backend_tls_directives(registry);
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(RateLimitValidator));
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(RateLimitValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let engine = Arc::clone(&self.engine);
        registry.with_stage::<ferric_http::HttpContext, _>(move || {
            Arc::new(RateLimitStage::new(engine.clone()))
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let limits = configured_limits(&config);
        let mut servers = ValkeyServers::new();
        for server in &limits.valkey {
            let backend = ValkeyBackend::new(server)?;
            servers.insert(server.fingerprint(), Arc::new(backend));
        }
        modules.push(Arc::new(HttpRateLimitModule {
            engine: Arc::clone(&self.engine),
            rules: limits.rules,
            servers: Mutex::new(servers),
        }));
        Ok(())
    }
}

/// Register the `rate_limit` directive and its subdirectives.
fn register_rate_limit_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
                Directive {
                    name: "rate_limit",
                    usage: "rate_limit { ... }",
                    description: "This directive configures rate limiting with rate, burst, key, deny status, bucket TTL, max buckets, throttle, log rejections, and zone settings.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_rate_limit")),
                },
                DirectiveSubblock::default(),
            )
        .register(
            Directive {
                name: "rate",
                usage: "rate <count>",
                description: "This directive sets the rate limit in requests per second.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        )
        .register(
            Directive {
                name: "burst",
                usage: "burst <count>",
                description: "This directive sets the burst size for the rate limiter.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        )
        .register(
            Directive {
                name: "key",
                usage: "key <type>",
                description: "This directive selects the rate limit key type: remote_address, uri, or request.header.<name>.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        )
        .register(
            Directive {
                name: "deny_status",
                usage: "deny_status <code>",
                description: "This directive sets the HTTP status code returned when rate limit is exceeded.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        )
        .register(
            Directive {
                name: "bucket_ttl",
                usage: "bucket_ttl <duration>",
                description: "This directive sets the TTL for rate limit buckets.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        )
        .register(
            Directive {
                name: "max_buckets",
                usage: "max_buckets <count>",
                description: "This directive sets the maximum number of rate limit buckets.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        );
    register_rate_limit_behaviour_directives(registry);
}

/// Register the `rate_limit` subdirectives that control throttling, logging and zones.
fn register_rate_limit_behaviour_directives(
    registry: &mut ferric_core::directives::DirectiveRegistry,
) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
            .register(
                Directive {
                    name: "throttle",
                    usage: "throttle [bool]",
                    description: "This directive enables throttling instead of denying requests when rate limit is exceeded.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rate_limit"),
            )
            .register(
                Directive {
                    name: "log_rejections",
                    usage: "log_rejections [bool]",
                    description: "This directive re-enables per-request rate limit rejection debug logs for forensics. Defaults to off; only the first rejection per key per minute is logged.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_rate_limit"),
            )
        .register(
            Directive {
                name: "zone",
                usage: "zone <name>",
                description: "This directive assigns or defines a named rate limit zone.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_rate_limit"),
        );
}

/// Register the `backend` directive and its subdirectives.
fn register_backend_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "rate_limit_backend",
                usage: "rate_limit_backend { ... }",
                description: "This directive configures the rate limit storage backend (memory or Valkey). Inherits from global scope when not set.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: Some(DirectiveSubblock::custom("http_ratelimit_backend")),
            },
            DirectiveSubblock::default(),
        )
        .register(
            Directive {
                name: "type",
                usage: "type <memory|valkey>",
                description: "This directive selects the rate limit backend type.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "url",
                usage: "url <valkey://...|valkeys://...>",
                description: "This directive sets the Valkey URL (required for valkey backends).",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "key_prefix",
                usage: "key_prefix <prefix>",
                description: "This directive sets the prefix for Valkey rate limit keys.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "timeout",
                usage: "timeout <milliseconds>|<duration>",
                description: "This directive sets the per-request timeout for Valkey operations.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "fail_open",
                usage: "fail_open [bool]",
                description: "This directive controls whether Valkey errors allow (true, default) or deny (false) requests.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        );
}

/// Register the subdirectives of `rate_limit_backend` for TLS.
fn register_backend_tls_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "ca",
                usage: "ca <path>",
                description: "This directive sets the CA bundle that the certificate of a Valkey server with TLS must come from.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "cert",
                usage: "cert <path>",
                description: "This directive sets the TLS client certificate for a Valkey server.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        )
        .register(
            Directive {
                name: "key",
                usage: "key <path>",
                description: "This directive sets the key of the TLS client certificate for a Valkey server.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_ratelimit_backend"),
        );
}
