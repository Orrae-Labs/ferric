//! HTTP response cache with LSCache-compatible response header controls.

#![forbid(unsafe_code)]

mod config;
mod groups;
mod lscache;
mod policy;
mod search;
mod stage;
mod store;
mod structured;
mod validator;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::lscache::{
        LS_CACHE_CONTROL, LS_PURGE, LS_TAG, LS_VARY, PurgeSelector, parse_litespeed_cache_control,
        parse_litespeed_purge, parse_litespeed_tags, parse_litespeed_vary,
    };
    pub use crate::policy::CacheScope;
}

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use ferric_core::config::validator::ConfigurationValidator;
use ferric_core::loader::ModuleLoader;
use ferric_core::registry::RegistryBuilder;
use ferric_core::shutdown::{CONFIGURATION_TOKEN, PerConfiguration};
use ferric_http::HttpContext;

pub use stage::HttpCacheStage;
pub use validator::HttpCacheConfigurationValidator;

use crate::config::{CacheZoneId, configured_zones};
use crate::store::persist::writer::PersistManager;

pub struct HttpCacheModuleLoader {
    cache: Option<Arc<HttpCacheModule>>,
    persist: Arc<PersistManager>,
    /// Empty until the module starts.
    secondary_runtime: Arc<OnceLock<tokio::runtime::Handle>>,
    stage: Option<Arc<HttpCacheStage>>,
    zones: Arc<PerConfiguration<Arc<HashSet<CacheZoneId>>>>,
}

impl HttpCacheModuleLoader {
    /// Drops the zones that `config` doesn't have, once Ferric uses it.
    fn release_zones_after_reload(&self, config: &ferric_core::config::ServerConfiguration) {
        let previous = self.zones.get();
        self.zones.set(Arc::new(configured_zones(config)));
        let (Some((previous, _)), Some(stage), Some(runtime)) =
            (previous, &self.stage, self.secondary_runtime.get())
        else {
            return;
        };
        let loaded = CONFIGURATION_TOKEN.load_full();
        let zones = Arc::clone(&self.zones);
        let stage = Arc::clone(stage);
        runtime.spawn(async move {
            tokio::select! {
                () = previous.cancelled() => {
                    if let Some((_, configured)) = zones.get() {
                        stage.release_zones_except(&configured).await;
                    }
                }
                // Ferric refused the configuration.
                () = loaded.cancelled() => {}
            }
        });
    }
}

impl Default for HttpCacheModuleLoader {
    fn default() -> Self {
        Self {
            cache: None,
            persist: PersistManager::new(),
            secondary_runtime: Arc::new(OnceLock::new()),
            stage: None,
            zones: Arc::default(),
        }
    }
}

impl ModuleLoader for HttpCacheModuleLoader {
    #[inline]
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        register_cache_policy_directives(registry);
        register_cache_litespeed_directives(registry);
        register_cache_stale_directives(registry);
        register_cache_purge_directives(registry);
        register_cache_persist_directives(registry);
    }

    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(HttpCacheConfigurationValidator));
    }

    #[inline]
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
            .push(Box::new(HttpCacheConfigurationValidator));
    }

    #[inline]
    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let stage = Arc::new(HttpCacheStage::new(
            self.persist.clone(),
            self.secondary_runtime.clone(),
        ));
        self.stage = Some(Arc::clone(&stage));
        registry.with_stage::<HttpContext, _>(move || stage.clone())
    }

    #[inline]
    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Rebuild the event sink handle on every load so persistence log
        // events follow the latest observability configuration.
        let events =
            ferric_observability::build_composite_sink(&registry, &config.global_config, None);
        self.persist.attach_events(events);
        self.release_zones_after_reload(&config);
        if self.cache.is_none() {
            let module = Arc::new(HttpCacheModule {
                persist: self.persist.clone(),
                secondary_runtime: self.secondary_runtime.clone(),
            });
            modules.push(module.clone());
            self.cache = Some(module);
        }
        Ok(())
    }
}

fn register_cache_policy_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "cache",
                usage: "cache [bool] | cache { ... }",
                description: "This directive enables or configures HTTP response caching with zone, policy, and purge settings.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: Some(DirectiveSubblock::custom("http_cache")),
            },
            DirectiveSubblock::default(),
        )
        .register(
            Directive {
                name: "max_entries",
                usage: "max_entries <count>",
                description: "This directive sets the maximum number of cache entries.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "max_response_size",
                usage: "max_response_size <bytes>",
                description: "This directive sets the maximum response body size in bytes for caching.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "zone",
                usage: "zone <name> | zone <name> { ... }",
                description: "This directive assigns a host to a named cache zone or defines a named zone at global scope.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "vary",
                usage: "vary <header>...",
                description: "This directive adds request header names to include in the cache key.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "vary_cookies",
                usage: "vary_cookies <cookie>...",
                description: "This directive adds cookie names to include in the cache key.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "ignore",
                usage: "ignore <header>...",
                description: "This directive strips response headers from the cached representation.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        );
}

fn register_cache_litespeed_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "litespeed_override_cache_control",
                usage: "litespeed_override_cache_control [bool]",
                description: "This directive allows X-LiteSpeed-Cache-Control to override standard Cache-Control headers.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "emit_litespeed_headers",
                usage: "emit_litespeed_headers [bool]",
                description: "This directive enables X-LiteSpeed-Cache response headers on cached responses.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "ignore_request_cache_control",
                usage: "ignore_request_cache_control [bool]",
                description: "This directive ignores client Cache-Control and Pragma headers.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        );
}

fn register_cache_stale_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "enable_stale_while_revalidate",
                usage: "enable_stale_while_revalidate [bool]",
                description: "This directive enables serving stale responses while revalidating in the background.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "enable_stale_if_error",
                usage: "enable_stale_if_error [bool]",
                description: "This directive enables serving stale responses when the backend is unavailable.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "coalesce_timeout",
                usage: "coalesce_timeout <seconds>",
                description: "This directive sets how long a coalesced request waits for the in-flight fetch leader before fetching upstream itself.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        );
}

fn register_cache_purge_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "purge_method",
                usage: "purge_method [bool]",
                description: "This directive enables PURGE HTTP method for cache invalidation.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "purge_allowed_ips",
                usage: "purge_allowed_ips <ip-or-cidr>...",
                description: "This directive restricts cache PURGE requests to specific IPs or CIDR ranges.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "purge_propagation",
                usage: "purge_propagation { ... }",
                description: "This directive enables multi-instance purge propagation with control-plane settings.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "control_plane_url",
                usage: "control_plane_url <url>",
                description: "This directive sets the control-plane URL for purge propagation.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "shared_secret",
                usage: "shared_secret <value>",
                description: "This directive sets the shared secret for inter-node purge authentication.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "node_id",
                usage: "node_id <id>",
                description: "This directive sets the node identifier for purge propagation.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        );
}

fn register_cache_persist_directives(registry: &mut ferric_core::directives::DirectiveRegistry) {
    use ferric_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: "persist",
                usage: "persist <directory>",
                description: "This directive sets the directory where cached responses are kept for the next start.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "persist_interval",
                usage: "persist_interval <duration>",
                description: "This directive sets how often changes to the cache are written to disk.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        )
        .register(
            Directive {
                name: "persist_private",
                usage: "persist_private [bool]",
                description: "This directive also keeps private responses on disk.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_cache"),
        );
}

pub struct HttpCacheModule {
    persist: Arc<PersistManager>,
    secondary_runtime: Arc<OnceLock<tokio::runtime::Handle>>,
}

impl ferric_core::Module for HttpCacheModule {
    #[inline]
    fn name(&self) -> &'static str {
        "http-cache"
    }

    #[inline]
    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let persist = self.persist.clone();
        // A second start keeps the handle from the first one.
        let _runtime_already_set = self.secondary_runtime.set(runtime.block_on(async move {
            // `start` grabs the current tokio handle, which is the secondary
            // runtime while running inside `block_on`.
            persist.start();
            tokio::runtime::Handle::current()
        }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationHostFilters, ServerConfigurationPort,
    };
    use ferric_core::shutdown::ConfigurationLoad;

    use super::*;
    use crate::config::DEFAULT_HOST_ZONE;

    /// A configuration in which each of `hosts` has a `cache` directive.
    fn configuration(hosts: &[&str]) -> ServerConfiguration {
        let cache = ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    "cache".to_owned(),
                    vec![ServerConfigurationDirectiveEntry::default()],
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        let hosts = hosts.iter().map(|host| {
            let filters = ServerConfigurationHostFilters {
                ip: None,
                host: Some((*host).to_owned()),
            };
            (filters, cache.clone())
        });
        let port = ServerConfigurationPort {
            port: None,
            hosts: hosts.collect(),
        };
        ServerConfiguration {
            ports: std::iter::once(("http".to_owned(), vec![port])).collect(),
            ..ServerConfiguration::default()
        }
    }

    fn host_zone(host: &str) -> CacheZoneId {
        CacheZoneId::Host(host.to_owned())
    }

    #[test]
    fn only_a_configuration_with_a_cache_has_zones() {
        assert_eq!(configured_zones(&configuration(&[])), HashSet::new());
        assert_eq!(
            configured_zones(&configuration(&["example.com"])),
            HashSet::from([host_zone("example.com"), host_zone(DEFAULT_HOST_ZONE)])
        );
    }

    // Requirement: zones are released when the new configuration is in use, and
    // stay when Ferric refuses it.
    #[test]
    fn an_accepted_reload_releases_zones() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut loader = HttpCacheModuleLoader::default();
        loader
            .secondary_runtime
            .set(runtime.handle().clone())
            .unwrap();
        let _registry = loader.register_stages(RegistryBuilder::new());
        let stage = loader.stage.clone().unwrap();

        let load = ConfigurationLoad::begin();
        loader.release_zones_after_reload(&configuration(&["example.com"]));
        load.accept();
        let zone_id = host_zone("example.com");
        let zone = runtime.block_on(async {
            let empty = LayeredConfiguration::new();
            Arc::downgrade(&stage.get_or_create_zone(&zone_id, &empty).await)
        });

        let load = ConfigurationLoad::begin();
        loader.release_zones_after_reload(&configuration(&[]));
        drop(load);
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(zone.upgrade().is_some());

        let load = ConfigurationLoad::begin();
        loader.release_zones_after_reload(&configuration(&["example.org"]));
        load.accept();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while zone.upgrade().is_some() {
            assert!(std::time::Instant::now() < deadline, "not released");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
