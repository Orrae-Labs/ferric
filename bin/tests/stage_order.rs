//! The order of the pipeline stages in builds without some of the modules.

#![allow(clippy::unwrap_used, reason = "a failed step must fail the test")]

use std::collections::BTreeSet;
use std::sync::Arc;

use ferric_core::registry::{Registry, RegistryBuilder, StageFactory, StageRegistry};
use ferric_http::HttpContext;

/// Stages that redirect, refuse or limit a request.
const GUARDS: [&str; 7] = [
    "client_ip_from_header",
    "https_redirect",
    "http_response",
    "abuse_protection",
    "rate_limit",
    "basicauth",
    "forwarded_auth",
];

/// Stages that answer a request, or tell something about the content.
const HANDLERS: [&str; 8] = [
    "status_content",
    "early_hints",
    "cache",
    "compression_dictionary",
    "forward_proxy",
    "scgi",
    "fcgi_pass",
    "reverse_proxy",
];

/// Requirement: whichever modules a build leaves out, every request passes the guards that are
/// left before a handler answers it.
#[test]
fn guards_run_before_handlers_in_every_build() {
    let registry: Arc<Registry> = ferric_entrypoint::default_profile()
        .iter_mut()
        .fold(RegistryBuilder::new(), |builder, loader| {
            loader.register_stages(builder)
        })
        .build();
    let stages: Vec<(String, StageFactory<HttpContext>)> = registry
        .get_stage_registry::<HttpContext>()
        .unwrap()
        .get_ordered_factories()
        .into_iter()
        .map(|factory| (factory().name().to_owned(), factory))
        .collect();
    let named: Vec<&str> = GUARDS.into_iter().chain(HANDLERS).collect();
    for name in &named {
        assert!(stages.iter().any(|(stage, _)| stage == name), "{name}");
    }

    let mut wrong = BTreeSet::new();
    // Any of the named stages can be left out. The other stages always stay.
    for left_out in 0_u32..1 << named.len() {
        let is_left_out = |name: &str| {
            // These are in the module of `http_response`.
            let part = match name {
                "status_content" | "early_hints" => "http_response",
                other => other,
            };
            named
                .iter()
                .position(|other| *other == part)
                .is_some_and(|index| left_out & (1 << index) != 0)
        };
        let build = StageRegistry::<HttpContext>::new();
        for (_, factory) in stages.iter().filter(|(name, _)| !is_left_out(name)) {
            let factory = Arc::clone(factory);
            build.register(move || factory());
        }
        let order: Vec<String> = build
            .get_ordered_factories()
            .iter()
            .map(|factory| factory().name().to_owned())
            .collect();
        let position = |name: &str| order.iter().position(|stage| stage == name);
        for guard in GUARDS {
            for handler in HANDLERS {
                if let (Some(first), Some(second)) = (position(guard), position(handler))
                    && first > second
                {
                    wrong.insert((guard, handler));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
