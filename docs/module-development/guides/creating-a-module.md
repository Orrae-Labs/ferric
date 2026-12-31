---
title: "Creating a Ferric 3 module"
description: "Step-by-step guide to create a Ferric 3 ModuleLoader crate and wire it into a custom binary."
---

A Ferric module is a Rust library crate that implements `ModuleLoader`. You add it to a custom binary that depends on `ferric-entrypoint`. Ferric calls the loader during start-up to register stages, providers, validators, and directives.

## 1. Create the crate

```bash
cargo new ferric-http-example --lib
cd ferric-http-example
```

`Cargo.toml`:

```toml
[package]
name = "ferric-http-example"
version = "0.1.0"
edition = "2021"

[dependencies]
async-trait = "0.1"
ferric-core = { git = "https://github.com/Orrae-Labs/ferric", branch = "develop-3.x" }
ferric-http = { git = "https://github.com/Orrae-Labs/ferric", branch = "develop-3.x" }
```

> [!tip]
> For local development inside a clone of `ferric`, add a patch that redirects the git source to the local checkout, so `cargo build` works offline. The example modules repository (`https://github.com/ferronweb/ferron3-example-modules`) has a complete workspace example.

## 2. Implement `ModuleLoader`

```rust
use std::sync::Arc;
use async_trait::async_trait;
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::{RegistryBuilder, StageConstraint};
use ferric_http::HttpContext;

struct ExampleStage;

#[async_trait(?Send)]
impl Stage<HttpContext> for ExampleStage {
    fn name(&self) -> &str { "example" }
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::Before("reverse_proxy".into())]
    }
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        // read ctx.configuration, inspect ctx.req, set ctx.res
        Ok(StageOutcome::Continue)
    }
}

#[derive(Default)]
pub struct ExampleModuleLoader;

impl ModuleLoader for ExampleModuleLoader {
    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| Arc::new(ExampleStage))
    }
}
```

### Registration order

Ferric calls `ModuleLoader` methods in this order:

1. `register_configuration_adapters`
2. `register_per_protocol_configuration_blocks`
3. `register_global_configuration_validators`
4. `register_per_protocol_configuration_validators`
5. `register_scoped_configuration_validators`
6. `register_stages`
7. `register_providers`
8. `register_directives`
9. `validate_configuration`, which can refuse a configuration whose blocks do not fit together, and `listen_addresses`
10. `prepare_configuration` of every module, which reads the files that the configuration names and can refuse it
11. `register_modules`, which creates `Module` instances and can read the finalized configuration

Every method has a default no-op implementation. Override only the methods you need.

A loader must be `Send`, because the Windows service moves the loader list to its service thread.

## 3. Add directives and validators

Register editor metadata and validation:

```rust
use ferric_core::directives::{Directive, DirectiveRegistry, DirectiveSubblock};
use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidationError};

impl ModuleLoader for ExampleModuleLoader {
    fn register_directives(&mut self, registry: &mut DirectiveRegistry) {
        registry.register(
            Directive {
                name: "example_directive",
                usage: "example_directive <value>",
                description: "Example directive that does something.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::default(),
        );
    }
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ConfigurationValidator>>,
    ) {
        registry.push(Box::new(ExampleValidator));
    }
}

struct ExampleValidator;
impl ConfigurationValidator for ExampleValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        ferric_core::validate_directive!(
            config, ctx.used_directives, example_directive,
            optional args(1) => [ferric_core::config::ServerConfigurationValue::String(_, _)],
            {}
        );
        Ok(())
    }
}
```

Mark directives as used, so that `UnknownDirective` diagnostics stay accurate. A directive in the global block that no global validator uses and that is not in `register_directives` is a configuration error. The `validate_directive!` and `validate_nested!` helpers from `ferric-core` cover most cases.

## 4. Wire the module into a binary

Create a binary crate that depends on `ferric-entrypoint` and the module:

```toml
[dependencies]
ferric-entrypoint = { git = "https://github.com/Orrae-Labs/ferric", branch = "develop-3.x", features = ["profile-default"] }
ferric-http-example = { path = "../ferric-http-example" }
```

`src/main.rs`:

```rust
fn main() {
    ferric_entrypoint::init();
    let mut profile = ferric_entrypoint::default_profile();
    profile.push(Box::new(ferric_http_example::ExampleModuleLoader::default()));
    ferric_entrypoint::main(profile);
}
```

> [!note]
> Modules are statically linked, so the binary must recompile when the module list changes. Build with `cargo build -r -p your-binary` and run with `./target/release/your-binary run -c ferric.conf`.

## 5. Test the module

- Unit tests: test `Stage::run` with a synthetic `HttpContext`. The `ferric-http-header-append` tests in the example repository show the pattern.
- `ferric validate -c ferric.conf`: checks validation without starting the server.
- `ferric directives | jq .`: confirms that the directives appear in the schema.
- End-to-end: build an image with `e2e/Dockerfile.test` and run `testcontainers` tests that send real HTTP requests.

## Choosing the right extension point

| Need                                                    | Use                               |
| ------------------------------------------------------- | --------------------------------- |
| Per-request logic                                       | `Stage<C>`                        |
| Long-lived listener or background task                  | `Module` + `Runtime`              |
| Pluggable backend (TLS, DNS, observability, log format) | `Provider<C>`                     |
| New config source                                       | `ConfigurationAdapter`            |
| Editor support                                          | `Directive` + `DirectiveRegistry` |
| Config errors and warnings                              | `ConfigurationValidator`          |

## Next steps

- Read [Module API](/docs/module-development/concepts/module-api) for trait details and helpers.
- Check [Examples](/docs/module-development/guides/examples) for runnable crates to use as a starting point.
- See [Naming conventions](/docs/module-development/guides/naming-conventions) for directive and crate names.
