---
title: "Module API"
description: "Introduction to the Ferric 3 module API: ModuleLoader, Stage, Provider, Module, ConfigurationAdapter and helpers."
---

A Ferric module implements a few traits from `ferric-core` and registers them. The sections below list each trait, its purpose, and the source file with full details.

## `ModuleLoader`

Trait: `ferric_core::loader::ModuleLoader` (file: `core/src/loader.rs`).

`ModuleLoader` is the registration entry point. Derive `Default` and override only the methods the module needs. Every method has a no-op default.

Typical overrides:

- `register_stages`: call `registry.with_stage::<C, _>(|| Arc::new(MyStage))`.
- `register_providers`: call `registry.with_provider::<C, _>(|| Arc::new(MyProvider))`.
- `register_directives`: call `registry.register(Directive { ... }, subblock)`.
- `register_*_validators`: push validators or insert scoped validators.
- `listen_addresses`: return the TCP addresses that the module listens on, so that Ferric refuses a configuration in which two listeners need the same port.
- `validate_configuration`: check rules that span several blocks, such as two hosts on one listener. Return `Err` to refuse the configuration on load, on reload, and in `ferric validate`, or return `SecurityWarning` diagnostics to report a configuration that can be used.
- `register_configuration_adapters`: insert `Box<dyn ConfigurationAdapter>`.
- `prepare_configuration`: do the part of `register_modules` that can fail, such as reading certificate files, and keep the result in the loader. Ferric calls it for every module before the first `register_modules`, so a refused reload changes nothing. Do not change anything here that requests use.
- `register_modules`: read `ServerConfiguration`, create `Arc<dyn Module>`, and push it into `modules`. Return `Err` to abort start-up.

## `Stage<C>`

Trait: `ferric_core::pipeline::Stage<C>` (file: `core/src/pipeline.rs`).

Stages form the request pipeline. `C` is the context type, for example `HttpContext`, `HttpFileContext`, or `HttpErrorContext` (types in `types/http`).

- `name() -> &str`: unique within `C`.
- `constraints() -> Vec<StageConstraint>`: `Before` and `After` ordering.
- `is_applicable(config: Option<&ServerConfigurationBlock>) -> bool`: called when building with `StageRegistry::build_with_config`. Return `false` to omit the stage when its directive is absent.
- `run(&self, ctx: &mut C) -> Result<StageOutcome, PipelineError>`: forward pass. `Ok(StageOutcome::Continue)` continues, `Ok(StageOutcome::Stop)` stops gracefully, and `Err` stops with an error.
- `run_inverse(&self, ctx: &mut C) -> Result<(), PipelineError>`: reverse pass for cleanup and response modification.

Per-request state goes into `ctx.extensions` (`TypeMap`). Threads share stages, so do not store request state in `self`.

A client takes every success for a `CONNECT` request as an open tunnel. A stage that answers a `CONNECT` and takes over the connection has to say so before it returns:

```rust
ctx.extensions.insert::<ferric_http::connection::OpensTunnel>(());
```

Without it, the HTTP server replaces a success by `501` and logs a warning. Other responses to a `CONNECT`, such as `403`, need no key. Extended CONNECT, which HTTP/2 clients use for WebSocket, does not use the key: the stage answers with `101 Switching Protocols`, which the client gets as `200`, and any other success becomes `501`.

A stage that keeps responses or other results for later requests needs to know which configuration they belong to. `HttpContext` has two fields for this:

- `configuration_id: Option<ConfigurationId>`: equal for two requests exactly when the same host, `location`, `if`, `if_not` and `handle_error` blocks match them. It stays the same after a reload. It does not cover the directives in the blocks or the values of interpolated strings.
- `listener_port: Option<u16>`: the port that Ferric accepted the connection on, or `None` for a Unix socket. The port in `local_address` can come from a PROXY header instead.

A stage can answer the client at once and leave work for the stages after it, for example to refresh a stored response. It sets `ctx.background` to a `BackgroundRequest` with its own name and a context from `ctx.background_get()`. After the request, the server runs the pipeline for that context from the named stage on, and drops the response. It drops the context without running it when 64 others run already. The stage has to recognize the context in `run`, for example by an extension that it put there, and return `Continue`.

## `Provider<C>` and `DnsClient`, `TlsResolver`, `EventSink`

Traits: `ferric_core::providers::Provider<C>` (`core/src/providers.rs`), plus domain types in `types/tls`, `types/dns`, and `types/observability`.

Ferric discovers providers by type and name at runtime:

```rust
registry.with_provider::<TlsContext, _>(|| Arc::new(MyTlsProvider));
let provider = registry.get_provider_registry::<TlsContext>().unwrap().get("my_tls").unwrap();
```

Common families:

- `Provider<TlsContext>`: `execute` sets `ctx.resolver: Option<Arc<dyn TlsResolver>>`.
- `Provider<DnsContext>`: `execute` sets `ctx.client: Option<Arc<dyn DnsClient>>`.
- `Provider<ObservabilityContext>`: `execute` sets `ctx.sink: Option<Arc<dyn EventSink>>`.
- `Provider<LogFormatterContext>` and `Provider<ApplicationLogFormatterContext>`: `execute` sets `ctx.output: Option<String>`.

Scoped validators use `config_validator_scoped_key!(ns, name)` with the namespaces `tls`, `dns`, `observability`, `logformat`, and so on. The key must match `Provider::name()`.

## `Module`

Trait: `ferric_core::Module` (`core/src/lib.rs`).

`Module` represents long-lived components. `Module::start(&self, runtime: &mut Runtime)` spawns tasks. Use:

- `runtime.spawn_primary_task(|| Box::pin(async { ... }))` for per-CPU zincio tasks.
- `runtime.spawn_secondary_task(async { ... })` for tokio tasks.
- `runtime.spawn_primary_task_on(idx, ...)` to pin a task to a specific CPU.

If your module accepts requests from clients, return `true` from `Module::accepts_clients`. Ferric starts these modules last, so that the other modules are ready for the first request.

An error from `start` ends the process when the server starts. After a reload, the new configuration is in use already, so Ferric logs the error and keeps running. Do everything that can fail in `register_modules`, where an error refuses the reload. To listen on a TCP port, use the functions in `core/src/listeners.rs`, so that a port can move from one module to another.

Await `shutdown_requested()` (from `core/src/shutdown.rs`) to handle a graceful stop. A task that lets clients in ends then. What serves a client holds a `ClientWork`, so that the stop waits for it, and breaks off when `client_work_aborted()` resolves. Work that has to be complete before the process ends, such as writing the last events, goes into a hook with `before_exit`.

For a task that belongs to one configuration, call `CONFIGURATION_TOKEN.load_full()` in `register_modules` or `start` and end the task when that token is cancelled. This happens once another configuration has replaced the one of the task. `RELOAD_TOKEN` only requests a reload, which Ferric can still refuse, so don't stop work because of it.

## `ConfigurationAdapter` and `ConfigurationSource`

Traits: `ferric_core::config::adapter::{ConfigurationAdapter, ConfigurationSource, ConfigurationWatcher}` (`core/src/config/adapter.rs`).

- `adapt(&self, params: &HashMap<String,String>) -> AdaptResult` returns `(ServerConfiguration, Box<dyn ConfigurationSource>, ConfigurationMetadata)`. It starts no thread or task, because `ferric daemon` forks after it.
- `file_extensions() -> &'static [&'static str]` selects the adapter by file suffix.
- `ConfigurationSource::watch(self: Box<Self>)` starts a `ConfigurationWatcher`, whose `watch(&mut self)` waits for a change. Ferric calls it once it uses the configuration. Return `Unwatched` for a source that is not watched.
- `core/src/config/file_source.rs` has a `ConfigurationSource` for files.

Drift detection uses `ConfigurationMetadata` (`config_hash`, `config_files`) and `ADMIN_METRICS.has_config_drift()`.

## Configuration helpers

- `core/src/config/mod.rs`: `ServerConfiguration`, `ServerConfigurationBlock`, `ServerConfigurationValue`, `LayeredConfiguration`, and `Variables`.
- `core/src/config/validator.rs`: `ConfigurationValidator`, `ConfigurationValidatorContext`, `validate_scoped_block!`, and `entry_span`.
- `core/src/config/macros`: `validate_directive!`, `validate_nested!`, and `config_validator_scoped_key!`.
- `types/http`: `HttpContext`, `HttpRequest`, `HttpResponse`, and `HttpFileContext`.

## Observability

Ferric has two observability channels. Use the right one for each situation.

### Application logging macros

`ferric_core::log_info!`, `log_warn!`, `log_error!`, and `log_debug!` write to stdout (or the Windows Event Log). These calls are unstructured. In a running server, a thread of its own writes the lines, and a call only waits if 1024 lines are waiting already. Once the server stops, a line that finds no room is lost, so that a log that nobody reads cannot keep the server from ending. Use them for server-infrastructure events: startup, shutdown, TLS configuration, and file rotation errors.

```rust
ferric_core::log_info!("Listening on port {}", port);
ferric_core::log_error!("TLS handshake failed: {}", err);
```

The macros check a global level guard. The lowest level is `Debug`.

### Structured event system

Request processing uses `Event` values emitted through `ctx.events` (`CompositeEventSink`) on `HttpContext`.

A `CompositeEventSink` wraps multiple `EventSink` implementations. It applies trace sampling before dispatch and optimizes the one-sink and zero-sink cases. Use `CompositeEventSink::default()` for tests and no-op sinks.

For events that do not belong to a request, call `ferric_observability::build_composite_sink` in `register_modules`. A task that goes on after a reload can keep this sink: once another configuration is in use, its events go to the global `observability` blocks of that one.

The `Event` enum has these variants:

- `Event::Log`: a log event.
- `Event::Metric`: a metric event.
- `Event::Trace`: a trace event, which can be the start or the end of a span.
- `Event::Access`: an access log event.

## Where to read more

- The source files listed above. Each has module-level docs and examples.
- Generated Rust docs via `cargo doc --no-deps`. See [Obtaining API docs](/docs/module-development/guides/obtaining-api-docs).
- Runnable examples in the `ferron3-example-modules` repository at `https://github.com/ferronweb/ferron3-example-modules`. Each crate is about 150 lines and has inline comments.
