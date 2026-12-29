mod mutex;
mod router;

use std::sync::Arc;
use std::time::Duration;

use ferric_core::Module;
use ferric_core::config::ServerConfiguration;
use ferric_core::listeners::listen_when_released;
use ferric_core::registry::Registry;
use ferric_core::runtime::Runtime;
use ferric_core::shutdown::CONFIGURATION_TOKEN;
use ferric_observability::CompositeEventSink;
use hyper::service::service_fn;
use tokio_util::sync::CancellationToken;

use crate::config::AdminConfig;
use crate::handlers::AdminState;
use crate::server::router::request_fn;

/// First wait after a failed `accept`; doubles on each further failure.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
/// Longest wait between `accept` attempts while they keep failing.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Runs the admin HTTP listener of one configuration on the secondary Tokio
/// runtime, apart from the runtime that serves client traffic.
pub struct AdminApiModule {
    admin_config: Arc<AdminConfig>,
    /// Served by the `/config` endpoint.
    full_config: Arc<ServerConfiguration>,
    events: Arc<CompositeEventSink>,
    /// Cancelled once another configuration has replaced this one, which shuts
    /// down the listener.
    configuration_token: Arc<CancellationToken>,
}

impl AdminApiModule {
    /// Takes the [`CONFIGURATION_TOKEN`] of the configuration that is being loaded.
    pub fn new(
        registry: &Arc<Registry>,
        admin_config: AdminConfig,
        full_config: Arc<ServerConfiguration>,
    ) -> Self {
        let events =
            ferric_observability::build_composite_sink(registry, &full_config.global_config, None);
        Self {
            admin_config: Arc::new(admin_config),
            full_config,
            events,
            configuration_token: CONFIGURATION_TOKEN.load_full(),
        }
    }
}

impl Module for AdminApiModule {
    fn name(&self) -> &'static str {
        "admin-api"
    }

    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let config = Arc::clone(&self.admin_config);
        let full_config = Arc::clone(&self.full_config);
        let events = Arc::clone(&self.events);
        let reload_token = CancellationToken::clone(&self.configuration_token);

        runtime.spawn_secondary_task(async move {
            let listener_mutex = mutex::ListenerMutexGuard::acquire().await;
            let state = AdminState {
                full_config,
                events,
            };

            match listen_when_released(config.listen, &reload_token).await {
                Ok(None) => {}
                Ok(Some(listener)) => {
                    ferric_core::log_info!("Admin API listening on {}", config.listen);
                    let accept_loop_reload_token = reload_token.clone();
                    let mut server = Box::pin(async move {
                        let mut accept_backoff = ACCEPT_BACKOFF_MIN;
                        loop {
                            let accepted = tokio::select! {
                                // Leaving the loop ends this future, which drops the
                                // listener before the listener mutex is released.
                                () = accept_loop_reload_token.cancelled() => break,
                                accept_result = listener.accept() => accept_result,
                            };
                            let sock = match accepted {
                                Ok((sock, _)) => {
                                    accept_backoff = ACCEPT_BACKOFF_MIN;
                                    sock
                                }
                                Err(err) => {
                                    ferric_core::log_warn!(
                                        "Admin API failed to accept a connection: {err}"
                                    );
                                    // Errors such as EMFILE repeat until descriptors are
                                    // freed, so wait instead of spinning on them.
                                    tokio::select! {
                                        () = accept_loop_reload_token.cancelled() => break,
                                        () = tokio::time::sleep(accept_backoff) => {}
                                    }
                                    accept_backoff =
                                        accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                                    continue;
                                }
                            };

                            // Nagle only adds latency here; the connection works either way.
                            let _nodelay_is_best_effort = sock.set_nodelay(true);

                            let state = state.clone();
                            let config = config.clone();
                            let reload_token = accept_loop_reload_token.clone();

                            tokio::spawn(async move {
                                let mut conn_fut = hyper::server::conn::http1::Builder::new()
                                    .timer(hyper_util::rt::TokioTimer::default())
                                    .serve_connection(
                                        hyper_util::rt::TokioIo::new(sock),
                                        service_fn(|request| {
                                            request_fn(request, state.clone(), config.clone())
                                        }),
                                    );
                                let mut conn_fut_pin = std::pin::Pin::new(&mut conn_fut);
                                tokio::select! {
                                    () = reload_token.cancelled() => {
                                        conn_fut_pin.graceful_shutdown();
                                        // The listener is reloading; a connection error at
                                        // this point has no one left to report to.
                                        let _connection_result_after_shutdown = conn_fut.await;
                                    }
                                    _ = &mut conn_fut_pin => {}
                                }
                            });
                        }
                    });
                    tokio::select! {
                        () = reload_token.cancelled() => {
                            ferric_core::log_info!("Admin API shutting down (reload)");
                            server.await;
                        }
                        () = &mut server => {}
                    }
                }
                Err(e) => {
                    ferric_core::log_error!(
                        "Failed to bind admin API listener on {}: {}",
                        config.listen,
                        e
                    );
                }
            }

            drop(listener_mutex);
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Instant;

    use ferric_core::listeners::HeldPort;
    use ferric_core::registry::RegistryBuilder;
    use ferric_core::runtime::RuntimeSettings;
    use ferric_core::shutdown::ConfigurationLoad;

    use super::*;

    fn admin_config(listen: SocketAddr) -> AdminConfig {
        AdminConfig {
            listen,
            auth_token: None,
            health: true,
            status: false,
            config: false,
            reload_post: false,
            reload_get: false,
            runtime: false,
        }
    }

    // Requirement: a listener that still waits for its port gives up once
    // another configuration has replaced its own, so the next one can start.
    #[test]
    fn a_reload_ends_the_wait_for_a_port() {
        let previous_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = previous_listener.local_addr().unwrap();
        let _held_port = HeldPort::new(taken.port());
        let free_port = TcpListener::bind("127.0.0.1:0").unwrap();
        let free = free_port.local_addr().unwrap();
        drop(free_port);

        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        let registry = RegistryBuilder::new().build();
        let mut start = |listen| {
            let load = ConfigurationLoad::begin();
            let config = Arc::new(ServerConfiguration::default());
            let module = AdminApiModule::new(&registry, admin_config(listen), config);
            load.accept();
            module.start(&mut runtime).unwrap();
        };
        start(taken);
        std::thread::sleep(Duration::from_millis(100));
        start(free);
        let reload = Instant::now();
        while TcpStream::connect(free).is_err() {
            assert!(
                reload.elapsed() < Duration::from_secs(2),
                "the replaced listener still blocks the new one"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
