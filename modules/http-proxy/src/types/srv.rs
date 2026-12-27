//! SRV record resolution for dynamic upstream discovery.

use std::net::IpAddr;
use std::sync::Arc;

use super::dns_cache::SrvTarget;
use super::upstream::{DnsResolutionStatus, ResolvedUpstream, SrvUpstream, UpstreamInner};

/// The scheme of the backends behind `srv_name`, from its service label.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn srv_scheme(srv_name: &str) -> &'static str {
    let service = srv_name.split('.').next().unwrap_or(srv_name);
    if service.eq_ignore_ascii_case("_https") {
        "https"
    } else {
        "http"
    }
}

/// Returns every backend that the SRV record names.
///
/// The priority of a backend is the one in the record plus the configured
/// offset. The load balancer handles the failover between priorities.
#[inline]
pub(super) async fn resolve_srv(srv_data: SrvUpstream) -> Vec<Arc<ResolvedUpstream>> {
    let SrvUpstream {
        srv_name,
        dns_servers,
        health_check_config: _,
        inner,
    } = srv_data;
    let scheme = srv_scheme(&srv_name);
    resolve_srv_targets(srv_name, dns_servers)
        .await
        .into_iter()
        .map(|target| {
            Arc::new(ResolvedUpstream {
                proxy_to: format!("{scheme}://{}:{}", target.host, target.port),
                connect_to: None,
                proxy_unix: None,
                inner: UpstreamInner {
                    priority: target.priority.saturating_add(inner.priority),
                    weight: u32::from(target.weight).saturating_mul(inner.weight),
                    ..inner.clone()
                },
                dns_status: DnsResolutionStatus::Resolved,
            })
        })
        .collect()
}

#[inline]
async fn resolve_srv_targets(srv_name: String, dns_servers: Vec<IpAddr>) -> Vec<SrvTarget> {
    if let Some(cached) = super::dns_cache::get_srv(&srv_name, &dns_servers).await {
        return cached;
    }

    let Some((handle, event_sink)) = crate::runtime_handle::try_get_secondary_runtime_handle()
    else {
        ferron_core::log_warn!("SRV resolution skipped — secondary runtime not yet available");
        return Vec::new();
    };

    // Spawn SRV lookup on the secondary Tokio runtime
    let result = handle
        .spawn(async move {
            let Some(resolver) = crate::runtime_handle::get_or_create_resolver(&dns_servers) else {
                event_sink.emit(ferron_observability::Event::Log(
                    ferron_observability::LogEvent {
                        level: ferron_observability::LogLevel::Warn,
                        message: "Failed to create DNS resolver".to_string(),
                        summary: "Failed to create DNS resolver".into(),
                        target: crate::LOG_TARGET,
                        attributes: Vec::new(),
                        trace_context: None,
                    },
                ));
                return Vec::new();
            };

            // Perform SRV lookup
            let srv_records = match resolver.srv_lookup(&srv_name).await {
                Ok(records) => records,
                Err(e) => {
                    event_sink.emit(ferron_observability::Event::Log(
                        ferron_observability::LogEvent {
                            level: ferron_observability::LogLevel::Warn,
                            message: format!("SRV lookup failed for {srv_name}: {e}"),
                            summary: "SRV lookup failed".into(),
                            target: crate::LOG_TARGET,
                            attributes: vec![
                                (
                                    "dns.name",
                                    ferron_observability::LogAttributeValue::String(
                                        srv_name.clone(),
                                    ),
                                ),
                                (
                                    "error.message",
                                    ferron_observability::LogAttributeValue::String(e.to_string()),
                                ),
                            ],
                            trace_context: None,
                        },
                    ));
                    return Vec::new();
                }
            };

            // Calculate TTL for SRV records
            let ttl = srv_records
                .valid_until()
                .saturating_duration_since(std::time::Instant::now());

            let mut targets: Vec<SrvTarget> = srv_records
                .answers()
                .iter()
                .filter_map(|record| {
                    let hickory_proto::rr::RData::SRV(srv) = &record.data else {
                        return None;
                    };
                    Some(SrvTarget {
                        host: srv.target.to_string().trim_end_matches('.').to_owned(),
                        port: srv.port,
                        priority: srv.priority,
                        weight: srv.weight,
                    })
                })
                .collect();
            targets.sort_unstable();

            super::dns_cache::insert_srv(&srv_name, &dns_servers, targets.clone(), ttl);

            targets
        })
        .await;

    result.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn upstream(name: &str, weight: u32, priority: u16) -> SrvUpstream {
        SrvUpstream {
            srv_name: name.to_owned(),
            dns_servers: Vec::new(),
            health_check_config: crate::types::health::UpstreamHealthCheckConfig::default(),
            inner: UpstreamInner {
                weight,
                mtls: None,
                priority,
                connection_timeout: None,
                idle_timeout: Duration::from_secs(60),
                limit: None,
            },
        }
    }

    /// Stores the answer `10 5 8443 backend.example` for `name`.
    fn answer(name: &str) {
        super::super::dns_cache::insert_srv(
            name,
            &[],
            vec![SrvTarget {
                host: "backend.example".to_owned(),
                port: 8443,
                priority: 10,
                weight: 5,
            }],
            Duration::from_secs(300),
        );
    }

    #[tokio::test]
    async fn upstreams_with_the_same_name_keep_their_own_settings() {
        let name = "_http._tcp.shared.example";
        answer(name);
        for (weight, priority) in [(1, 0), (3, 2)] {
            let backends = resolve_srv(upstream(name, weight, priority)).await;
            assert_eq!(backends.len(), 1);
            assert_eq!(backends[0].proxy_to, "http://backend.example:8443");
            assert_eq!(backends[0].weight, 5 * weight);
            assert_eq!(backends[0].priority, 10 + priority);
        }
    }

    #[tokio::test]
    async fn the_service_label_selects_the_scheme() {
        for (name, url) in [
            ("_https._tcp.tls.example", "https://backend.example:8443"),
            ("_HTTPS._tcp.upper.example", "https://backend.example:8443"),
            ("_http._tcp.plain.example", "http://backend.example:8443"),
            ("_app._tcp._https.example", "http://backend.example:8443"),
        ] {
            answer(name);
            let backends = resolve_srv(upstream(name, 1, 0)).await;
            assert_eq!(backends[0].proxy_to, url, "{name}");
        }
    }
}
