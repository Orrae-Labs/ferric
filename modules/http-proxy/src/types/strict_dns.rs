//! Strict DNS (A/AAAA) resolution for upstream discovery.
//!
//! Resolves A and AAAA records for a hostname using Hickory, treating each
//! resolved IP as a distinct upstream backend. CNAME chains are followed
//! automatically by the resolver.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use super::backend_url::BackendUrl;
use super::dns_cache::{DnsCaches, LookupOutcome};
use super::dns_resolver::{ADDRESSES, Answer};
use crate::types::upstream::{DnsResolutionStatus, ResolvedUpstream, UpstreamInner};

/// One backend for each address of the host of `url`.
fn backends(
    url: &BackendUrl,
    inner: &UpstreamInner,
    addresses: Vec<IpAddr>,
) -> Vec<Arc<ResolvedUpstream>> {
    addresses
        .into_iter()
        .map(|ip| {
            Arc::new(ResolvedUpstream {
                proxy_to: url.to_string(),
                connect_to: Some(SocketAddr::new(ip, url.port())),
                proxy_unix: None,
                inner: inner.clone(),
                dns_status: DnsResolutionStatus::Resolved,
            })
        })
        .collect()
}

/// Logs the error of the A and AAAA lookup of `hostname`, if there is one.
fn log_lookup_error(
    event_sink: &ferric_observability::CompositeEventSink,
    hostname: &str,
    answer: &Answer<IpAddr>,
) {
    let Some(error) = answer.error() else {
        return;
    };
    // A name without records is not necessarily an error.
    let (level, message, summary) = match answer {
        Answer::Failed(_) => (
            ferric_observability::LogLevel::Warn,
            format!("DNS lookup failed for {hostname}: {error}"),
            "DNS lookup failed",
        ),
        Answer::Found { .. } => (
            ferric_observability::LogLevel::Debug,
            format!("DNS answered only one of A and AAAA for {hostname}: {error}"),
            "DNS lookup failed partly",
        ),
        Answer::NoRecords(_) => (
            ferric_observability::LogLevel::Debug,
            format!("No A/AAAA records for {hostname}: {error}"),
            "No A/AAAA records",
        ),
    };
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level,
            message,
            summary: summary.into(),
            target: crate::LOG_TARGET,
            attributes: vec![
                (
                    "dns.name",
                    ferric_observability::LogAttributeValue::String(hostname.to_owned()),
                ),
                (
                    "error.message",
                    ferric_observability::LogAttributeValue::String(error.to_string()),
                ),
            ],
            trace_context: None,
        },
    ));
}

/// Looks up the A and AAAA records of `hostname`.
async fn look_up_addresses(
    event_sink: Arc<ferric_observability::CompositeEventSink>,
    hostname: String,
    dns_servers: Vec<IpAddr>,
) -> LookupOutcome<IpAddr> {
    let Some(resolver) = crate::runtime_handle::get_or_create_resolver(&dns_servers) else {
        event_sink.emit(ferric_observability::Event::Log(
            ferric_observability::LogEvent {
                level: ferric_observability::LogLevel::Warn,
                message: "Failed to create DNS resolver for strict DNS".to_string(),
                summary: "Failed to create DNS resolver".into(),
                target: crate::LOG_TARGET,
                attributes: Vec::new(),
                trace_context: None,
            },
        ));
        return LookupOutcome::Failed;
    };

    let answer = resolver.look_up(&hostname, ADDRESSES).await;
    log_lookup_error(&event_sink, &hostname, &answer);
    answer.into_outcome()
}

/// Looks up the A and AAAA records of the host of `url`, and returns one
/// backend for each address.
///
/// Results are cached based on the minimum TTL from the DNS response.
#[inline]
pub(super) async fn resolve_strict_dns(
    url: &BackendUrl,
    dns_servers: Vec<IpAddr>,
    inner: UpstreamInner,
    dns: &DnsCaches,
) -> Vec<Arc<ResolvedUpstream>> {
    let hostname = url.host().to_owned();
    let key = (hostname.clone(), dns_servers.clone());
    if let Some(addresses) = dns.strict_dns.cached(&key) {
        return backends(url, &inner, addresses);
    }

    let Some((runtime, event_sink)) = crate::runtime_handle::try_get_secondary_runtime_handle()
    else {
        ferric_core::log_warn!(
            "Strict DNS resolution skipped — secondary runtime not yet available"
        );
        return Vec::new();
    };

    let lookup = look_up_addresses(event_sink, hostname, dns_servers);
    let addresses = dns.strict_dns.look_up(&runtime, key, lookup).await;
    backends(url, &inner, addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn options(weight: u32) -> UpstreamInner {
        UpstreamInner {
            weight,
            mtls: None,
            priority: 0,
            connection_timeout: None,
            idle_timeout: Duration::from_secs(60),
            limit: None,
            settings: Arc::default(),
        }
    }

    #[tokio::test]
    async fn upstreams_with_the_same_host_share_only_the_addresses() {
        let addresses: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "::1".parse().unwrap()];
        let dns = DnsCaches::default();
        dns.strict_dns.insert(
            ("shared.example".to_owned(), Vec::new()),
            addresses.clone(),
            Duration::from_secs(300),
        );
        for (url, weight) in [
            ("https://shared.example:8443/a", 1),
            ("http://shared.example:8443/b/c", 7),
        ] {
            let backends = resolve_strict_dns(
                &BackendUrl::parse(url).unwrap(),
                Vec::new(),
                options(weight),
                &dns,
            )
            .await;
            assert_eq!(backends.len(), addresses.len());
            for (backend, address) in backends.iter().zip(&addresses) {
                assert_eq!(backend.proxy_to, url);
                assert_eq!(backend.inner.weight, weight);
                assert_eq!(backend.connect_to, Some(SocketAddr::new(*address, 8443)));
            }
        }
    }
}
