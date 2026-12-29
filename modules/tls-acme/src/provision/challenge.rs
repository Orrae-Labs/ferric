use std::sync::Arc;
use std::time::Duration;

use crate::challenge::ConfiguredChallenge;
use crate::config::AcmeConfig;
use crate::emit_log;

/// Longest wait for a DNS-01 record to propagate.
const DNS_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the authoritative nameservers are queried while waiting.
const DNS_PROPAGATION_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Waits until the zone's authoritative nameservers serve the DNS-01 records
/// with `values`.
///
/// Gives up after [`DNS_PROPAGATION_TIMEOUT`] and lets the CA validate anyway.
/// When the nameservers can't be resolved (for example for a private zone),
/// it waits the full timeout instead.
pub(super) async fn wait_for_dns_propagation(
    challenge_domain: &str,
    values: &[String],
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    let deadline = tokio::time::Instant::now() + DNS_PROPAGATION_TIMEOUT;
    let attributes = || {
        vec![(
            "ferric.acme.dns_challenge_domain",
            ferric_observability::LogAttributeValue::String(challenge_domain.to_string()),
        )]
    };

    let check = tokio::time::timeout_at(
        deadline,
        ferric_dns::AuthoritativeTxtCheck::new(challenge_domain),
    )
    .await
    .map_or_else(
        |elapsed| Err(elapsed.to_string()),
        |check| check.map_err(|error| error.to_string()),
    );
    let check = match check {
        Ok(check) => check,
        Err(error) => {
            emit_log(
                event_sink,
                ferric_observability::LogLevel::Debug,
                "ACME DNS-01 propagation unchecked",
                &format!(
                    "Couldn't resolve the authoritative nameservers for {challenge_domain} ({error}), \
                 waiting out the {}-second DNS propagation delay",
                    DNS_PROPAGATION_TIMEOUT.as_secs()
                ),
                "ferric-tls-acme",
                attributes(),
            );
            tokio::time::sleep_until(deadline).await;
            return;
        }
    };

    let served = tokio::time::timeout_at(deadline, async {
        for value in values {
            while !check.is_served(value).await {
                tokio::time::sleep(DNS_PROPAGATION_POLL_INTERVAL).await;
            }
        }
    })
    .await
    .is_ok();
    if served {
        emit_log(
            event_sink,
            ferric_observability::LogLevel::Debug,
            "ACME DNS-01 record propagated",
            &format!(
                "DNS-01 record for {challenge_domain} is served by all authoritative nameservers"
            ),
            "ferric-tls-acme",
            attributes(),
        );
    } else {
        emit_log(
            event_sink,
            ferric_observability::LogLevel::Warn,
            "ACME DNS-01 record not propagated",
            &format!(
                "DNS-01 record for {challenge_domain} isn't served by all authoritative \
                 nameservers after {} seconds, requesting validation anyway",
                DNS_PROPAGATION_TIMEOUT.as_secs()
            ),
            "ferric-tls-acme",
            attributes(),
        );
    }
}

/// Cleans up challenge data after an order, whether it succeeded or failed.
///
/// Clears in-memory locks and removes shared challenge files published for
/// peers (best-effort; expired leftovers are pruned by TTL anyway).
pub(super) async fn cleanup_challenge_data(
    config: &AcmeConfig,
    dns_record_names: &[String],
    event_sink: &Arc<ferric_observability::CompositeEventSink>,
) {
    match config.challenge_type {
        ConfiguredChallenge::TlsAlpn01 => {
            let server_name = config
                .tls_alpn_01_data_lock
                .write()
                .await
                .take()
                .map(|challenge| challenge.server_name);
            if let (Some(dir), Some(server_name)) =
                (crate::challenge_sync::shared_cache_dir(config), server_name)
            {
                crate::challenge_sync::remove_tlsalpn01_challenge(&dir, &server_name).await;
            }
        }
        ConfiguredChallenge::Http01 => {
            let token = config
                .http_01_data_lock
                .write()
                .await
                .take()
                .map(|challenge| challenge.token);
            if let (Some(dir), Some(token)) =
                (crate::challenge_sync::shared_cache_dir(config), token)
            {
                crate::challenge_sync::remove_http01_challenge(&dir, &token).await;
            }
        }
        ConfiguredChallenge::Dns01 => {
            if let Some(ref dns_client) = config.dns_client {
                for challenge_domain in dns_record_names {
                    // A leftover TXT record does not affect later orders, which
                    // delete it again before publishing their own, so a failure
                    // is only logged.
                    let (level, message) = match dns_client
                        .delete_record(challenge_domain, ferric_dns::DnsRecordType::TXT)
                        .await
                    {
                        Ok(()) => (
                            ferric_observability::LogLevel::Debug,
                            format!("DNS-01 record cleanup completed for {challenge_domain}"),
                        ),
                        Err(error) => (
                            ferric_observability::LogLevel::Warn,
                            format!("DNS-01 record cleanup failed for {challenge_domain}: {error}"),
                        ),
                    };
                    emit_log(
                        event_sink,
                        level,
                        "ACME DNS-01 record cleanup",
                        &message,
                        "ferric-tls-acme",
                        vec![(
                            "ferric.acme.dns_challenge_domain",
                            ferric_observability::LogAttributeValue::String(
                                challenge_domain.clone(),
                            ),
                        )],
                    );
                }
            }
        }
    }
}
