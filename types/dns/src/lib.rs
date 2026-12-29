//! DNS provider types for certificate management.
//!
//! This crate defines the types used by DNS-based certificate providers
//! (e.g. ACME DNS-01 challenges). Modules implement [`DnsClient`] to
//! interact with a specific DNS provider API.
//!
//! # For module authors
//!
//! To implement a DNS provider, create a struct that implements
//! [`DnsClient`] and a [`Provider<DnsContext>`](ferric_core::providers::Provider)
//! that initializes the client from configuration.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use ferric_core::config::ServerConfigurationBlock;
use hickory_resolver::proto::rr::RData;

/// A DNS record that can be created or updated via a [`DnsClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Record name (e.g. `"example.com"` or `"*.example.com"`).
    pub name: String,
    /// Record type (e.g. `"A"`, `"AAAA"`, `"CNAME"`, `"TXT"`, `"MX"`).
    pub record_type: DnsRecordType,
    /// Record value (e.g. `"1.2.3.4"` for A records).
    pub value: String,
    /// Time-to-live in seconds.
    pub ttl: u32,
}

/// Well-known DNS record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRecordType {
    /// IPv4 address record.
    A,
    /// IPv6 address record.
    AAAA,
    /// Canonical name record.
    CNAME,
    /// Text record (used for ACME DNS-01 challenges).
    TXT,
    /// Mail exchange record.
    MX,
    /// Name server record.
    NS,
    /// Service locator record.
    SRV,
    /// Certification authority authorization record.
    CAA,
    /// DANE TLS association record.
    TLSA,
    /// HTTPS binding record.
    HTTPS,
}

impl fmt::Display for DnsRecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A => write!(f, "A"),
            Self::AAAA => write!(f, "AAAA"),
            Self::CNAME => write!(f, "CNAME"),
            Self::TXT => write!(f, "TXT"),
            Self::MX => write!(f, "MX"),
            Self::NS => write!(f, "NS"),
            Self::SRV => write!(f, "SRV"),
            Self::CAA => write!(f, "CAA"),
            Self::TLSA => write!(f, "TLSA"),
            Self::HTTPS => write!(f, "HTTPS"),
        }
    }
}

impl std::str::FromStr for DnsRecordType {
    type Err = DnsProviderError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_uppercase().as_str() {
            "A" => Ok(Self::A),
            "AAAA" => Ok(Self::AAAA),
            "CNAME" => Ok(Self::CNAME),
            "TXT" => Ok(Self::TXT),
            "MX" => Ok(Self::MX),
            "TLSA" => Ok(Self::TLSA),
            "NS" => Ok(Self::NS),
            "HTTPS" => Ok(Self::HTTPS),
            "SRV" => Ok(Self::SRV),
            "CAA" => Ok(Self::CAA),
            _ => Err(DnsProviderError(format!("unknown DNS record type: {s}"))),
        }
    }
}

/// Error type for DNS provider operations.
#[derive(Debug)]
pub struct DnsProviderError(String);

impl DnsProviderError {
    /// Create a new DNS provider error with the given message.
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for DnsProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DNS provider error: {}", self.0)
    }
}

impl std::error::Error for DnsProviderError {}

/// Async trait for DNS provider clients.
///
/// Implementations are created by [`Provider<DnsContext>`](ferric_core::providers::Provider) implementations
/// and stored in [`DnsContext::client`].
#[async_trait]
pub trait DnsClient: Send + Sync {
    /// Returns the minimum TTL (in seconds) allowed by this DNS provider.
    fn minimum_ttl(&self) -> u32;

    /// Creates or updates a DNS record.
    async fn update_record(&self, record: &DnsRecord) -> Result<(), DnsProviderError>;

    /// Creates a record for each of `values`. All of them exist at the same time
    /// afterwards.
    ///
    /// The default implementation calls [`update_record`](Self::update_record)
    /// for each value. A provider for which that replaces the other records of
    /// the same name and type has to override it.
    async fn create_records(
        &self,
        name: &str,
        record_type: DnsRecordType,
        values: &[String],
        ttl: u32,
    ) -> Result<(), DnsProviderError> {
        for value in values {
            self.update_record(&DnsRecord {
                name: name.to_string(),
                record_type,
                value: value.clone(),
                ttl,
            })
            .await?;
        }
        Ok(())
    }

    /// Deletes all records matching the given name and type.
    async fn delete_record(
        &self,
        name: &str,
        record_type: DnsRecordType,
    ) -> Result<(), DnsProviderError>;
}

/// Context passed to DNS [`Provider`](ferric_core::providers::Provider) implementations.
///
/// A provider reads [`DnsContext::config`] to obtain API credentials
/// (token, zone ID, endpoint, etc.) and sets [`DnsContext::client`]
/// to an initialized [`DnsClient`].
///
/// # Example
///
/// ```ignore
/// pub struct CloudflareDnsProvider { /* ... */ }
///
/// impl Provider<DnsContext> for CloudflareDnsProvider {
///     fn name(&self) -> &str { "cloudflare" }
///
///     fn execute(&self, ctx: &mut DnsContext) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
///         let client = CloudflareClient::from_config(&ctx.config)?;
///         ctx.client = Some(Arc::new(client));
///         Ok(())
///     }
/// }
/// ```
pub struct DnsContext {
    /// Configuration block from the server config (e.g. `dns { ... }`).
    pub config: ServerConfigurationBlock,
    /// The initialized DNS client, set by the provider during [`execute`](ferric_core::providers::Provider::execute).
    pub client: Option<Arc<dyn DnsClient>>,
}

/// Finds the DNS zone that contains `name`: the closest name, starting with
/// `name` itself, that has an SOA record.
///
/// # Errors
///
/// Returns an error when the system has no resolver configuration, when a
/// lookup fails, or when no zone is found.
pub async fn find_zone(name: &str) -> Result<String, DnsProviderError> {
    find_zone_with(&system_resolver()?, name).await
}

async fn find_zone_with(
    resolver: &hickory_resolver::TokioResolver,
    name: &str,
) -> Result<String, DnsProviderError> {
    let name = name.trim_end_matches('.');
    let mut candidate = name;
    loop {
        match resolver.soa_lookup(format!("{candidate}.")).await {
            // The answer to a name with a CNAME record is the SOA record of
            // the target, which is in another zone.
            Ok(lookup)
                if lookup.answers().iter().any(|record| {
                    matches!(record.data, RData::SOA(_))
                        && record
                            .name
                            .to_utf8()
                            .trim_end_matches('.')
                            .eq_ignore_ascii_case(candidate)
                }) =>
            {
                return Ok(candidate.to_string());
            }
            Ok(_) => {}
            Err(error) if error.is_no_records_found() => {}
            Err(error) => {
                return Err(DnsProviderError(format!(
                    "cannot look up the zone of {name}: {error}"
                )));
            }
        }
        let Some((_, parent)) = candidate.split_once('.') else {
            return Err(DnsProviderError(format!("no DNS zone found for {name}")));
        };
        candidate = parent;
    }
}

/// Builds a resolver from the system configuration.
fn system_resolver() -> Result<hickory_resolver::TokioResolver, DnsProviderError> {
    hickory_resolver::Resolver::builder_tokio()
        .and_then(hickory_resolver::ResolverBuilder::build)
        .map_err(|error| {
            DnsProviderError(format!(
                "cannot use the DNS settings of the system: {error}"
            ))
        })
}

/// Checks a TXT record on every authoritative nameserver of its zone.
///
/// Confirms that a record created through a [`DnsClient`] (for example an
/// ACME DNS-01 challenge) is visible to the servers that validators query.
/// Queries go from this host, so they can't see anycast sites elsewhere.
pub struct AuthoritativeTxtCheck {
    /// Fully qualified record name.
    name: String,
    /// For each nameserver, one uncached, non-recursive resolver per address.
    nameservers: Vec<Vec<hickory_resolver::TokioResolver>>,
}

impl AuthoritativeTxtCheck {
    /// Finds the authoritative nameservers of the zone that contains `name`.
    ///
    /// # Errors
    ///
    /// Returns an error when the zone, any of its nameservers, or their addresses
    /// can't be resolved, for example for private zones the system resolver
    /// can't see, so callers never check only some of the nameservers.
    pub async fn new(name: &str) -> Result<Self, DnsProviderError> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};

        let failed = |error: &dyn fmt::Display| {
            DnsProviderError(format!("cannot resolve the nameservers of {name}: {error}"))
        };
        let resolver = system_resolver()?;
        let zone = find_zone_with(&resolver, name).await?;
        let ns_lookup = resolver
            .ns_lookup(format!("{zone}."))
            .await
            .map_err(|error| failed(&error))?;

        let mut options = ResolverOpts::default();
        options.cache_size = 0;
        options.recursion_desired = false;
        options.timeout = std::time::Duration::from_secs(2);
        options.attempts = 1;

        let mut nameservers = Vec::new();
        for record in ns_lookup.answers() {
            let RData::NS(ns) = &record.data else {
                continue;
            };
            let addresses = resolver
                .lookup_ip(ns.0.clone())
                .await
                .map_err(|error| failed(&error))?;
            let resolvers = addresses
                .iter()
                .map(|address| {
                    hickory_resolver::Resolver::builder_with_config(
                        ResolverConfig::from_parts(
                            None,
                            Vec::new(),
                            vec![NameServerConfig::udp_and_tcp(address)],
                        ),
                        hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
                    )
                    .with_options(options.clone())
                    .build()
                    .map_err(|error| failed(&error))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if resolvers.is_empty() {
                return Err(failed(&format_args!("{} has no address", ns.0)));
            }
            nameservers.push(resolvers);
        }

        if nameservers.is_empty() {
            return Err(failed(&format_args!("{zone} has no NS records")));
        }
        Ok(Self {
            name: format!("{}.", name.trim_end_matches('.')),
            nameservers,
        })
    }

    /// Whether every nameserver serves a TXT record for the name with exactly `value`.
    ///
    /// Each address of a nameserver that answers must serve the value, and at
    /// least one must answer; unreachable addresses (for example IPv6 ones on
    /// an IPv4-only host) are skipped.
    pub async fn is_served(&self, value: &str) -> bool {
        for addresses in &self.nameservers {
            let mut answered = false;
            for address in addresses {
                match address.txt_lookup(self.name.as_str()).await {
                    Ok(lookup) => {
                        let served = lookup.answers().iter().any(|record| {
                            matches!(&record.data, RData::TXT(txt)
                                if txt.txt_data.iter().flat_map(|part| part.iter()).copied().eq(value.bytes()))
                        });
                        if !served {
                            return false;
                        }
                        answered = true;
                    }
                    Err(error) if error.is_no_records_found() => return false,
                    Err(_) => {}
                }
            }
            if !answered {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
    };
    use hickory_resolver::proto::op::{Message, ResponseCode};
    use hickory_resolver::proto::rr::rdata::{CNAME, SOA};
    use hickory_resolver::proto::rr::{Name, Record};

    use super::*;

    /// A resolver for a server that knows the zones `example.com` and
    /// `acme.test`, a CNAME record from `_acme-challenge.www.example.com` to
    /// `acme.test`, and answers names under `broken.test` with an error.
    async fn resolver() -> TokioResolver {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut connection = ConnectionConfig::udp();
        connection.port = socket.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (len, client) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..len]).unwrap();
                let answer = answer(&query).to_vec().unwrap();
                socket.send_to(&answer, client).await.unwrap();
            }
        });
        let mut server = NameServerConfig::udp_and_tcp([127, 0, 0, 1].into());
        server.connections = vec![connection];
        let mut options = ResolverOpts::default();
        options.attempts = 0;
        options.timeout = std::time::Duration::from_secs(2);
        hickory_resolver::Resolver::builder_with_config(
            ResolverConfig::from_parts(None, Vec::new(), vec![server]),
            hickory_resolver::net::runtime::TokioRuntimeProvider::default(),
        )
        .with_options(options)
        .build()
        .unwrap()
    }

    fn answer(query: &Message) -> Message {
        let question = query.queries.first().unwrap();
        let mut answer = Message::response(query.metadata.id, query.metadata.op_code);
        answer.add_query(question.clone());
        let soa = |zone: &str| {
            let zone = Name::from_ascii(zone).unwrap();
            let data = SOA::new(zone.clone(), zone.clone(), 1, 60, 60, 60, 60);
            Record::from_rdata(zone, 60, RData::SOA(data))
        };
        match question.name().to_ascii().as_str() {
            zone @ ("example.com." | "acme.test.") => {
                answer.add_answer(soa(zone));
            }
            alias @ "_acme-challenge.www.example.com." => {
                let target = CNAME(Name::from_ascii("acme.test.").unwrap());
                let alias = Name::from_ascii(alias).unwrap();
                answer.add_answer(Record::from_rdata(alias, 60, RData::CNAME(target)));
                answer.add_answer(soa("acme.test."));
            }
            name if name.ends_with("broken.test.") => {
                answer.metadata.response_code = ResponseCode::ServFail;
            }
            _ => answer.metadata.response_code = ResponseCode::NXDomain,
        }
        answer
    }

    // Requirement: the zone of a name is the closest one with an SOA record of
    // its own. That of the target of a CNAME record is another zone.
    #[tokio::test]
    async fn the_zone_is_the_closest_name_with_an_soa_record() {
        let resolver = resolver().await;
        for name in [
            "example.com",
            "_acme-challenge.a.b.example.com.",
            "_acme-challenge.www.example.com",
        ] {
            assert_eq!(
                find_zone_with(&resolver, name).await.unwrap(),
                "example.com",
                "{name}"
            );
        }
    }

    // Requirement: without a zone there is an error with the cause, and never a
    // guess, which would send the records to a zone that does not exist.
    #[tokio::test]
    async fn a_failed_lookup_is_not_a_zone() {
        let resolver = resolver().await;
        let missing = find_zone_with(&resolver, "a.missing.test").await;
        assert!(missing.unwrap_err().to_string().contains("no DNS zone"));
        let broken = find_zone_with(&resolver, "a.broken.test").await;
        assert!(broken.unwrap_err().to_string().contains("cannot look up"));
    }
}
