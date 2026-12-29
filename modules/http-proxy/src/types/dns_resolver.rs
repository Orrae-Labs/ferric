//! DNS lookups that tell a missing record from a failed query.
//!
//! Hickory tries several names for one hostname (the search domains of
//! `resolv.conf`) and, for addresses, two record types. When none has a record,
//! it returns the error of just one query. A cached "no such record" for one of
//! them would then hide that the DNS server did not answer the others, and
//! working backends would be dropped. So each query is made on its own here.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::IntoName;

use super::dns_cache::{LookupOutcome, SrvTarget, is_no_records};

/// What the DNS server answered, with the errors to report.
#[derive(Debug)]
pub(super) enum Answer<T> {
    /// The records, and how long they may be cached.
    Found {
        records: Vec<T>,
        ttl: Duration,
        /// Set if the query for another record type failed.
        partial_failure: Option<PartialFailure<T>>,
    },
    /// The DNS server says that there are no such records, sometimes without an
    /// error.
    NoRecords(Option<NetError>),
    /// The DNS server could not be reached or could not answer.
    Failed(NetError),
}

/// The queries of a lookup that failed.
#[derive(Debug)]
pub(super) struct PartialFailure<T> {
    /// Matches the records that the failed queries would have given.
    unanswered: Vec<fn(&T) -> bool>,
    /// The error of the last one.
    error: NetError,
}

impl<T> Answer<T> {
    pub(super) const fn error(&self) -> Option<&NetError> {
        match self {
            Self::Found {
                partial_failure: Some(PartialFailure { error, .. }),
                ..
            }
            | Self::NoRecords(Some(error))
            | Self::Failed(error) => Some(error),
            Self::Found {
                partial_failure: None,
                ..
            }
            | Self::NoRecords(None) => None,
        }
    }

    /// The part of the answer that the cache needs.
    pub(super) fn into_outcome(self) -> LookupOutcome<T> {
        match self {
            Self::Found {
                records,
                ttl,
                partial_failure,
            } => LookupOutcome::Found {
                records,
                ttl,
                unanswered: partial_failure.map_or_default(|failure| failure.unanswered),
            },
            Self::NoRecords(_) => LookupOutcome::NoRecords,
            Self::Failed(_) => LookupOutcome::Failed,
        }
    }
}

/// One record type of a lookup.
pub(super) struct RecordQuery<T: 'static> {
    record_type: RecordType,
    /// The value of a record, if it is of this type.
    read: fn(&RData) -> Option<T>,
    /// Whether a value comes from this record type.
    matches: fn(&T) -> bool,
}

/// The A and AAAA records of a host.
pub(super) const ADDRESSES: &[RecordQuery<IpAddr>] = &[
    RecordQuery {
        record_type: RecordType::A,
        read: RData::ip_addr,
        matches: IpAddr::is_ipv4,
    },
    RecordQuery {
        record_type: RecordType::AAAA,
        read: RData::ip_addr,
        matches: IpAddr::is_ipv6,
    },
];

/// The SRV records of a service.
pub(super) const TARGETS: &[RecordQuery<SrvTarget>] = &[RecordQuery {
    record_type: RecordType::SRV,
    read: |data| {
        let RData::SRV(srv) = data else {
            return None;
        };
        // RFC 2782: "A Target of "." means that the service is decidedly not
        // available at this domain."
        if srv.target.is_root() {
            return None;
        }
        Some(SrvTarget {
            host: srv.target.to_string().trim_end_matches('.').to_owned(),
            port: srv.port,
            priority: srv.priority,
            weight: srv.weight,
        })
    },
    matches: |_| true,
}];

/// The most time for a lookup, with every name of the search list and all
/// tries. The first requests for a backend wait for it.
const LOOKUP_DEADLINE: Duration = Duration::from_secs(5);

/// The most time for one try, so that [`LOOKUP_DEADLINE`] has room for three.
/// Hickory asks two servers at once, and prefers others after a failure.
const TRY_TIMEOUT: Duration = Duration::from_millis(1_500);

/// A resolver for one list of DNS servers.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsResolver {
    resolver: TokioResolver,
    /// The domains to append to a name that is not fully qualified.
    search: Vec<Name>,
    /// Names with more labels than this are tried as they are first.
    ndots: usize,
}

impl DnsResolver {
    /// Uses `dns_servers`, or the system configuration if the list is empty.
    pub(crate) fn new(dns_servers: &[IpAddr]) -> Result<Self, NetError> {
        let (config, options) = if dns_servers.is_empty() {
            hickory_resolver::system_conf::read_system_conf()
                .map_err(|error| NetError::from(format!("DNS settings of the system: {error}")))?
        } else {
            let mut config = ResolverConfig::default();
            for server in dns_servers {
                config.add_name_server(NameServerConfig::udp(*server));
            }
            (config, ResolverOpts::default())
        };
        Self::with_config(config, options)
    }

    fn with_config(config: ResolverConfig, mut options: ResolverOpts) -> Result<Self, NetError> {
        options.timeout = options.timeout.min(TRY_TIMEOUT);
        let search = config
            .domain()
            .into_iter()
            .chain(config.search())
            .cloned()
            .collect();
        let ndots = options.ndots;
        let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()?;
        Ok(Self {
            resolver,
            search,
            ndots,
        })
    }

    /// The fully qualified names that `host` can stand for, in the order in
    /// which to try them.
    fn names(&self, host: &str) -> Result<Vec<Name>, NetError> {
        let name = host.into_name()?;
        if name.is_fqdn() {
            return Ok(vec![name]);
        }
        let mut as_given = name.clone();
        as_given.set_fqdn(true);
        // A name that gets too long with a search domain cannot exist.
        let mut names: Vec<Name> = self
            .search
            .iter()
            .filter_map(|domain| name.clone().append_domain(domain).ok())
            .collect();
        if usize::from(name.num_labels()) > self.ndots || name.is_localhost() {
            names.insert(0, as_given);
        } else {
            names.push(as_given);
        }
        let mut seen = std::collections::HashSet::new();
        names.retain(|name| seen.insert(name.clone()));
        Ok(names)
    }

    /// Looks up the records of `host`.
    ///
    /// The first name with records counts. There are no records only if the DNS
    /// server says so for every name and record type, as with `getaddrinfo` in
    /// glibc.
    ///
    /// The lookup fails if it takes longer than [`LOOKUP_DEADLINE`].
    pub(super) async fn look_up<T>(&self, host: &str, queries: &[RecordQuery<T>]) -> Answer<T> {
        tokio::time::timeout(LOOKUP_DEADLINE, self.look_up_names(host, queries))
            .await
            .unwrap_or(Answer::Failed(NetError::Timeout))
    }

    async fn look_up_names<T>(&self, host: &str, queries: &[RecordQuery<T>]) -> Answer<T> {
        let names = match self.names(host) {
            Ok(names) => names,
            Err(error) => return Answer::Failed(error),
        };
        let mut failure = None;
        let mut no_records = None;
        for name in names {
            let answers = join_all(
                queries
                    .iter()
                    .map(|query| self.resolver.lookup(name.clone(), query.record_type)),
            )
            .await;
            match merge(queries, answers) {
                found @ Answer::Found { .. } => return found,
                Answer::Failed(error) => failure = Some(error),
                Answer::NoRecords(error) => no_records = error,
            }
        }
        failure.map_or(Answer::NoRecords(no_records), Answer::Failed)
    }
}

/// Logs why there is no resolver to look a name up with.
pub(super) fn log_unusable_resolver(
    event_sink: &ferric_observability::CompositeEventSink,
    error: &NetError,
) {
    event_sink.emit(ferric_observability::Event::Log(
        ferric_observability::LogEvent {
            level: ferric_observability::LogLevel::Warn,
            message: format!("Failed to create DNS resolver: {error}"),
            summary: "Failed to create DNS resolver".into(),
            target: crate::LOG_TARGET,
            attributes: vec![(
                "error.message",
                ferric_observability::LogAttributeValue::String(error.to_string()),
            )],
            trace_context: None,
        },
    ));
}

/// Combines the answers to `queries` for one name.
fn merge<T>(queries: &[RecordQuery<T>], answers: Vec<Result<Lookup, NetError>>) -> Answer<T> {
    let mut records = Vec::new();
    let mut valid_until: Option<Instant> = None;
    let mut failure: Option<PartialFailure<T>> = None;
    let mut no_records = None;
    for (query, answer) in queries.iter().zip(answers) {
        match answer {
            Ok(lookup) => {
                let count = records.len();
                records.extend(
                    lookup
                        .answers()
                        .iter()
                        .filter_map(|record| (query.read)(&record.data)),
                );
                if records.len() > count {
                    let end = lookup.valid_until();
                    valid_until = Some(valid_until.map_or(end, |until| until.min(end)));
                }
            }
            Err(error) if is_no_records(&error) => no_records = Some(error),
            Err(error) => {
                let mut unanswered = failure.map_or_default(|failure| failure.unanswered);
                unanswered.push(query.matches);
                failure = Some(PartialFailure { unanswered, error });
            }
        }
    }
    match (valid_until, failure) {
        (Some(valid_until), partial_failure) => Answer::Found {
            records,
            ttl: valid_until.saturating_duration_since(Instant::now()),
            partial_failure,
        },
        (None, Some(failure)) => Answer::Failed(failure.error),
        (None, None) => Answer::NoRecords(no_records),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::Record;

    /// What the test DNS server says about one name and record type.
    #[derive(Clone)]
    enum Reply {
        Records(Vec<RData>),
        Code(ResponseCode),
    }

    const A: RecordType = RecordType::A;
    const AAAA: RecordType = RecordType::AAAA;
    const SRV: RecordType = RecordType::SRV;
    const MISSING: Reply = Reply::Code(ResponseCode::NXDomain);
    const EMPTY: Reply = Reply::Records(Vec::new());
    const BROKEN: Reply = Reply::Code(ResponseCode::ServFail);

    fn v4() -> Reply {
        Reply::Records(vec![RData::A(Ipv4Addr::new(192, 0, 2, 1).into())])
    }

    fn v6() -> Reply {
        Reply::Records(vec![RData::AAAA(Ipv6Addr::LOCALHOST.into())])
    }

    /// A resolver with the search domain `search.test` for a DNS server that
    /// gives `replies`, and says that any other name does not exist.
    async fn resolver(replies: Vec<(&'static str, RecordType, Reply)>) -> DnsResolver {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address: SocketAddr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (length, client) = socket.recv_from(&mut buffer).await.unwrap();
                let mut message = Message::from_vec(&buffer[..length])
                    .unwrap()
                    .into_response();
                let query = message.queries[0].clone();
                let name = query.name().to_ascii().to_ascii_lowercase();
                let reply = replies
                    .iter()
                    .find(|(n, t, _)| *n == name && *t == query.query_type())
                    .map_or(MISSING, |(_, _, reply)| reply.clone());
                match reply {
                    Reply::Records(records) => {
                        for data in records {
                            message.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                        }
                    }
                    Reply::Code(code) => message.metadata.response_code = code,
                }
                let _sent = socket.send_to(&message.to_vec().unwrap(), client).await;
            }
        });
        let mut server = NameServerConfig::udp(address.ip());
        server.connections[0].port = address.port();
        let mut config = ResolverConfig::from_name_servers(vec![server]);
        config.add_search(Name::from_ascii("search.test.").unwrap());
        DnsResolver::with_config(config, ResolverOpts::default()).unwrap()
    }

    /// The addresses of `backend.test`, or `None` if the lookup failed.
    async fn addresses(replies: Vec<(&'static str, RecordType, Reply)>) -> Option<Vec<IpAddr>> {
        let resolver = resolver(replies).await;
        match resolver.look_up("backend.test", ADDRESSES).await {
            Answer::Found { records, .. } => Some(records),
            Answer::NoRecords(_) => Some(Vec::new()),
            Answer::Failed(_) => None,
        }
    }

    #[tokio::test]
    async fn a_name_is_gone_only_if_every_query_says_so() {
        // Requirement: a query that failed is not hidden by the answer to
        // another one, whether that is for the other record type or for a name
        // from the search list.
        let name = "backend.test.";
        let none = Some(Vec::new());
        assert_eq!(addresses(vec![]).await, none);
        assert_eq!(
            addresses(vec![(name, A, EMPTY), (name, AAAA, EMPTY)]).await,
            none
        );
        for (a, aaaa) in [(BROKEN, EMPTY), (EMPTY, BROKEN), (BROKEN, BROKEN)] {
            assert_eq!(
                addresses(vec![(name, A, a), (name, AAAA, aaaa)]).await,
                None
            );
        }
    }

    #[tokio::test]
    async fn an_answer_with_records_counts_even_if_the_other_query_failed() {
        let name = "backend.test.";
        for (a, aaaa, expected) in [
            (v4(), v6(), vec!["192.0.2.1", "::1"]),
            (v4(), EMPTY, vec!["192.0.2.1"]),
            (v4(), BROKEN, vec!["192.0.2.1"]),
            (BROKEN, v6(), vec!["::1"]),
        ] {
            let expected: Vec<IpAddr> = expected.iter().map(|ip| ip.parse().unwrap()).collect();
            let found = addresses(vec![(name, A, a), (name, AAAA, aaaa)]).await;
            assert_eq!(found, Some(expected));
        }

        let resolver = resolver(vec![(name, A, v4()), (name, AAAA, BROKEN)]).await;
        let answer = resolver.look_up("backend.test", ADDRESSES).await;
        assert!(answer.error().is_some());
        let LookupOutcome::Found { unanswered, .. } = answer.into_outcome() else {
            panic!("no records");
        };
        let missed = |ip: &str| {
            unanswered
                .iter()
                .any(|matches| matches(&ip.parse().unwrap()))
        };
        assert!(missed("::1"));
        assert!(!missed("192.0.2.1"));
    }

    #[tokio::test]
    async fn an_srv_name_is_gone_only_if_every_name_is() {
        let name = "_http._tcp.backend.test.";
        let broken = resolver(vec![(name, SRV, BROKEN)]).await;
        let answer = broken.look_up("_http._tcp.backend.test", TARGETS).await;
        std::assert_matches!(answer, Answer::Failed(_));
        let gone = resolver(vec![]).await;
        let answer = gone.look_up("_http._tcp.backend.test", TARGETS).await;
        std::assert_matches!(answer, Answer::NoRecords(_));
    }

    // Requirement: RFC 2782, a target of "." means that the service is not
    // available, so it is no backend.
    #[tokio::test]
    async fn the_root_is_no_srv_target() {
        let srv = |target: &str| {
            let target = Name::from_ascii(target).unwrap();
            RData::SRV(hickory_proto::rr::rdata::SRV::new(0, 0, 80, target))
        };
        let name = "_http._tcp.backend.test.";
        let unavailable = resolver(vec![(name, SRV, Reply::Records(vec![srv(".")]))]).await;
        let answer = unavailable
            .look_up("_http._tcp.backend.test", TARGETS)
            .await;
        std::assert_matches!(answer, Answer::NoRecords(_));
        let replies = Reply::Records(vec![srv("."), srv("a.test.")]);
        let mixed = resolver(vec![(name, SRV, replies)]).await;
        let answer = mixed.look_up("_http._tcp.backend.test", TARGETS).await;
        let Answer::Found { records, .. } = answer else {
            panic!("no records");
        };
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].host, "a.test");
    }

    // Requirement: a request does not wait for a dead DNS server for longer than
    // the deadline, however many names there are to try.
    #[tokio::test(start_paused = true)]
    async fn a_silent_dns_server_ends_the_lookup() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut server = NameServerConfig::udp(address.ip());
        server.connections[0].port = address.port();
        let mut config = ResolverConfig::from_name_servers(vec![server]);
        for domain in ["a.test.", "b.test.", "c.test."] {
            config.add_search(Name::from_ascii(domain).unwrap());
        }
        let resolver = DnsResolver::with_config(config, ResolverOpts::default()).unwrap();
        let start = tokio::time::Instant::now();
        let answer = resolver.look_up("backend", ADDRESSES).await;
        std::assert_matches!(answer, Answer::Failed(_));
        assert!(start.elapsed() <= LOOKUP_DEADLINE + Duration::from_millis(100));
    }

    #[tokio::test]
    async fn names_are_tried_in_the_order_of_the_search_list() {
        let resolver = resolver(vec![]).await;
        for (host, names) in [
            ("a.b", vec!["a.b.", "a.b.search.test."]),
            ("a", vec!["a.search.test.", "a."]),
            ("localhost", vec!["localhost.", "localhost.search.test."]),
            ("a.", vec!["a."]),
        ] {
            let tried: Vec<String> = resolver
                .names(host)
                .unwrap()
                .iter()
                .map(Name::to_ascii)
                .collect();
            assert_eq!(tried, names, "{host}");
        }
    }
}
