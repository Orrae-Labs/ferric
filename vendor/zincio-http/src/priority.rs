//! The order in which responses share a connection (RFC 9218).

use http::{HeaderMap, HeaderName, header};
use sfv::{BareItemFromInput, KeyRef, visitor};

/// The `Priority` field (RFC 9218 Section 5).
const PRIORITY: HeaderName = HeaderName::from_static("priority");
const URGENCY: &KeyRef = sfv::key_ref("u");
const INCREMENTAL: &KeyRef = sfv::key_ref("i");

/// The fields that tell that a request comes from an intermediary, which may put
/// the requests of several clients on one connection (RFC 9218 Section 13.1).
const INTERMEDIARY: [HeaderName; 3] = [
    header::FORWARDED,
    HeaderName::from_static("x-forwarded-for"),
    header::VIA,
];

/// When a response gets its share of the connection.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches both protocols; `pub` would trip `unreachable_pub`"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Priority {
    /// From 0, which goes first, to 7 (Section 4.1).
    pub(crate) urgency: u8,
    /// Whether the client can use parts of the response, so that it shares the
    /// connection with others like it (Section 4.2). Others go one by one.
    pub(crate) incremental: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self {
            urgency: 3,
            incremental: false,
        }
    }
}

impl Priority {
    /// For requests whose order says nothing: they all share the connection.
    pub(crate) const SHARED: Self = Self {
        urgency: 3,
        incremental: true,
    };

    /// Parses a Priority Field Value. A parameter that is missing or that has an
    /// invalid value is at its default. `None` if this is no Dictionary.
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        Parameters::parse(value).map(|parameters| parameters.or(Self::default()))
    }

    /// The priority of a request. `client_prioritizes` tells whether the client has
    /// sent a priority on this connection, and is updated.
    ///
    /// A request without a priority has the default one. If the client never sends
    /// any, it probably does not know of them, and may not expect that its responses
    /// come one by one. Different clients of an intermediary must not hold up
    /// each other, whatever priorities they send.
    pub(crate) fn of_request(headers: &HeaderMap, client_prioritizes: &mut bool) -> Self {
        if INTERMEDIARY.iter().any(|name| headers.contains_key(name)) {
            return Self::SHARED;
        }
        let parameters = Parameters::of_message(headers);
        *client_prioritizes |= headers.contains_key(PRIORITY);
        if *client_prioritizes {
            parameters.or(Self::default())
        } else {
            Self::SHARED
        }
    }

    /// Applies the `Priority` field of the response, which knows best how it is
    /// used. What it leaves out stays as it is (Section 8).
    pub(crate) fn with_response(self, headers: &HeaderMap) -> Self {
        Parameters::of_message(headers).or(self)
    }

    /// The same order for QUIC, where the stream with the highest number goes first
    /// and equal ones share. All are below 0, the priority of other streams.
    #[cfg(feature = "h3")]
    pub(crate) fn for_quic(self, stream_id: u64) -> i32 {
        /// How many places each urgency has. The last is for all incremental ones.
        const PLACES: i32 = 1 << 27;
        let place = if self.incremental {
            PLACES - 1
        } else {
            // Request streams are four apart (RFC 9000 Section 2.1).
            i32::try_from(stream_id / 4).map_or(PLACES - 2, |place| place.min(PLACES - 2))
        };
        -1 - i32::from(self.urgency) * PLACES - place
    }
}

/// The parameters that a field has, with valid values.
#[derive(Clone, Copy, Default)]
struct Parameters {
    urgency: Option<u8>,
    incremental: Option<bool>,
}

impl Parameters {
    fn parse(value: &[u8]) -> Option<Self> {
        sfv::Parser::new(value)
            .parse_dictionary_with_visitor(Self::default())
            .ok()
    }

    /// Those of a request or response. A malformed field counts as missing.
    fn of_message(headers: &HeaderMap) -> Self {
        let mut lines = headers.get_all(PRIORITY).iter();
        let Some(first) = lines.next() else {
            return Self::default();
        };
        let Some(second) = lines.next() else {
            return Self::parse(first.as_bytes()).unwrap_or_default();
        };
        // The lines of a field are one Dictionary (RFC 9651 Section 4.2).
        let mut joined = first.as_bytes().to_vec();
        for line in std::iter::once(second).chain(lines) {
            joined.extend_from_slice(b", ");
            joined.extend_from_slice(line.as_bytes());
        }
        Self::parse(&joined).unwrap_or_default()
    }

    fn or(self, other: Priority) -> Priority {
        Priority {
            urgency: self.urgency.unwrap_or(other.urgency),
            incremental: self.incremental.unwrap_or(other.incremental),
        }
    }
}

impl<'de> visitor::DictionaryVisitor<'de> for Parameters {
    type Out = Self;

    fn entry(&mut self, key: &'de KeyRef) -> impl visitor::EntryVisitor<'de> {
        // Only the last member with a key counts (RFC 9651 Section 4.2.2).
        if key == URGENCY {
            self.urgency = None;
            Some(Parameter::Urgency(&mut self.urgency))
        } else if key == INCREMENTAL {
            self.incremental = None;
            Some(Parameter::Incremental(&mut self.incremental))
        } else {
            None
        }
    }

    fn finish(self) -> Self {
        self
    }
}

/// Where the value of a known parameter goes.
enum Parameter<'a> {
    Urgency(&'a mut Option<u8>),
    Incremental(&'a mut Option<bool>),
}

impl<'de> visitor::EntryVisitor<'de> for Parameter<'_> {
    fn item(self) -> impl visitor::ItemVisitor<'de> {
        self
    }

    fn inner_list(self) -> impl visitor::InnerListVisitor<'de> {
        visitor::Ignored
    }
}

impl<'de> visitor::BareItemVisitor<'de> for Parameter<'_> {
    type Out = visitor::Ignored;

    fn bare_item(self, value: BareItemFromInput<'de>) -> Self::Out {
        match self {
            Self::Urgency(urgency) => {
                if let BareItemFromInput::Integer(value) = value {
                    *urgency = u8::try_from(i64::from(value))
                        .ok()
                        .filter(|value| *value <= 7);
                }
            }
            Self::Incremental(incremental) => {
                if let BareItemFromInput::Boolean(value) = value {
                    *incremental = Some(value);
                }
            }
        }
        visitor::Ignored
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn priority(urgency: u8, incremental: bool) -> Priority {
        Priority {
            urgency,
            incremental,
        }
    }

    fn headers(fields: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in fields {
            headers.append(*name, http::HeaderValue::from_static(value));
        }
        headers
    }

    // Requirement: unknown parameters and invalid values are ignored, but only in a
    // value that is a Dictionary (RFC 9218 Section 4).
    #[test]
    fn values() {
        let cases: [(&str, Option<Priority>); 16] = [
            ("", Some(priority(3, false))),
            ("u=0", Some(priority(0, false))),
            ("u=5, i", Some(priority(5, true))),
            ("i=?1,u=7", Some(priority(7, true))),
            ("i=?0", Some(priority(3, false))),
            ("u=8, i", Some(priority(3, true))),
            ("u=-1", Some(priority(3, false))),
            ("u=1.0, i=1", Some(priority(3, false))),
            ("u=(1 2), i=(?1)", Some(priority(3, false))),
            ("u=2;x=1, i;y", Some(priority(2, true))),
            ("u=2, other=\"a, u=1\", b=:YQ==:", Some(priority(2, false))),
            ("u=1, u=6", Some(priority(6, false))),
            ("u=1, u=9", Some(priority(3, false))),
            ("u=", None),
            ("u=1,", None),
            ("U=1", None),
        ];
        for (value, expected) in cases {
            assert_eq!(Priority::parse(value.as_bytes()), expected, "{value:?}");
        }
        assert_eq!(Priority::parse(b"u=\xff"), None);
    }

    #[test]
    fn a_response_overrides_only_what_it_names() {
        let request = priority(5, true);
        let with = |value| request.with_response(&headers(&[("priority", value)]));
        assert_eq!(with("u=1"), priority(1, true));
        assert_eq!(with("i=?0"), priority(5, false));
        assert_eq!(with("u=99"), request);
        assert_eq!(with("?"), request);
        assert_eq!(request.with_response(&HeaderMap::new()), request);
    }

    // Requirement: a client that knows priorities gets the defaults of RFC 9218 for
    // what it leaves out; one that does not gets its responses side by side.
    #[test]
    fn requests_without_a_priority() {
        let mut prioritizes = false;
        let plain = HeaderMap::new();
        assert_eq!(
            Priority::of_request(&plain, &mut prioritizes),
            Priority::SHARED
        );
        let image = headers(&[("priority", "u=5"), ("priority", "i")]);
        assert_eq!(
            Priority::of_request(&image, &mut prioritizes),
            priority(5, true)
        );
        assert_eq!(
            Priority::of_request(&plain, &mut prioritizes),
            Priority::default()
        );
    }

    // Requirement: the users of a proxy do not hold up each other (RFC 9218 Section
    // 13.1).
    #[test]
    fn requests_from_an_intermediary_share() {
        for name in ["forwarded", "x-forwarded-for", "via"] {
            let mut prioritizes = false;
            let request = headers(&[("priority", "u=0"), (name, "1.1 proxy")]);
            assert_eq!(
                Priority::of_request(&request, &mut prioritizes),
                Priority::SHARED,
                "{name}"
            );
            assert!(!prioritizes);
        }
    }

    #[cfg(feature = "h3")]
    #[test]
    fn the_order_for_quic() {
        let order = [
            priority(0, false).for_quic(0),
            priority(0, false).for_quic(4),
            priority(0, false).for_quic(1 << 61),
            priority(0, true).for_quic(0),
            priority(1, false).for_quic(0),
            priority(7, false).for_quic(8),
            priority(7, true).for_quic(4),
        ];
        assert!(order.is_sorted_by(|first, next| first > next), "{order:?}");
        assert!(order.iter().all(|priority| *priority < 0));
        assert_eq!(
            priority(3, true).for_quic(4),
            priority(3, true).for_quic(400)
        );
    }
}
