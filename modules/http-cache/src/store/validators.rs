//! The validators of a stored response (RFC 9111 section 4.3).

use ferric_http::entity_tag::EntityTag;
use http::HeaderMap;
use http::header::{self, HeaderValue};

use super::types::StoredEntry;

/// The validators that were sent to the upstream to revalidate an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Validators<'a> {
    pub etag: Option<&'a HeaderValue>,
    pub last_modified: Option<&'a HeaderValue>,
}

impl<'a> Validators<'a> {
    pub(super) const fn of(entry: &'a StoredEntry) -> Self {
        Self {
            etag: entry.etag.as_ref(),
            last_modified: entry.last_modified.as_ref(),
        }
    }

    /// What a `304` with these header fields says about the response that has
    /// these validators (RFC 9111 section 4.3.4).
    ///
    /// A strong entity tag selects only a response with the same strong tag. A
    /// weak one is compared weakly, and `Last-Modified` counts only without an
    /// entity tag. A `304` without validators answers the ones that were sent.
    pub(crate) fn compare_not_modified(self, not_modified: &HeaderMap) -> NotModifiedMatch {
        if let Some(received) = not_modified.get(header::ETAG) {
            return match self
                .etag
                .map(|stored| compare_entity_tags(stored, received))
            {
                Some(TagMatch::Same) => NotModifiedMatch::Selected,
                Some(TagMatch::OtherStrength) | None => NotModifiedMatch::NotSelected,
                Some(TagMatch::Different) => NotModifiedMatch::Replaced,
            };
        }
        match (self.last_modified, not_modified.get(header::LAST_MODIFIED)) {
            (Some(stored), Some(received)) if stored != received => NotModifiedMatch::NotSelected,
            (Some(_) | None, Some(_) | None) => NotModifiedMatch::Selected,
        }
    }

    /// Compares the header fields of a `200` answer to `HEAD` with the response
    /// that has these validators and a body of `body_len` bytes (RFC 9111 section
    /// 4.3.5). Every validator that was received has to match, and
    /// `Content-Length` too. A tag of another strength can name the content before
    /// its compression, so its length says nothing.
    pub(crate) fn compare_head(self, head: &HeaderMap, body_len: usize) -> HeadMatch {
        let etag = head.get(header::ETAG).map(|received| {
            self.etag.map_or(TagMatch::Different, |stored| {
                compare_entity_tags(stored, received)
            })
        });
        let last_modified = head
            .get(header::LAST_MODIFIED)
            .map(|received| self.last_modified == Some(received));
        let length = head
            .get(header::CONTENT_LENGTH)
            .map(|received| received.as_bytes() == body_len.to_string().as_bytes());
        if etag == Some(TagMatch::Different) || last_modified == Some(false) {
            HeadMatch::Different
        } else if etag == Some(TagMatch::OtherStrength) {
            HeadMatch::Unknown
        } else if length == Some(false) {
            HeadMatch::Different
        } else if etag.is_none() && last_modified.is_none() {
            HeadMatch::Unknown
        } else {
            HeadMatch::Same
        }
    }
}

/// What a `200` answer to a `HEAD` request says about a stored `GET` response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HeadMatch {
    /// It is the same representation.
    Same,
    /// The upstream has another representation now.
    Different,
    /// The answer has no validator, or only one of another strength.
    Unknown,
}

/// What a `304` says about the stored response that it confirms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum NotModifiedMatch {
    /// Its header fields update the response.
    Selected,
    /// Its header fields must not update the response, but nothing says that the
    /// upstream has replaced it.
    NotSelected,
    /// The upstream has another representation now.
    Replaced,
}

/// How the entity tag of an answer without content compares with the stored one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TagMatch {
    Same,
    /// Only the weak comparison finds them equal, and the received one is strong.
    /// A proxy that compresses, such as nginx, sends the tag as `W/"a"` with a
    /// `200` and as `"a"` with a `304`.
    OtherStrength,
    Different,
}

/// Values that are not entity tags, such as unquoted ones, have to be identical.
fn compare_entity_tags(stored: &HeaderValue, received: &HeaderValue) -> TagMatch {
    match (
        EntityTag::parse(stored.as_bytes()),
        EntityTag::parse(received.as_bytes()),
    ) {
        (Some(stored), Some(received)) if stored.opaque() == received.opaque() => {
            if stored.is_weak() && !received.is_weak() {
                TagMatch::OtherStrength
            } else {
                TagMatch::Same
            }
        }
        (None, _) | (_, None) if stored == received => TagMatch::Same,
        (Some(_) | None, Some(_) | None) => TagMatch::Different,
    }
}

#[cfg(test)]
mod tests {
    use super::NotModifiedMatch::{NotSelected, Replaced, Selected};
    use super::*;

    const EARLIER: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    const LATER: &str = "Thu, 22 Oct 2015 07:28:00 GMT";

    fn compare(stored: [Option<&str>; 2], received: [Option<&str>; 2]) -> NotModifiedMatch {
        let [etag, last_modified] =
            stored.map(|value| value.map(|value| HeaderValue::from_str(value).unwrap()));
        let mut headers = HeaderMap::new();
        for (name, value) in [header::ETAG, header::LAST_MODIFIED]
            .into_iter()
            .zip(received)
        {
            if let Some(value) = value {
                headers.insert(name, HeaderValue::from_str(value).unwrap());
            }
        }
        Validators {
            etag: etag.as_ref(),
            last_modified: last_modified.as_ref(),
        }
        .compare_not_modified(&headers)
    }

    // Requirement: RFC 9111 section 4.3.4: a strong validator selects the stored
    // responses "with one of those same strong validators", a weak one those
    // that it corresponds to.
    #[test]
    fn a_304_selects_only_a_response_with_its_validators() {
        for (stored, received, expected) in [
            ("\"a\"", "\"a\"", Selected),
            ("\"a\"", "\"b\"", Replaced),
            ("W/\"a\"", "\"a\"", NotSelected),
            ("\"a\"", "W/\"a\"", Selected),
            ("W/\"a\"", "W/\"a\"", Selected),
            ("W/\"a\"", "W/\"b\"", Replaced),
            ("a", "a", Selected),
            ("a", "\"a\"", Replaced),
        ] {
            assert_eq!(
                compare([Some(stored), None], [Some(received), None]),
                expected,
                "{stored} {received}"
            );
        }
        assert_eq!(
            compare([None, Some(EARLIER)], [Some("\"a\""), None]),
            NotSelected
        );
    }

    #[test]
    fn last_modified_counts_only_without_an_entity_tag() {
        let tag = Some("\"a\"");
        assert_eq!(
            compare([None, Some(EARLIER)], [None, Some(EARLIER)]),
            Selected
        );
        assert_eq!(
            compare([None, Some(EARLIER)], [None, Some(LATER)]),
            NotSelected
        );
        assert_eq!(
            compare([tag, Some(EARLIER)], [None, Some(LATER)]),
            NotSelected
        );
        assert_eq!(compare([tag, Some(EARLIER)], [tag, Some(LATER)]), Selected);
        assert_eq!(compare([tag, None], [None, Some(LATER)]), Selected);
        assert_eq!(compare([tag, Some(EARLIER)], [None, None]), Selected);
    }

    // Requirement: RFC 9111 section 4.3.5: the stored response is updated "if the
    // stored response and HEAD response have matching values for any received
    // validator fields (ETag and Last-Modified) and, if the HEAD response has a
    // Content-Length header field, the value of Content-Length matches".
    #[test]
    fn a_head_answer_is_compared_by_validators_and_length() {
        let etag = HeaderValue::from_static("\"a\"");
        let last_modified = HeaderValue::from_static(EARLIER);
        let stored = Validators {
            etag: Some(&etag),
            last_modified: Some(&last_modified),
        };
        for (received, expected) in [
            (&[(header::ETAG, "\"a\"")][..], HeadMatch::Same),
            (
                &[
                    (header::ETAG, "\"a\""),
                    (header::LAST_MODIFIED, EARLIER),
                    (header::CONTENT_LENGTH, "4"),
                ],
                HeadMatch::Same,
            ),
            (&[(header::ETAG, "\"b\"")], HeadMatch::Different),
            (
                &[(header::ETAG, "\"a\""), (header::LAST_MODIFIED, LATER)],
                HeadMatch::Different,
            ),
            (
                &[(header::ETAG, "\"a\""), (header::CONTENT_LENGTH, "5")],
                HeadMatch::Different,
            ),
            (&[(header::CONTENT_LENGTH, "5")], HeadMatch::Different),
            (&[(header::CONTENT_LENGTH, "4")], HeadMatch::Unknown),
            (&[], HeadMatch::Unknown),
        ] {
            let mut headers = HeaderMap::new();
            for (name, value) in received {
                headers.insert(name, HeaderValue::from_static(value));
            }
            assert_eq!(stored.compare_head(&headers, 4), expected, "{received:?}");
        }
    }
}
