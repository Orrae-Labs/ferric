//! Which stored responses a request asks the upstream to confirm, and which of
//! them its 304 is about (RFC 9111 sections 4.3.1 and 4.3.4).

use ferric_http::entity_tag::EntityTag;
use http::HeaderMap;
use http::header::{self, HeaderValue};

use crate::store::{LookupEntry, NotModifiedMatch, Validators};

/// A stored response with its key.
pub(super) type Candidate = (String, LookupEntry);

/// The stored responses whose validators a request carries, in the order of
/// preference. There can be several when the upstream changed the `Vary` of a page.
pub(super) struct Nominated(Vec<Candidate>);

/// What a 304 says about the nominated responses.
pub(super) enum Confirmation<'a> {
    /// Its header fields update these, and the first one answers the request.
    Updates {
        first: &'a Candidate,
        others: Vec<&'a Candidate>,
    },
    /// It confirms this one, but its header fields must not update it.
    Unchanged(&'a Candidate),
    /// It is about another response, or doesn't tell about which one. This is the
    /// preferred one of those that were nominated.
    Unknown(&'a Candidate),
}

impl Nominated {
    /// Chooses among `candidates`, which are all that can answer the request, in
    /// the order of preference.
    ///
    /// Those with an entity tag go together. `If-Modified-Since` can only ask for
    /// one response, and a tag that is not valid, such as one without quotes, would
    /// make a list invalid. So without a valid tag there is only one response.
    ///
    /// If none has a validator, the request goes out without conditions. The
    /// preferred response is kept for an upstream that answers with a 304 all the
    /// same, which the client must not get.
    pub(super) fn choose(mut candidates: Vec<Candidate>) -> Self {
        if candidates.iter().any(|(_, entry)| entry.has_validator()) {
            candidates.retain(|(_, entry)| entry.has_validator());
        }
        if candidates.iter().any(|(_, entry)| has_entity_tag(entry)) {
            candidates.retain(|(_, entry)| has_entity_tag(entry));
        } else {
            candidates.truncate(1);
        }
        Self(candidates)
    }

    /// Replaces the client's `If-None-Match` and `If-Modified-Since` with the
    /// validators of the stored responses, so that a 304 is always about one of
    /// them and never about the copy that the client holds.
    pub(super) fn replace_conditions(&self, headers: &mut HeaderMap) {
        headers.remove(header::IF_NONE_MATCH);
        headers.remove(header::IF_MODIFIED_SINCE);
        let mut usable = self.0.iter().filter(|(_, entry)| entry.has_validator());
        let tags: Vec<&[u8]> = usable
            .clone()
            .filter_map(|(_, entry)| entry.etag.as_ref())
            .filter(|etag| *etag != "*")
            .map(HeaderValue::as_bytes)
            .collect();
        if !tags.is_empty()
            && let Ok(list) = HeaderValue::from_bytes(&tags.join(&b", "[..]))
        {
            headers.insert(header::IF_NONE_MATCH, list);
        }
        if let Some((_, entry)) = usable.next()
            && usable.next().is_none()
            && let Some(last_modified) = &entry.last_modified
        {
            headers.insert(header::IF_MODIFIED_SINCE, last_modified.clone());
        }
    }

    /// Finds the responses that a 304 with these header fields is about. `None`
    /// when none was nominated.
    pub(super) fn confirmed_by(&self, not_modified: &HeaderMap) -> Option<Confirmation<'_>> {
        let preferred = self.0.first()?;
        let matches = |expected: NotModifiedMatch| {
            self.0
                .iter()
                .filter(move |(_, entry)| self.compare(entry, not_modified) == expected)
        };
        let mut selected = matches(NotModifiedMatch::Selected);
        let Some(first) = selected.next() else {
            let unchanged = matches(NotModifiedMatch::NotSelected).next();
            return Some(
                unchanged.map_or(Confirmation::Unknown(preferred), Confirmation::Unchanged),
            );
        };
        let is_strong = not_modified
            .get(header::ETAG)
            .and_then(|etag| EntityTag::parse(etag.as_bytes()))
            .is_some_and(|etag| !etag.is_weak());
        // A weak validator selects only the most recent response.
        let others = if is_strong {
            selected.collect()
        } else {
            Vec::new()
        };
        Some(Confirmation::Updates { first, others })
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Candidate> {
        self.0.iter()
    }

    /// Compares one response with a 304. A 304 without an entity tag can only be
    /// about one of several responses by its `Last-Modified`.
    fn compare(&self, entry: &LookupEntry, not_modified: &HeaderMap) -> NotModifiedMatch {
        if self.0.len() > 1 && !not_modified.contains_key(header::ETAG) {
            let received = not_modified.get(header::LAST_MODIFIED);
            return if received.is_some() && received == entry.last_modified.as_ref() {
                NotModifiedMatch::Selected
            } else {
                NotModifiedMatch::Replaced
            };
        }
        validators_of(entry).compare_not_modified(not_modified)
    }
}

fn has_entity_tag(entry: &LookupEntry) -> bool {
    entry
        .etag
        .as_ref()
        .is_some_and(|etag| EntityTag::parse(etag.as_bytes()).is_some())
}

pub(super) const fn validators_of(entry: &LookupEntry) -> Validators<'_> {
    Validators {
        etag: entry.etag.as_ref(),
        last_modified: entry.last_modified.as_ref(),
    }
}
