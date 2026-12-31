use http::{HeaderMap, header};

use crate::groups::groups_of;
use crate::lscache::{PurgeMode, PurgeOperation, PurgeSelector};
use crate::policy::CacheScope;
use crate::search::SearchVariation;

use super::key::{origin_of, requested_url};
use super::types::StoredEntry;

/// Whose private entries a purge may remove.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PrivatePurge<'a> {
    /// Those of every client, for an authorised `PURGE` request.
    AllClients,
    /// Those stored under the private key of the request that caused the purge.
    /// Without a key the request owns no private entry, so nothing matches.
    Client(Option<&'a str>),
}

/// What a purge does with the entry, or `None` when it is not about it.
pub(super) fn purge_mode(
    entry: &StoredEntry,
    operations: &[PurgeOperation],
    private: PrivatePurge<'_>,
    requesting_host: Option<&str>,
) -> Option<PurgeMode> {
    let mut mode = None;
    for operation in operations {
        if entry_matches_purge(entry, operation, private, requesting_host) {
            if !operation.mode.keeps_entry() {
                return Some(operation.mode);
            }
            mode = Some(operation.mode);
        }
    }
    mode
}

fn entry_matches_purge(
    entry: &StoredEntry,
    operation: &PurgeOperation,
    private: PrivatePurge<'_>,
    requesting_host: Option<&str>,
) -> bool {
    // Cross-tenant isolation: when the purge carries a host (the resolved
    // vhost, or the zone's default host for host-ambiguous requests), it only
    // touches entries stored for that same host. Without a host (a shared
    // named/global zone with no Host header) the purge remains zone-wide.
    if let Some(host) = requesting_host
        && entry.purge_host != host
    {
        return false;
    }

    let is_own_scope = entry.scope == operation.scope;
    if is_own_scope && operation.scope == CacheScope::Private {
        match private {
            PrivatePurge::AllClients => {}
            PrivatePurge::Client(key) => {
                if key.is_none() || entry.private_key.as_deref() != key {
                    return false;
                }
            }
        }
    }

    // `location` and `rewrite` can give the upstream another URL than the one
    // that the client requested. Either of them names the entry.
    let urls = [entry.purge_url.as_str(), requested_url(&entry.base_key)];
    let is_for = |url: &str| {
        urls.contains(&url)
            || SearchVariation::of(&entry.headers).is_some_and(|variation| {
                let url = variation.simplify(url);
                urls.iter().any(|other| variation.simplify(other) == url)
            })
    };
    operation.selectors.iter().any(|selector| match selector {
        PurgeSelector::All => is_own_scope,
        PurgeSelector::Url(url) => is_own_scope && is_for(url),
        PurgeSelector::UrlPath(path) => {
            is_own_scope
                && urls
                    .iter()
                    .any(|url| url.split_once(['?', '#']).map_or(*url, |(path, _)| path) == path)
        }
        // A private response can have public tags, so that a public purge
        // reaches it. Public ones have no private tags.
        PurgeSelector::Tag(tag) => entry
            .tags
            .iter()
            .any(|entry_tag| entry_tag.scope == operation.scope && entry_tag.name == *tag),
        PurgeSelector::Groups { origin, names } => {
            let groups = groups_of(&entry.headers);
            groups.iter().any(|group| names.contains(group))
                && origin_of(&entry.base_key).as_ref() == Some(origin)
        }
    })
}

/// Hop-by-hop headers a proxy must not forward or store (RFC 9110 section
/// 7.6.1), and the proxy authentication fields that a cache must not store
/// (RFC 9111 section 3.1).
///
/// A proxy consumes these headers and must not pass them on. `Connection` is
/// handled separately because it also names additional hop-by-hop fields.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Remove all hop-by-hop headers from `headers`, including any field named in
/// the `Connection` header.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn remove_hop_by_hop_headers(headers: &mut HeaderMap) {
    // `Connection = #connection-option`, `connection-option = token`
    // (RFC 9110 section 7.6.1), read from every line as bytes. A token list
    // holds no quoted strings, so every comma separates options: a stray
    // `"` or obs-text in one element cannot hide the options after it.
    // Elements that are not tokens name no field and are skipped.
    let connection_names: Vec<http::header::HeaderName> =
        ferric_http::field_list::token_list_of_lines(headers.get_all(header::CONNECTION))
            .into_iter()
            .filter_map(|element| http::header::HeaderName::from_bytes(element).ok())
            .collect();
    for name in connection_names {
        headers.remove(name);
    }
    for name in HOP_BY_HOP_HEADERS {
        headers.remove(http::header::HeaderName::from_static(name));
    }
}

/// Strip headers from an upstream response before storing it.
///
/// Removes hop-by-hop headers, the proxy-added `Age`, and `Set-Cookie`. The
/// origin's `Set-Cookie` must never be stored and replayed verbatim from a
/// cache entry, even for private responses: stale session credentials would
/// leak to whoever matches the entry later. `LSCache` cookie metadata (`LSC-Cookie`)
/// is stored separately and rehydrated on serve.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn strip_store_headers(headers: &mut HeaderMap) {
    remove_hop_by_hop_headers(headers);
    headers.remove(header::AGE);
    headers.remove(header::SET_COOKIE);
}

#[cfg(test)]
mod hop_by_hop_tests {
    use http::{HeaderMap, HeaderValue};

    use super::*;

    #[test]
    fn every_connection_option_is_removed() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONNECTION,
            HeaderValue::from_bytes(b"x-a, caf\xe9 ,, X-B").unwrap(),
        );
        headers.append(header::CONNECTION, HeaderValue::from_static("x-c"));
        // An unmatched quote in one member does not hide the members after it.
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("\"x-d, x-e, bad\"x, X-F"),
        );
        for name in ["x-a", "x-b", "x-c", "x-d", "x-e", "x-f", "x-kept"] {
            headers.insert(name, HeaderValue::from_static("1"));
        }
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        remove_hop_by_hop_headers(&mut headers);
        // `"x-d` is not a token, so x-d stays; x-e and x-f are removed.
        for name in [
            "x-a",
            "x-b",
            "x-c",
            "x-e",
            "x-f",
            "connection",
            "transfer-encoding",
        ] {
            assert!(!headers.contains_key(name), "{name}");
        }
        assert!(headers.contains_key("x-kept"));
        assert!(headers.contains_key("x-d"));
    }
}
