---
title: "Configuration: HTTP cache"
description: "In-memory HTTP response caching with RFC 9111 behavior, an optional LSCache mode, and cache observability."
---

`cache` stores complete `GET` responses in memory and serves `HEAD` from the cached `GET` metadata. By default it follows RFC 9111. It also understands a subset of LiteSpeed Cache response headers for LSCache-aware applications.

The cache applies to final HTTP responses from static file serving, reverse proxying, and other response stages.

For static file cache headers such as `file_cache_control` and `etag`, see [Static file serving](/docs/configuration/content/static-files). For response headers and reverse proxying, see [HTTP headers and CORS](/docs/configuration/content/headers) and [Reverse proxying](/docs/configuration/proxy/reverse-proxy).

## `cache`

```ferric
{
    cache {
        max_entries 2048
    }
}

example.com {
    cache {
        max_response_size 1048576
        litespeed_override_cache_control false
        vary Accept-Encoding Accept-Language
        vary_cookies lang ab_bucket
    }

    location /admin {
        cache false
    }
}
```

At HTTP host scope, write `cache` as a block or as a boolean flag. The block enables caching and configures nested directives. The boolean form enables or disables inherited caching without changing nested settings.

### Global cache block

The global `cache { ... }` block configures shared capacity and named zones. It does not enable caching for any host.

| Nested directive   | Arguments  | Description                                                        | Default |
| ------------------ | ---------- | ------------------------------------------------------------------ | ------- |
| `max_entries`      | `<int>`    | Maximum responses in the shared cache. `0` stops new entries.      | `1024`  |
| `zone`             | block      | Named cache zone with its own capacity.                             | none    |
| `persist`          | `<string>` | Directory for disk persistence.                                     | none    |
| `persist_interval` | `<string>` | Interval for writing queued mutations to disk. Minimum is `1s`.     | `30s`   |
| `persist_private`  | `[<bool>]` | Also write private cache entries to disk.                           | `false` |

A zone never holds more than `max_entries` responses. It can hold somewhat fewer, because Ferric splits a large zone into parts with a share of the limit each. With `max_entries 0`, the module stays loaded but stores no new entries. See [Cache zones](#cache-zones) and [Disk persistence](#disk-persistence).

### Host cache block

The host `cache { ... }` block enables caching for that host or `location` and tunes how Ferric stores responses.

| Nested directive                   | Arguments                 | Description                                             | Default             |
| ---------------------------------- | ------------------------- | ------------------------------------------------------- | ------------------- |
| `max_response_size`                | `<int>`                   | Largest response body to store, in bytes.               | `2097152`           |
| `litespeed_override_cache_control` | `[<bool>]`                | Let `X-LiteSpeed-Cache-Control` override standard headers. | `false`          |
| `emit_litespeed_headers`           | `[<bool>]`                | Emit `X-LiteSpeed-Cache-Control` on cache hits.         | `false`             |
| `purge_method`                     | `[<bool>]`                | Accept the `PURGE` HTTP method.                         | `false`             |
| `purge_allowed_ips`                | `<string> [<string> ...]` | IP addresses or CIDR ranges allowed to send `PURGE`.    | none                |
| `vary`                             | `<string> [<string> ...]` | Extra request headers in the cache key.                 | none                |
| `vary_cookies`                     | `<string> [<string> ...]` | Cookie names in the cache key.                          | none                |
| `ignore`                           | `<string> [<string> ...]` | Response headers removed from the stored copy.          | none                |
| `ignore_request_cache_control`     | `[<bool>]`                | Ignore request cache control in favor of the policy.    | `false`             |
| `enable_stale_while_revalidate`    | `[<bool>]`                | Serve expired entries while Ferric refreshes them.      | `true`              |
| `enable_stale_if_error`            | `[<bool>]`                | Serve stale entries when the upstream fails.            | `true`              |
| `coalesce_timeout`                 | `<int>` (seconds)         | Wait time for a request coalesced onto an in-flight fetch. | `5`              |
| `purge_propagation`                | block                     | Propagate purges to other instances.                    | disabled            |
| `zone`                             | `<string>`                | Named cache zone to join.                               | implicit per-host   |
| `max_entries`                      | `<int>`                   | Entry capacity for the host cache.                      | global or `1024`    |
| `persist`                          | `<string>`                | Directory for disk persistence. Overrides outer scopes. | inherited           |
| `persist_interval`                 | `<string>`                | Interval for writing queued mutations to disk.          | `30s`               |
| `persist_private`                  | `[<bool>]`                | Also write private cache entries to disk.               | `false`             |

Responses larger than `max_response_size` are still served, but Ferric does not store them.

`purge_method` requires either HTTP basic authentication in the same scope or a matching `purge_allowed_ips` entry. Ferric returns `403 Forbidden` for an unauthenticated request from an IP that is not allowed. An IPv4-mapped IPv6 address or range in `purge_allowed_ips`, such as `::ffff:192.0.2.0/120`, counts as the IPv4 one, here `192.0.2.0/24`. `purge_allowed_ips` passes matching IPs and also passes requests that already authenticated with basic authentication.

`vary` adds request headers to the cache key, on top of the standard `Vary` response headers from the origin. A header that is absent, one that is empty and one with a non-ASCII value each get their own stored response. When a request repeats a header, all its lines are part of the key, in their order. Extra whitespace inside a value is ignored only for `Accept-Encoding` and `Accept-Language`. `vary_cookies` adds named cookies to the key. It needs at least one name, and a value that no cookie can have as its name, such as one with `=`, `;` or a space, is a configuration error. When a request repeats a cookie name, all its values are part of the key, in their order. PHP reads `logged.in`, `logged in` and `logged_in[x]` as `logged_in`, so when a request has a cookie that PHP would read as a vary cookie, Ferric doesn't store the response. A cookie listed in `vary_cookies` separates responses, but it does not identify a client, so it doesn't allow Ferric to store `private` responses (see [Public and private cache behavior](#public-and-private-cache-behavior)). Naming only the cookies that matter keeps high-entropy tracking or session cookies from fragmenting the cache.

When the upstream changes the `Vary` of a page, several stored responses can match one request. Ferric uses a fresh one before a stale one, then a private one of the client before a public one, and of the others the most recent by `Date`.

`ignore` removes response headers from the stored copy only. The live response still includes them.

`coalesce_timeout` sets how long a request that coalesces onto an in-flight upstream fetch waits for the leader. After the timeout, the request stops coalescing and fetches from the upstream itself. This stops one hung upstream request from stalling every concurrent request for the same entry. The waiting requests get the response of the leader even when it expired while the upstream made it, for example with `max-age=1` and a page that takes two seconds. With `no-cache`, `must-revalidate`, `proxy-revalidate` or `s-maxage` they go to the upstream instead. A request with `Cache-Control: no-cache` or `no-store` never waits for another one.

You can specify `purge_allowed_ips`, `vary`, `vary_cookies`, and `ignore` more than once. `enable_stale_while_revalidate` and `enable_stale_if_error` are described in [Stale-while-revalidate](#stale-while-revalidate) and [Stale-if-error](#stale-if-error). Zone and persistence options are described in [Cache zones](#cache-zones) and [Disk persistence](#disk-persistence).

```ferric
example.com {
    cache {
        max_response_size 2097152
        litespeed_override_cache_control
        emit_litespeed_headers
        vary Accept-Encoding Accept-Language
        vary_cookies lang ab_bucket
        ignore Set-Cookie
    }
}
```

> [!important]
> `litespeed_override_cache_control` makes `X-LiteSpeed-Cache-Control` override standard HTTP caching rules. Ferric then intentionally does not follow RFC 9111. Enable it only for upstreams that expect LiteSpeed-style semantics. Request headers such as `Cache-Control: no-cache` and `Pragma: no-cache` still affect lookup, unless `ignore_request_cache_control` is enabled.

### Boolean form

| Form          | Effect                                                        |
| ------------- | ------------------------------------------------------------- |
| `cache`       | Enables caching for the current host or `location` scope.      |
| `cache true`  | Explicitly enables caching for the current scope.              |
| `cache false` | Disables caching for the current scope, overriding an inherited block. |

Caching is off by default. A named host inherits `cache` and its nested directives from the wildcard `*` host, unlike `basic_auth` and `proxy`: with `cache` in `*`, every host is cached. Set `cache false` in the hosts that you don't want cached.

### Purge propagation block

`purge_propagation { ... }` goes inside a host `cache { ... }` block. A local purge, from the `PURGE` method or an `X-LiteSpeed-Purge` header, sends a webhook POST to an external control plane. The control plane then broadcasts `PURGE` requests to the other edge instances.

| Nested directive    | Arguments  | Description                                                             | Default     |
| ------------------- | ---------- | ----------------------------------------------------------------------- | ----------- |
| `control_plane_url` | `<string>` | Control-plane endpoint that receives purge events.                      | none        |
| `shared_secret`     | `<string>` | Secret sent as `X-Purge-Secret` and verified on inbound propagated purges. | none     |
| `node_id`           | `<string>` | Identifier for this edge in outbound webhook payloads.                  | `"unknown"` |

```ferric
example.com {
    cache {
        purge_method
        purge_allowed_ips "10.0.0.0/8"
        purge_propagation {
            control_plane_url https://control-plane:9090/cache/purge
            shared_secret my-secret
            node_id edge-1
        }
    }
}
```

`shared_secret` must not be empty. An empty or blank value is a configuration error.

Ferric only sends the outbound webhook and handles inbound `PURGE` broadcasts. The control plane does the broadcasting. See [Cache purge propagation](#cache-purge-propagation) for the protocol and loop prevention.

> [!tip]
> Use HTTPS for `control_plane_url` in production. The shared secret and purge payloads travel in the webhook.

## Behavior

### Cache eligibility

- Only `GET` and `HEAD` requests trigger cache lookups.
- `HEAD` reuses cached `GET` representations and returns headers only.
- Non-`GET` responses are not stored. They may still trigger LSCache-compatible purge headers.
- A `2xx` or `3xx` answer to a write request, such as `POST`, `PUT`, `PATCH` or `DELETE`, or to a method that Ferric doesn't know, removes the stored responses for the same path and query of the same host: public and private, for all clients and variants. A response to a request that began before that answer isn't stored either, since it may show the old page. Its `detail` in `Cache-Status` is `written-meanwhile`. `GET`, `HEAD`, `OPTIONS`, `TRACE` and `QUERY` don't. Ferric doesn't remove the URLs in `Location` or `Content-Location`, and the removal isn't sent to other instances. Use [cache groups](#cache-groups) or `X-LiteSpeed-Purge` when a write changes other pages too.
- A response isn't stored either when a purge that would remove it came after its request began, from `PURGE` or from the `X-LiteSpeed-Purge` of another response, since it may show the page as it was before the purge. Its `detail` in `Cache-Status` is `purged-meanwhile`. A `304 Not Modified` to a request that began before a `stale` purge leaves the entry stale. The purge that a response asks for itself doesn't stop Ferric from storing that response.
- RFC 9111 section 4.4 requires this removal, and it doesn't depend on who sends the write. If the upstream answers `POST` for a page with `2xx` or `3xx`, any client can remove that page from the cache, and the next request goes to the upstream. Let the upstream refuse methods that a page doesn't need, for example with `405`, and limit how often a client can send requests with [`rate_limit`](/docs/configuration/content/rate-limit), which runs before the cache.
- A zone with `max_entries 0` stores nothing. The `detail` in `Cache-Status` is then `zone-without-capacity`.
- Responses with `Vary: *` are never stored. Neither are responses whose `Vary` lists something that is not a header name, since Ferric can't tell what they vary on.
- Responses with `no-store` in `Cache-Control` are never stored.
- Responses with `must-understand` in `Cache-Control` are stored only when RFC 9110 defines their status. `must-understand` doesn't override `no-store`.
- Responses with `no-cache` in `Cache-Control` are not stored. A qualified `no-cache="X-Request-Id"` lets Ferric store the response without the listed fields, unless the list names `Content-Encoding`, `Content-Type`, `Content-Range` or `Vary`. The stored body can't be served correctly without those, so Ferric then treats the directive as plain `no-cache`.
- Responses with status `206`, `304`, `412`, `416`, `428`, `429`, `431` or `511` are never stored, whatever their `Cache-Control` says. They are about one request or one client, such as its range, its precondition or its rate limit.
- Requests with a `Range` header bypass the cache.
- Built-in error responses generated after the main pipeline are not stored.
- Responses that a [`handle_error`](/docs/configuration/routing/url-processing) block produces are not stored, and the block never gets a stored response, because it can have other access rules than the page it replaces.
- A `304 Not Modified` that revalidates a stored response can also end its storage. When the updated headers say `no-store` or `no-cache`, or `private` for a public entry, or when `Vary` lists a header that it didn't list before, Ferric answers the request that caused the revalidation and drops the entry. When that request has `Cache-Control: no-store`, only its own answer gets the updated headers, and the entry stays as it is.
- A `200` answer to a `HEAD` request is not stored, but Ferric compares it with the stored page. When its `ETag`, `Last-Modified` or `Content-Length` differs, the page becomes stale. When they match, the page gets the updated headers and lifetime. An answer without `ETag` and `Last-Modified`, or with a strong `ETag` that is stored as a weak one, updates nothing.
- An answer to `HEAD` or a `304 Not Modified` never adds headers to a public stored response when it has `Set-Cookie`, or when the request had `Authorization` and the answer doesn't permit shared use. The stored response stays as it is, and only the client that asked gets the new headers.
- A `304 Not Modified` updates the stored response only when its `ETag`, or `Last-Modified` when it has no `ETag`, is the one of that response. Otherwise Ferric answers that request with the stored response as it is. When the `ETag` names another version, or when it isn't clear which of several stored responses the `304` is about, Ferric also removes the stored response, so the next request gets the current page from the upstream. When only the strength differs, a fresh response stays stored with its old lifetime, and an expired one is removed. For example, nginx sends `W/"abc"` with a compressed page and `"abc"` with the `304`.

Stored responses never keep hop-by-hop fields: `Connection`, `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authentication-Info`, `Proxy-Authorization`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and `Upgrade`, plus every field a `Connection` line names (RFC 9110 section 7.6.1 and RFC 9111 section 3.1). Every `Connection` line counts, and an element that is not a field name is skipped without hiding the others.

Trailers aren't stored either. Only the client whose request fetched the response from the upstream gets them.

A response without `Date` gets the time when Ferric received it.

When Ferric answers a conditional request from the cache, `If-None-Match` follows RFC 9110 section 13.1.2. Entity tags may contain commas, every header line counts, and comparison is weak. An `If-None-Match` that is not a valid list of entity tags never produces a `304`, and `*` counts only on its own. `If-Modified-Since` counts only for `GET` and `HEAD`, only without `If-None-Match`, and only when it holds a single valid date. It is compared with the stored `Last-Modified`, or with the time that the response was made when there is none. Both apply to every answer from the cache, also to a stale one and to one that the upstream has just confirmed. They count only for a stored `2xx` response: a stored `404` or redirect is sent as it is.

### URLs that share a response

Every byte of the query is part of the cache key, so `/page?utm_source=a` and `/page?utm_source=b` are two entries. With the response header `No-Vary-Search`, the upstream says which differences don't count. Ferric follows [draft-ietf-httpbis-no-vary-search-05](https://datatracker.ietf.org/doc/draft-ietf-httpbis-no-vary-search/05/), which browsers use for their own cache too:

| Header                                              | URLs that share the response                          |
| --------------------------------------------------- | ----------------------------------------------------- |
| `No-Vary-Search: params=("utm_source" "utm_medium")` | Those that differ only in these parameters.           |
| `No-Vary-Search: except=("id")`                     | Those with the same `id`, whatever else they have.    |
| `No-Vary-Search: key-order`                         | Those with the same parameters in another order.      |

- `key-order` can be combined with `params` or `except`. An invalid value has no effect.
- The header applies to the response that has it. The first request for a path always goes to the upstream, and requests at the same time wait for one fetch only once Ferric knows the header of the path.
- A write request or a `url=` purge for one of the URLs removes the shared entry.
- A `304 Not Modified` that changes the header removes the entry.
- When responses for one path have different values, Ferric tries the four latest ones.
- Only list parameters that the upstream doesn't put into the page. Otherwise a visitor can get a page with the parameters of another.

### Cache groups

With `Cache-Groups` and `Cache-Group-Invalidation` (RFC 9875), a write can remove other pages than its own. Both headers are lists of quoted strings:

```http
Cache-Groups: "products", "product-17"
```

A `POST`, or another request with a method that isn't safe, removes every stored response of a group when its answer has the group in this header:

```http
Cache-Group-Invalidation: "product-17"
```

- This works for any status, and removes public and private entries for all clients.
- Groups belong to one origin: scheme, host and port. Names are case-sensitive.
- Ferric ignores `Cache-Group-Invalidation` in the answers to `GET`, `HEAD`, `OPTIONS`, `TRACE` and `QUERY`. A `PURGE`, or a write without the header, doesn't remove the other members of a group.
- The removal isn't sent to other instances. Use `X-LiteSpeed-Tag` and `X-LiteSpeed-Purge` for that.

### `Cache-Control` parsing

Ferric reads `Cache-Control` as RFC 9111 section 5.2 defines it:

- Every `Cache-Control` line of a request or response counts, as if the lines were joined with commas.
- A directive argument can be a token or a quoted string, so `max-age="60"` means `max-age=60`. Commas inside a quoted string do not start a new directive.
- Directive names are case-insensitive. A malformed element, such as `max-age = 60` with spaces around `=`, is skipped, and the rest of the line is still read.
- A quoted string that is never closed, as in `max-age=600, ext="x, private`, takes the rest of its line with it, so a directive after it can't be read. Ferric then doesn't store the response, since the unread part may have been `private` or `no-store`. On a request, it revalidates any stored response and doesn't store the new one.
- When a directive appears more than once, the first occurrence counts.
- A malformed restriction still restricts caching. For example, `must-revalidate=1` still requires revalidation. A malformed permission grants nothing: `public=yes`, `must-revalidate=1` or `s-maxage=soon` does not let Ferric store a response to an authorized request.
- An `Expires` value that is not a valid HTTP date, such as `Expires: 0`, means that the response is already expired. `max-age` and `s-maxage` take precedence over `Expires`.
- A `max-age` or `s-maxage` value that is not a whole number of seconds gives the response a lifetime of zero, so it is stale as soon as it is stored. Values over 2147483648 seconds are capped at that value.
- The `Age` of an upstream response, as a CDN or another cache sends it, and the time that the upstream took to answer count toward the lifetime. A response with `max-age=3600` and `Age: 3500` stays fresh for 100 seconds. A response from the cache has the current age in `Age`. Any other response keeps the `Age` of the upstream.
- `no-cache=X-Request-Id`, the token form, works like `no-cache="X-Request-Id"`. `Set-Cookie` is never stored anyway, and a public response with `Set-Cookie` is not stored at all (see [Public and private cache behavior](#public-and-private-cache-behavior)). `private="X-Request-Id"` is treated as plain `private`.
- `Pragma: no-cache` on a request asks for revalidation, even when the request also has `Cache-Control`. RFC 9111 deprecates `Pragma`, and revalidating is always allowed.

### Cache zones

A zone decides which hosts share one physical cache store. There are three zone types:

- Global zone: when a global `cache { max_entries N }` block exists without explicit `zone` blocks, all hosts share that store by default.
- Named zone: defined at global scope with `zone name { max_entries N }`. Several hosts can join the same zone.
- Per-host zone: the hostname gets its own store. Ferric uses this when no global zone exists and the host does not set `zone`.

Global zone example. Both hosts share the 4096-entry store.

```ferric
{
    cache {
        max_entries 4096
    }
}

example.com {
    cache
}

www.example.com {
    cache
}
```

Named zone example. Both hosts use the 8192-entry `shared_assets` store.

```ferric
{
    cache {
        max_entries 4096
        zone shared_assets {
            max_entries 8192
        }
    }
}

example.com {
    cache {
        zone shared_assets
    }
}

www.example.com {
    cache {
        zone shared_assets
    }
}
```

To opt a host out of the global zone, give it a unique `zone` name or set `max_entries` in its host block:

```ferric
{
    cache {
        max_entries 4096
    }
}

example.com {
    cache  # uses global zone
}

admin.example.com {
    cache {
        max_entries 2048  # implicitly creates a per-host zone
    }
}
```

Here `example.com` uses the global 4096-entry store. `admin.example.com` gets its own 2048-entry store.

Cache keys include the full URL, so `https://example.com/page` and `https://www.example.com/page` are separate entries even in one zone. A zone only decides which store holds the entries. The key holds these parts, separated so that no part can stand for another:

- The scheme, `http` or `https`.
- The lowercased `Host` header with its port. A `Host` header that differs in case or has a trailing dot doesn't fragment the cache.
- The port of the listener that got the request, or that it was a Unix socket. HTTP/1.1, HTTP/2 and HTTP/3 on one port share entries. With [`protocol_proxy`](/docs/configuration/server/host#protocol_proxy), this is the port that Ferric listens on, not the one in the PROXY header.
- Which host blocks, `location` blocks, and `if` and `if_not` blocks matched. Local IP addresses share entries unless a host block names one of them.
- The client certificate, on a host with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls). See [Client certificates](#client-certificates).
- The absolute URL of a request to a forward proxy.
- The path with the query string.

A `Host` header therefore can't reach the entries of another host, path or port. A request doesn't use the cache when it has no usable `Host` header, or when `Host` differs from the host in an absolute request target.

Clients that match different `if` or `if_not` blocks therefore never get each other's responses, and clients that match the same blocks share them, unless they have different client certificates. This also applies to blocks that don't change the response, so each such block on a cached URL can double the number of stored responses and lower the hit rate.

The key holds which blocks matched, but not these:

- **Values in the directives**: if a directive uses a variable that differs between clients, such as `{{request.header.x_tenant}}` in `root` or `{{remote.ip}}` in `proxy`, and this changes the response, name the header or cookie in `vary` or `vary_cookies`, or turn the cache off there.
- **The directives themselves**: when you change the directives in a block and reload, responses that are already stored stay in use until they expire. Purge them if the change must take effect at once. After a change to the condition of an `if` block, its responses are fetched again.

> [!important]
> In a named zone, set `max_entries` in the global `zone` block. Setting `max_entries` in a host block that also uses `zone` triggers a validation warning.

Zone resolution order:

1. Named zone: the host sets `zone name`. Capacity comes from the global `zone name { max_entries N }` block.
2. Host `max_entries`: the host sets `max_entries` without `zone`. Ferric creates an implicit per-host zone with that capacity, which overrides the global zone.
3. Global zone: the host sets no `zone` or `max_entries`, and a global `cache { max_entries N }` block exists without explicit `zone` blocks. The host shares the global store.
4. Per-host zone: none of the above apply. Ferric uses the hostname as the zone ID, with capacity from the host or global `max_entries`.

### Disk persistence

`persist` writes cache mutations to disk as a durability mirror. The in-memory cache remains the only lookup path. A full process restart restores the cache from disk. A configuration reload keeps the cache in memory and on disk. When no host uses a zone any more after a reload, Ferric writes its waiting changes to disk and frees its memory. The files stay, and a later configuration with that zone restores them.

Ferric stores each zone under `<persist dir>/<zone>`. The global zone uses `@global`, named zones use `zone@` and the zone name, and per-host zones use the hostname. Characters other than lower-case letters, digits, `.`, `-` and `_` are written as `%` and two hexadecimal digits per byte. A name longer than 200 bytes is shortened and ends with `@` and its hash. Two files make up the store:

- `journal` holds recent mutations: entries stored and entries deleted.
- `snapshot` holds a compact dump of all entries. Ferric rebuilds it periodically.

Mutations go to the journal in batches, controlled by `persist_interval`. The minimum is `1s`. Each batch lands in the operating system page cache, so it survives a process crash but not a power loss. A clean shutdown flushes pending mutations and syncs the files. On restart, Ferric replays the snapshot and then the journal.

When mutations come in faster than Ferric can write them, so that more than 8192 or more than 64 MiB of them wait for a zone, it drops the waiting ones and writes a new snapshot instead of the journal. When the journal can't be written, or that snapshot can't, Ferric stops persisting the zone until the next start and removes both files, because they could bring purged responses back. If it can't remove them, the warning in the log names them. When only a periodic snapshot fails, the journal goes on, and Ferric tries again after five minutes.

Both files start with a marker for the version of the format, which also covers the rules for storing responses and the cache keys. If one of them has another marker, for example after an update or a downgrade, Ferric restores nothing, logs a warning and starts with an empty cache.

Settings apply per zone in this order:

1. The host `cache` block, when the host has its own zone.
2. The named `zone` block, for a named zone.
3. The global `cache` block, for the global zone.

On Unix, Ferric creates the files with mode `0600` and missing directories with mode `0700`, so that other local users can't read cached responses. It leaves the permissions of an existing directory unchanged.

By default Ferric persists public entries only. Set `persist_private` to persist private entries too. `ferric doctor` warns when you enable it, because private responses can contain personal data. Deletions such as `PURGE` persist regardless of `persist_private`, so a deleted private entry stays deleted after a restart.

> [!important]
> The on-disk format is machine-specific. Do not share a persistence directory between Ferric instances. One process writes to a directory at a time.

Example with a persistent named zone:

```ferric
{
    cache {
        max_entries 4096
        persist /var/cache/ferric
        persist_interval "10s"
        zone shared_assets {
            max_entries 8192
            persist /var/cache/ferric-shared
        }
    }
}

example.com {
    cache {
        zone shared_assets
    }
}
```

`example.com` restores from `/var/cache/ferric-shared` after a restart. Hosts on the global zone restore from `/var/cache/ferric`.

### PURGE method cache invalidation

With `purge_method`, Ferric accepts `PURGE` for cache invalidation. A `PURGE` request to a URL removes all cached entries for that URL, both public and private, for all client certificates. Later requests fetch fresh content.

Use the URL that clients request. The entries for it are also removed when a `location` or `rewrite` changed the path before the response was stored. `X-LiteSpeed-Purge: url=...` works in the same way.

PURGE is scoped to the requesting host. In a shared zone, a `PURGE` from one host only removes that host's entries. Scheme and port don't count: a `PURGE` for `example.com` through the HTTP listener also removes the entries that the HTTPS listener and other ports stored for `example.com` in the same zone. It doesn't matter which `if` blocks the `PURGE` request matches. When the request carries no host, Ferric uses the name of the matched host block, or purges the path for every host in the zone if that block has no name. When `Host` differs from the host in an absolute request target, Ferric returns `400 Bad Request` and purges nothing.

A PURGE request must authenticate in one of two ways:

- HTTP basic authentication, with the `basic_auth` block in the same scope as `cache`.
- A source IP in `purge_allowed_ips`.

Basic auth is scoped. Credentials that authenticate a user on one host do not authorize a `PURGE` on another host without a `basic_auth` block. If neither condition holds, Ferric returns `403 Forbidden`.

```ferric
example.com {
    cache {
        purge_method
        purge_allowed_ips "127.0.0.1" "10.0.0.0/8"
    }
}
```

```ferric
example.com {
    cache {
        purge_method
    }
    basic_auth {
        users {
            user "$argon2id$v=19$m=19456,t=2,p=1$..."
        }
    }
}
```

```http
PURGE /blog/post-123 HTTP/1.1
Host: example.com
```

### Public and private cache behavior

- Ferric does not store public responses that contain `Set-Cookie`.
- Ferric partitions private responses by client identity. An identity is an authenticated user or a session cookie that Ferric recognizes: `phpsessid`, `frontend`, `xf_session`, `lsc_private` or `wp_woocommerce_session_*`, with a value of at least 16 characters. The names are case-insensitive.
- A cookie named in `vary_cookies` or `X-LiteSpeed-Vary`, an automatic `_lscache_vary` cookie, and the client IP address are not identities, because several users can have the same value, such as `logged_in=1`. They still separate stored responses of clients that have an identity.
- A private response with no client identity is served uncached and not stored. Clients behind the same public IP do not share private data.
- The private cache key holds at most 8 session cookies, with values of at most 256 characters. A request over these limits has no client identity, so its private responses are not stored.
- Ferric stores a public response to a request with an `Authorization` header only when the response has `must-revalidate`, `public` or `s-maxage`, the directives RFC 9111 section 3.5 lists. A bare `max-age` does not allow it, and neither does `proxy-revalidate`, which only restricts reuse once the response is stale.
- The same rule applies when reading the cache. A request with `Authorization` gets a stored public response only when that response has `must-revalidate`, `public` or `s-maxage`, even when a request without `Authorization` stored it. Otherwise the request goes to the origin and the stored response stays for other requests. A `304 Not Modified` that revalidates an entry can grant or remove this permission.

With forwarded authentication (`auth_to`), the authentication backend checks each request before the cache lookup, but the user it authenticated is not a client identity for the cache. See [Use with the HTTP cache](/docs/configuration/security/forwarded-auth#use-with-the-http-cache) for responses that depend on the user.

### Client certificates

On a host with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls), the cache key holds the SHA-256 of the certificate that the client presented. A response that the backend made for one certificate, for example from [`mtls.cn` in a header](/docs/use-cases/https/mtls#pass-the-clients-identity-to-a-backend), is never served to a client with another one. This applies to public and private responses, and no `Vary` header is needed.

- A load balancer that connects with one certificate shares one set of responses between all visitors. If the response depends on a header that it sends for the visitor, name the header in `vary`, or let the backend send it in `Vary`.
- Visitors who present their own certificates each get their own stored responses, also of files that are the same for everyone. Set `max_entries` high enough for that, or serve shared files from a host without `client_auth`.
- A new certificate starts without stored responses, even for the same name. Those of the old one stay until they expire, are evicted or are purged.
- With `client_auth_required false`, all clients without a certificate share the responses that were made for a client without one.
- On a host without `client_auth`, a certificate that the client presented for another host doesn't count, and `mtls.cn` is empty there.
- A certificate is not a client identity for private responses, because the one of a load balancer stands for all visitors. A private response is only stored with one of the identities above.

### Revalidation

A stored response expires, but its content often stays the same. Ferric then asks the upstream with a conditional request, which has the stored `ETag` in `If-None-Match` and the stored `Last-Modified` in `If-Modified-Since`. When the upstream answers `304 Not Modified`, the stored response gets the headers of the `304` and a new lifetime, and answers the request. A `200` replaces it. Requests that arrive in the meantime wait for the same answer, see `coalesce_timeout`.

- Ferric keeps an expired `2xx` response with an `ETag` or `Last-Modified` for one hour after its expiry, or for its longest stale window if that is longer. Without either header, or with another status, it is only kept for its stale windows.
- In a full zone, the expired responses that can only be revalidated make room for new ones first, the one that expired first before the others. They count for `max_entries` and in `ferric.cache.entries`, and an early removal counts as a `size` eviction.
- When several stored responses match the request, for example because the upstream changed `Vary`, `If-None-Match` lists all their entity tags. The `ETag` or `Last-Modified` of the `304` tells which one is current.
- The conditions of the client don't go to the upstream when Ferric has a stored response to ask about. The client gets a `304` only if its own `If-None-Match` or `If-Modified-Since` holds for the current response, and the full response otherwise.
- When the upstream fails, [Stale-if-error](#stale-if-error) applies.

### Stale-while-revalidate

When an upstream response has the `stale-while-revalidate` directive in `Cache-Control`, Ferric keeps serving the cached entry after `max-age` expires. No client waits for the upstream then: the first request in the window gets the stale entry and starts a [revalidation](#revalidation) in the background, and requests that arrive before it is finished get the stale entry too.

- The background request is a `GET` with the headers of the client that started it, also when that was a `HEAD` request. It ends after the `timeout` of the host at the latest, also while the upstream sends the body, or after 5 minutes with `timeout false`. It isn't in the access log.
- At most 64 background requests run at once. When there are more, the stale entry is served without a new attempt until one of them has finished.
- It doesn't pass the stages before the cache again, such as `rate_limit`, `basic_auth` and `auth_to`.
- When the upstream answers with something that can't be stored, for example a `404` or a page with `no-store`, Ferric removes the stale entry, and the next request goes to the upstream. A `5xx` keeps it, and so does a `4xx` other than `404` and `410`, which can be about the client that started the attempt. The next request in the window starts another one. A private entry stays only after a `5xx`, `408` or `429`.
- A request with `Cache-Control: no-store` or `only-if-cached` gets the stale entry without starting a background request.

With `enable_stale_while_revalidate false`, requests wait for the upstream as after the window.

The stale window comes from the origin `Cache-Control` header:

```http
Cache-Control: public, max-age=60, stale-while-revalidate=3600
```

This caches the response for 60 seconds and allows stale serving for up to 3600 seconds after expiry.

When Ferric serves a stale response this way, `Cache-Status` has `stale-while-revalidate` in `detail`:

```http
Cache-Status: FerricCache; hit; ttl=-60; detail="stale-while-revalidate, public"
```

Responses with `must-revalidate` or `proxy-revalidate` never serve stale, even inside a `stale-while-revalidate` window. `s-maxage` implies `proxy-revalidate`. Ferric asks the upstream before it uses such an entry again.

### Stale-if-error

When an upstream response has the `stale-if-error` directive in `Cache-Control`, Ferric can serve the stale copy when revalidation fails with a `500`, `502`, `503` or `504` error. Other errors, such as `501`, go to the client. This applies only to `GET` and `HEAD` requests: when a `POST` or another write fails, the client always gets the error.

```http
Cache-Control: public, max-age=300, stale-if-error=3600
```

This caches the response for 300 seconds and allows stale serving after an upstream error for up to 3600 seconds after expiry. The window is independent of `stale-while-revalidate`: Ferric keeps the entry for the longer of the two, or longer for its [revalidation](#revalidation). Outside the `stale-while-revalidate` window a request still asks the upstream first.

1. A request triggers revalidation. For example, the entry expired, or the client sent `Cache-Control: max-age=0`.
2. Ferric contacts the upstream and gets one of these status codes.
3. If a valid stale entry with `stale-if-error` exists, and it has no `must-revalidate`, `proxy-revalidate` or `s-maxage`, Ferric serves it with `stale-if-error` in the `detail` of `Cache-Status`.
4. If no stale entry exists or the window has passed, Ferric returns the error to the client.

This keeps previously cached content available during transient backend failures.

### `Cache-Status` header

Ferric adds a `FerricCache` member to the `Cache-Status` of each response that passes the cache, as RFC 9211 defines it:

| Parameter    | Description                                                                                                    |
| ------------ | -------------------------------------------------------------------------------------------------------------- |
| `hit`        | The response came from the cache, and the upstream wasn't asked.                                                |
| `fwd`        | Why the upstream was asked, see below. Never together with `hit`.                                               |
| `fwd-status` | The status of the upstream, when the client gets another one: `304` for a confirmed entry, or the error that `stale-if-error` replaced. |
| `stored`     | `stored` when Ferric stored the response, `stored=?0` when it didn't.                                           |
| `detail`     | The scope of the stored response, `revalidated`, or the reason why the response was or wasn't stored.          |
| `ttl`        | The seconds until the stored response expires. Negative for a stale one. The `Age` header has its age.          |

| `fwd`       | Reason                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------ |
| `bypass`    | The cache doesn't handle the request, for example because it has a `Range` or `Upgrade` header.    |
| `method`    | The method isn't `GET` or `HEAD`.                                                                 |
| `uri-miss`  | Nothing is stored for the URL.                                                                    |
| `vary-miss` | Responses are stored for the URL, but for other values of the headers or cookies they vary on.     |
| `miss`      | Responses are stored for the URL, but none that Ferric can use. Some are private.                  |
| `request`   | A fresh response is stored, but the request doesn't allow its use, for example with `no-cache`.    |
| `stale`     | The stored response is expired.                                                                    |

```http
Cache-Status: FerricCache; fwd=uri-miss; stored; detail=storable
Cache-Status: FerricCache; fwd=stale; fwd-status=304; detail=revalidated
```

Members that the upstream sent, for example from a CDN, stay in front of the one of Ferric. The `504` for a request with `only-if-cached` that the cache can't answer has no `FerricCache` member.

### LSCache-compatible response headers

Ferric reads these response headers from upstream applications and origin handlers:

| Header                      | Description                                                          | Notes                                                                                                                       |
| --------------------------- | -------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `X-LiteSpeed-Cache-Control` | Sets cache scope and TTL with LSCache directives.                    | Standard HTTP caching rules win unless `litespeed_override_cache_control` is enabled.                                        |
| `X-LiteSpeed-Vary`          | Adds LSCache vary dimensions.                                        | Supports `cookie=<name>` and `value=<name>`. `no-vary` disables all cookie vary dimensions for the response.                  |
| `X-LiteSpeed-Tag`           | Tags cached responses for later purge.                               | On private responses, `public:` prefixes stay public tags. A public purge of such a tag removes the response for every client. |
| `X-LiteSpeed-Purge`         | Purges cached responses by tag, URL, or wildcard.                    | A `stale` marker expires entries in place, so they serve stale within their stale windows, and the upstream is asked to confirm them. `private` operations remove only the entries of the client that made the request. They match nothing when the request has no username and no private cookie. |
| `LSC-Cookie`                | Adds cache-safe cookie replay metadata.                              | Ferric converts it to `Set-Cookie` before sending the response.                                                              |
| `X-LiteSpeed-Cache`         | Shows hit, miss, or bypass status on outgoing responses.             | Ferric sets this header itself when enabled and ignores origin values.                                                       |

`X-LiteSpeed-Purge` counts in every answer of the upstream, also in a `304 Not Modified` and in an error that Ferric replaces with a stored response. The `Set-Cookie` and `LSC-Cookie` of a `304` go to the client that caused the revalidation, and Ferric doesn't store them.

`X-LiteSpeed-Cache-Control` accepts LSCache-style directives such as `public`, `private`, `max-age`, `s-maxage`, `no-cache`, `no-store`, and `no-vary`. As in LiteSpeed, directive names are case-insensitive. `max-age` and `s-maxage` take a whole number of seconds, optionally quoted, and other values are ignored. `no-vary` takes no argument: `no-vary=0` and other forms with a value are ignored, so the vary cookies stay in the cache key. The LiteSpeed headers are plain comma-separated lists, with `;` between the parts of `X-LiteSpeed-Purge`. An element that is not valid UTF-8 is skipped on its own. With `litespeed_override_cache_control`, the override applies only when `X-LiteSpeed-Cache-Control` holds a directive that sets scope, storage or lifetime: `public`, `private`, `shared`, `no-cache`, `no-store`, `max-age` or `s-maxage`. Otherwise the standard rules, including `private` and `no-store`, still apply.

`X-LiteSpeed-Vary: value=<name>` varies on the request variable `<name>`, resolved per request and empty when unset. Populate it with `set_var`, which runs before cache lookup:

```ferric
*:80 {
  set_var request.header.user_agent r"Mobile|Android" device_class {
    value mobile
  }
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
  }
}
```

With the upstream sending `X-LiteSpeed-Vary: value=device_class`, mobile clients share one variant and other clients share the default variant. As in LiteSpeed, only one value dimension is supported and the last `value=` wins. Keep values low-entropy, such as a device class or country. Ferric normalizes them, truncates them past 256 characters, and includes them in the key once declared. `ignore` affects only the stored representation. The live response still includes those headers unless another module removes them.

### Automatic vary cookies

With `litespeed_override_cache_control`, Ferric adds request cookies whose names start with `_lscache_vary` to the cache key. The `_litespeed_vary` prefix is an alias. A request without these cookies uses a blank vary string. A request with `_lscache_vary=Alabama` gets a different entry than one with `_lscache_vary=California`.

> [!note]
> `X-LiteSpeed-Cache-Control: no-vary` disables this behavior. Ferric then ignores all vary cookies for that response, including the automatic ones.

### Cache purge propagation

With `purge_propagation`, Ferric takes part in multi-instance invalidation through an external control plane:

1. A local purge occurs, from a `PURGE` request or an `X-LiteSpeed-Purge` response header from the upstream. It counts also when this instance has no matching entry, since another one can have it. `private` operations stay local: they are about one client, which the webhook can't name.
2. Ferric sends an HTTP `POST` to `control_plane_url` with a JSON body that contains the purged path and the originating node ID.
3. The control plane sends `PURGE` requests to all other registered edges, excluding the origin.
4. Each edge receives a `PURGE` with `X-Purge-Source: propagation`, verifies the shared secret, and purges locally without re-propagating.

Webhook from an edge to the control plane:

```http
POST /cache/purge HTTP/1.1
Host: control-plane:9090
Content-Type: application/json
X-Purge-Secret: <shared_secret>

{
  "path": "/blog/post-123",
  "origin": "edge-1"
}
```

Broadcast from the control plane to an edge:

```http
PURGE /blog/post-123 HTTP/1.1
Host: example.com
X-Purge-Source: propagation
X-Purge-Secret: <shared_secret>
```

Connect to the address of the edge, and send the hostname of the site as `Host`, not the one of the edge. An edge only removes the entries of that hostname. The listener that gets the request and the port in `Host` make no difference, as long as the zone is the same.

An edge returns `403 Forbidden` when `X-Purge-Secret` does not match `purge_propagation.shared_secret`. The comparison is constant-time. An edge also rejects a propagation claim when no secret is configured. A client therefore cannot mark its own purge as propagated to skip the normal `PURGE` authorization.

Ferric uses two mechanisms to prevent purge loops:

- The `X-Purge-Source: propagation` header. When an edge sees this header, it purges locally and does not forward the request to the control plane. A matching `X-Purge-Secret` is also required.
- Origin exclusion. The control plane removes the originating node, identified by the `origin` field, from its broadcast list. The origin does not receive its own purge back.

The external control plane must:

1. Accept `POST` requests at the configured URL with a JSON body containing `path` and `origin`.
2. Authenticate requests with the `X-Purge-Secret` header.
3. Keep a list of registered edge instance URLs.
4. Send `PURGE` requests to all registered edges except the origin, with `X-Purge-Source: propagation` and `X-Purge-Secret: <shared_secret>`.

Ferric does not include a control plane. Implement one with any HTTP framework, or use an existing cache coordination service.

## Observability

### Metrics

| Metric                                     | Type    | Attributes                                                                                                  | Description                                                                  |
| ------------------------------------------ | ------- | ----------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| `ferric.cache.requests`                    | Counter | `ferric.cache.zone`, `ferric.cache.result`, `ferric.cache.scope`, `ferric.cache.reason` (miss/bypass only)   | Cache hits, misses, bypasses, and revalidations. A background revalidation counts apart from the request that started it: as `revalidated` when the entry is fresh again, and as `revalidate` otherwise. |
| `ferric.cache.entries`                     | Gauge   | `ferric.cache.zone`                                                                                         | Current number of cached entries.                                            |
| `ferric.cache.stores`                      | Counter | `ferric.cache.zone`, `ferric.cache.scope`, `http.response.status_code`                                      | Responses stored in the cache.                                               |
| `ferric.cache.evictions`                   | Counter | `ferric.cache.zone`, `ferric.cache.reason` (`expired` or `size`)                                            | Entries evicted from the cache.                                              |
| `ferric.cache.purges`                      | Counter | `ferric.cache.zone`, `ferric.cache.scope`                                                                   | Entries removed by a purge or a write request.                               |
| `ferric.cache.zero_purge`                  | Counter | `ferric.cache.zone`, `ferric.cache.scope`                                                                   | Purge requests that matched no entries.                                      |
| `ferric.cache.coalesced_requests`          | Counter | none                                                                                                        | Requests intercepted by singleflight deduplication.                          |
| `ferric.cache.singleflight_active_locks`   | Gauge   | none                                                                                                        | Active in-flight upstream fetches coordinated by singleflight.               |
| `ferric.cache.persistence_errors`          | Counter | `ferric.cache.zone`                                                                                         | Persistence failures: a journal flush failure or a snapshot compaction failure. |
| `ferric.cache.persistence_dropped_records` | Counter | `ferric.cache.zone`                                                                                         | Journal records dropped because the zone write queue exceeded capacity. A new snapshot replaces the journal. |
| `ferric.cache.persistence_active`          | Gauge   | `ferric.cache.zone`                                                                                         | `0` after a journal flush failure. Not emitted while the zone is healthy.    |

`ferric.cache.zone` is `global` for the shared global zone, the zone name for named zones, and the hostname for per-host zones.

Persistence runs on a background task, so its metrics follow the writer schedule rather than per-request events. The structured logs below also show persistence health. `persist_interval` controls how often the journal is written and sets the trade-off between write amplification and data loss on a crash.

### Logs

- `DEBUG`: Ferric skips storing a response because the body exceeds `cache.max_response_size`.
- `DEBUG`: Ferric purges through `X-LiteSpeed-Purge`.
- `DEBUG`: Ferric purges through the `PURGE` method.
- `DEBUG`: Ferric removes the stored responses for the URL of a write request.
- `DEBUG`: Ferric performs an LSCache stale purge. Entries stay stored and serve stale until revalidated.
- `WARN`: outbound purge propagation to the control plane fails.

### Structured logs

| Event                                                              | Level | Attributes                                                                           |
| ------------------------------------------------------------------ | ----- | ------------------------------------------------------------------------------------ |
| Skipping store because the response body exceeded the maximum size | DEBUG | none                                                                                 |
| Cache purged via LSCache controls                                  | DEBUG | `cache.purged.count` (purged entries)                                                |
| Cache purged via the PURGE method                                  | DEBUG | `cache.purged.count` (purged entries)                                                |
| Cache invalidated by a write request                               | DEBUG | `cache.purged.count` (removed entries)                                               |
| LSCache stale purge                                                | DEBUG | none                                                                                 |
| Cache entries evicted                                              | DEBUG | `eviction.reason` (string), `eviction.count` (integer), `ferric.cache.zone` (string)  |
| Cache entries restored from disk at startup                       | DEBUG | `ferric.cache.zone` (string)                                                         |
| Truncated tail in persistence files, treated as a clean stop       | DEBUG | `ferric.cache.zone` (string)                                                         |
| Snapshot compaction completed                                      | DEBUG | `ferric.cache.zone` (string)                                                         |
| Could not read the persistence files on disk                       | WARN  | `ferric.cache.zone` (string)                                                         |
| Persistence files have another format, starting with an empty cache | WARN  | `ferric.cache.zone` (string)                                                         |
| Corrupted record in the persistence files, replay stopped          | WARN  | `ferric.cache.zone` (string)                                                         |
| Cache persistence journal flush failed                             | WARN  | `ferric.cache.zone` (string), `error` (string)                                       |
| Snapshot compaction failed                                         | WARN  | `ferric.cache.zone` (string)                                                         |
| Journal records dropped because the queue exceeded capacity        | WARN  | `ferric.cache.zone` (string), `cache.dropped.count` (integer)                        |

### Access log fields

| Field                                    | Type   | Description                                                                                                                  |
| ---------------------------------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------- |
| `ferric.cache.result`                    | string | Lookup outcome: `hit`, `miss`, `bypass`, `stale`, `revalidate`, `purge`, or `purge_rejected`.                                 |
| `ferric.cache.zone`                      | string | Cache zone that served the request.                                                                                          |
| `ferric.cache.key_fingerprint`           | string | Truncated cache key, up to 48 characters, without the query string. Helps diagnose misses. May include `q=<16 hex chars>`, and `h=<16 hex chars>` when the base key was truncated. Ends with the listener as `l=<port>`, the matched blocks as `c=<16 hex chars>`, the SHA-256 of the client certificate as `i=<16 hex chars>` if there is one, and `t=<origin>` for an absolute request target. |
| `ferric.cache.detail`                    | string | Why the response was not served from or stored in the cache. Present on `miss` and `bypass`.                                  |
| `ferric.cache.bypass_reason`             | string | Why the lookup was bypassed: `request-method`, `request-range`, `request-upgrade`, `request-only-if-cached`, `error-handling` or `ambiguous-host`. |
| `ferric.cache.coalesced`                 | bool   | Whether this request was a follower held behind a singleflight lock for the same key.                                        |
| `ferric.cache.coalesce_wait_duration_ms` | float  | Milliseconds the follower waited for the leader. `0` for leaders and requests that did not coalesce.                          |

### Trace spans

The cache stage sets these attributes on its `ferric.stage.cache` span.

| Attribute                            | Type   | Description                                                                          |
| ------------------------------------ | ------ | ------------------------------------------------------------------------------------ |
| `ferric.cache.result`                | string | Lookup result: `hit`, `miss`, `bypass`, `revalidate`, `stale`, or `purge`.            |
| `ferric.cache.zone`                  | string | Cache zone that served the request.                                                  |
| `ferric.cache.scope`                 | string | Cache scope (`public` or `private`), when available.                                 |
| `ferric.cache.detail`                | string | Extra detail about the cache decision, such as a bypass or skip reason.               |
| `ferric.cache.key.uri`               | string | Request URI path and query. Helps debug hit-rate loss from high-cardinality metadata. |
| `ferric.cache.key.method`            | string | HTTP method of the request.                                                          |
| `ferric.cache.key.evaluated_cookies` | string | Semicolon-separated cookie names used in the vary rule, when available.              |

## Best practices

`ferric doctor` reports these checks for directives on this page.

- `litespeed_override_cache_control`: LiteSpeed cache headers override standard HTTP cache policy. Enable only for applications that need LiteSpeed-compatible semantics.
- `ignore_request_cache_control`: Ferric ignores request cache control and uses the configured policy.
- `purge_method` without access control: cache purging without `purge_allowed_ips` or `basic_auth` in the same scope allows unauthenticated invalidation.
- `purge_allowed_ips` with a wildcard: allowing every source address for purges risks abuse. Restrict it to trusted operators or internal networks.
- `control_plane_url` without `shared_secret`: any source can trigger purges across all edge instances.
- `control_plane_url` over HTTP: the webhook exposes the shared secret and purge payloads. Use HTTPS in production.
- `persist_private`: private entries are written to disk. Enable it only when the directory is protected and your privacy policy requires it.
