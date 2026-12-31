---
title: "Configuration: HTTP host directives"
description: "Per-host directives for protocol behavior, TLS, HTTPS redirects, client IP resolution, and server metadata."
---

HTTP host blocks such as `example.com` and `http example.com:8080` accept the directives on this page.

> [!note]
> Ferric scopes these directives to individual hosts, not globally.
>
> The HTTP server engine (`http-server` module) handles connection management, request routing, and TLS termination. It supports HTTP/1, HTTP/2, and HTTP/3.

> [!info]
> For ACME settings, see [ACME automatic TLS](/docs/configuration/security/acme). For crypto and mTLS settings, see [Security and TLS](/docs/configuration/security/tls).

## Automatic TLS

A hostname without an explicit port (for example, `example.com`) starts two listeners:

- `default_http_port` (default: 80) serves plain HTTP.
- `default_https_port` (default: 443) serves HTTPS with automatic ACME TLS.

These listeners share their ports with host blocks that name the same port explicitly. For example, `example.com` and `*:80` are both served on port 80.

On the HTTPS listener, Ferric enables TLS through the ACME provider, which is Let's Encrypt by default. The provider gets and renews certificates at startup. An explicit `tls` directive overrides this behavior.

`localhost`, the names below it such as `app.localhost`, and loopback addresses such as `127.0.0.1` and `::1` use the local TLS provider instead of ACME. This gives HTTPS for development without public certificates.

To serve a host over plain HTTP only, turn TLS off:

```ferric
example.com {
    tls false
    root /var/www/html
}
```

Ferric then serves the host on `default_http_port` without a redirect to HTTPS, and doesn't open `default_https_port` for it. If other hosts have TLS on that port, the port stays TLS only.

If another block still gives the host TLS on `default_https_port`, the redirect stays, because `tls false` in the host block doesn't turn that TLS off. Such a block can be a wildcard like `*.example.com`, a `*` block, a block for the IP address, or one that names the port, like `*:443`. To serve the host over plain HTTP next to such a block, put both `tls false` and `https_redirect false` in the host block. Its content is then open to everyone, also when the other block has `client_auth`.

To use manual TLS instead:

```ferric
example.com {
    tls {
        provider manual
        cert /etc/ssl/cert.pem
        key /etc/ssl/key.pem
    }
    root /var/www/html
}
```

The alias form takes the certificate and key paths directly:

```ferric
example.com {
    tls /etc/ssl/cert.pem /etc/ssl/key.pem
    root /var/www/html
}
```

An explicit port (for example, `example.com:8080`) starts one listener on that port only. Ferric does not add ACME TLS, so configure TLS explicitly.

The `tls` directive of a block with an explicit port also covers host blocks without a port that share it, when they have no `tls` directive of their own and the block matches their name. For example, with `*:443 { tls ... }` and `example.com { ... }`, Ferric serves the certificate of `*:443` for `example.com` and doesn't request one with ACME. The same applies to a `*` block without a port whose `tls` has [`client_auth`](/docs/configuration/security/tls#which-client_auth-applies-to-a-host).

## HTTPS redirect

`https_redirect <bool>` enables or disables the automatic HTTP to HTTPS redirect. The redirect uses `308 Permanent Redirect`, which preserves the method and body.

Default: `true` when TLS is enabled.

A named host does not inherit `https_redirect` from the wildcard `*` host. It still inherits the global value, and a `location` block inherits it from its own host.

```ferric
example.com {
    https_redirect false
}
```

### Behind a proxy that ends TLS

A proxy that ends TLS and connects to Ferric over plain HTTP sends `X-Forwarded-Proto: https`. Ferric then doesn't redirect, but only when the connecting peer is a [`trusted_proxy`](#client-ip-from-forwarded-headers) of `client_ip_from_header`:

```ferric
example.com {
    client_ip_from_header x-forwarded-for {
        trusted_proxy "10.0.0.0/8"
    }
    root /var/www/html
}
```

The connecting peer is the address of the TCP connection, or the one in the PROXY header with `protocol_proxy`. It doesn't depend on `X-Forwarded-For`, so the proxy doesn't need to send that header. If the header has several values, all of them must be `https`.

> [!warning]
> If browsers report too many redirects, the proxy isn't in `trusted_proxy`. Ferric then ignores `X-Forwarded-Proto` and redirects to HTTPS, the proxy sends the next request over plain HTTP again, and so on. Add the address of the proxy to `trusted_proxy`. If all requests come through a proxy that already redirects to HTTPS, you can set `https_redirect false` instead.

### Exceptions

> [!note]
> An explicit port such as `example.com:8080` has no separate HTTPS listener, so no redirect happens, whatever port a PROXY header names. This applies to that host only: with `example.com` and `other.example:80`, Ferric still redirects `example.com`. A host with both a block without a port and one with `:80` is redirected, unless the `:80` block has a `tls` directive.
>
> A host with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls), in its own `tls` directive or in the block that supplies its TLS, is never served over plain HTTP. When it isn't redirected, for example because of `https_redirect false`, Ferric answers `421 Misdirected Request`.
>
> The redirect target is `default_https_port` (default: `443`). Ferric omits port `443` from the URL.

## Client IP from forwarded headers

`client_ip_from_header <header: string> { ... }` sets the header that carries the client IP. Values: `x-forwarded-for` and `forwarded`. The directive is per host and disabled by default.

A named host does not inherit `client_ip_from_header` from the wildcard `*` host. It still inherits the global value.

Ferric finds the client IP before it evaluates `if` and `if_not` blocks, because their conditions can use `remote.ip`. The directive is a configuration error in `if`, `if_not` and `handle_error` blocks.

| Nested directive | Arguments                 | Description                                                                            | Default |
| ---------------- | ------------------------- | -------------------------------------------------------------------------------------- | ------- |
| `trusted_proxy`  | `<ip-or-cidr: string>...` | Reverse-proxy IPs or CIDR ranges that you trust to supply forwarded client IP headers and `X-Forwarded-Proto`. A value can use environment variables, such as `{{env.PROXY_IP}}`, but no other variables. | none    |

```ferric
{
    client_ip_from_header x-forwarded-for {
        trusted_proxy "10.0.0.0/8"
        trusted_proxy "192.168.0.0/16"
    }
}

example.com {
    root /var/www/html
}
```

### How the client IP is chosen

Each proxy adds the address of its own peer to the end of the header, and a client can send any addresses of its own before that. Ferric therefore reads the header from the right, and only when the connecting peer matches a `trusted_proxy` entry:

1. The client IP is the first address from the right that is not a trusted proxy.
2. If every address is a trusted proxy, it is the leftmost one.
3. At an entry that is not an IP address, such as `unknown`, Ferric stops. The client IP is then the last trusted proxy it passed, or the connecting peer.

For example, with `trusted_proxy "10.0.0.0/8"`, a connection from `10.0.0.1` with `X-Forwarded-For: 198.51.100.7, 203.0.113.5, 10.0.0.2` has the client IP `203.0.113.5`. Ferric ignores `198.51.100.7`, because `203.0.113.5` is not trusted and can have sent anything.

Several header lines count as one list. Ferric skips empty elements and accepts addresses with a port, such as `203.0.113.5:4711` and `[2001:db8::1]:4711`. An IPv4-mapped IPv6 address such as `::ffff:10.0.0.1` counts as the IPv4 address.

With `forwarded` (RFC 7239), Ferric reads the `for` parameter of each element in the same way. Quoted and unquoted values are supported. An element without `for`, with an obfuscated name such as `for=_hidden`, or with invalid syntax is not an IP address.

> [!important]
> List every proxy between the client and Ferric in `trusted_proxy`, not only the one that connects to Ferric. Otherwise the client IP is that of the first proxy missing from the list, and all clients behind that proxy share its rate limits and bans.

> [!warning]
> List only reverse proxies and load balancers that you control. With an empty `trusted_proxy` list, or when the connecting peer isn't listed, Ferric ignores the header. Clients of a `unix` listener have no IP address, so Ferric ignores the header there too.
>
> The list also decides who may send [`X-Forwarded-Proto`](#behind-a-proxy-that-ends-tls).

## HTTP protocol settings

The `http` block holds these directives. A host block or the global block can have only one, so put all settings in it. Ferric reads them at different points in request handling, so their scope differs:

| Read when                   | Directives                                                                              | Scope                                                                                                                      |
| --------------------------- | --------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| While accepting a connection | `protocol_proxy`                                                                        | Global, or a host block without a hostname                                                                                 |
| When the connection starts  | `protocols`, `timeout`, `h1_enable_early_hints`, `h2_*`, `h3_*`                          | Global, with a per-host override                                                                                           |
| Before routing a request    | `url_sanitize`, `url_reject_backslash`, `trace`, `trace_sampling`                        | Global only for `url_sanitize` and `url_reject_backslash`. Global with a per-host override for `trace` and `trace_sampling` |
| After routing a request     | `options_allowed_methods`                                                               | Global, with a per-host override                                                                                           |

A per-host override applies to requests whose host matches the host block. A host block without the directive inherits it from the global `http` block. Ferric reads global-only directives from the top-level `http` block only. Placing `url_sanitize` or `url_reject_backslash` in a host block has no effect.

Only `options_allowed_methods` works in a `location`, `if`, `if_not` or `handle_error` block, because Ferric reads the others before it knows which of these blocks apply. Ferric refuses the others there.

### `protocols`

`protocols <protocols: string>...` sets the enabled HTTP protocols:

- `h1`: HTTP/1.1
- `h2`: HTTP/2
- `h2c`: HTTP/2 over cleartext with prior knowledge
- `h3`: HTTP/3

Default: `protocols h1 h2 h3`.

At least one protocol must stay enabled.

### `timeout`

`timeout <duration>` sets the pipeline execution timeout. It accepts a duration string (`30m`, `1h`, `90s`), a number of seconds, or `false` to disable. Other values are configuration errors.

Default: `timeout "5m"`.

When the time is over, the status of the response says what Ferric waited for:

- `408 Request Timeout`: the rest of the request body from the client.
- `504 Gateway Timeout`: a backend: one of the [reverse proxy](/docs/configuration/proxy/reverse-proxy), a CGI, FastCGI or SCGI program, a target of the [forward proxy](/docs/configuration/proxy/forward-proxy), or the server that `auth_to` asks. It may still handle the request.
- `503 Service Unavailable`: anything else.

This timeout doesn't cover the time before a request. A client has 15 seconds in total to send the PROXY header, if enabled, and to finish the TLS handshake, or the QUIC handshake of HTTP/3. After that, Ferric closes the connection. On a listener where a host has [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls), the limit is 60 seconds, so that a user can choose a certificate or enter a PIN. These limits can't be changed.

Over HTTP/1, Ferric also ends a connection if the client stops in the middle of a request body for 60 seconds, or takes nothing of a response for 5 minutes. Slow transfers that keep moving are not affected, nor is a client that waits for a response. When Ferric ends a connection while the client is still sending, it reads and drops what arrives for at most 10 seconds, so that the client gets the response. If a backend answers before it has the whole request body, the rest has 10 seconds after the response. These limits can't be changed either. On Linux, it also waits up to 10 seconds until the client has received the whole response.

If an HTTP/1 client leaves while it waits for a response, Ferric ends the request. A reset connection ends it at once. If the client only closes its sending side, it may still wait, so Ferric ends the request after 10 seconds unless the response has begun by then.

Over HTTP/2 and HTTP/3, Ferric cancels a response if the client doesn't make room for more of it for 5 minutes. Other requests on the connection go on. This limit doesn't apply to WebSockets and other tunnels, nor while Ferric has nothing to send, for example between the events of an event stream. It can't be changed.

### `options_allowed_methods`

`options_allowed_methods <methods: string>` sets the methods advertised in the `Allow` header for `OPTIONS *` requests. Ferric sends them as a comma-separated list. The directive applies to server-wide `OPTIONS *` only, not to `OPTIONS /path`.

The value supports [interpolated strings](/docs/configuration/fundamentals/conditionals). Because Ferric sends it as the `Allow` response header, it must not contain control bytes or line breaks. `ferric validate` reports an unusable configured value. If an interpolated value resolves to something that cannot be sent as a header, Ferric falls back to the default list.

Default: `options_allowed_methods "GET, HEAD, POST, OPTIONS"`.

The default excludes `PUT`, `DELETE`, `PATCH`, `CONNECT`, and `TRACE`, which reduces the attack surface that security scanners report. Customize the list to match the server.

### `h1_enable_early_hints`

`h1_enable_early_hints <bool>` enables the 103 Early Hints of the `early_hints` block for HTTP/1.1.

Default: `false`.

The `early_hints` block sets the links. See [Response control](/docs/configuration/routing/response).

### HTTP/2 and HTTP/3 tuning

| Directive                      | Argument          | Default | Notes                                                                                       |
| ------------------------------ | ----------------- | ------- | ------------------------------------------------------------------------------------------- |
| `h2_initial_window_size`       | `<size: integer>` | `262144`| Request body data that a client may send ahead per stream. Range: `0` to `2147483647`.      |
| `h2_max_frame_size`            | `<size: integer>` | unset   | Maximum frame size. Range: `16384` to `16777215`.                                           |
| `h2_max_concurrent_streams`    | `<count: integer>`| unset   | Maximum concurrent streams.                                                                 |
| `h2_max_header_list_size`      | `<size: integer>` | `16384` | Maximum header list size. A high value enables HPACK memory exhaustion attacks.             |
| `h2_enable_connect_protocol`   | `[bool]`          | `false` | Extended CONNECT (RFC 8441), which clients need for WebSocket over HTTP/2.                  |
| `h3_qpack_max_table_capacity`  | `<size: integer>` | `0`     | Maximum QPACK table capacity in bytes, for each connection. Range: `0` to `1073741823`.     |
| `h3_qpack_blocked_streams`     | `<count: integer>`| `0`     | Number of blocked streams.                                                                  |
| `h3_max_field_section_size`    | `<size: integer>` | `65536` | Maximum field section size in bytes. A high value enables QPACK memory exhaustion attacks.  |
| `h3_enable_connect_protocol`   | `[bool]`          | `false` | Extended CONNECT (RFC 9220), which clients need for WebSocket over HTTP/3.                  |
| `h3_webtransport`              | `[bool]`          | `false` | WebTransport, which includes extended CONNECT over HTTP/3.                                  |

Both `_enable_connect_protocol` directives are only for upgrades such as WebSocket, which the [reverse proxy](/docs/configuration/proxy/reverse-proxy) passes on. A plain `CONNECT` to the [forward proxy](/docs/configuration/proxy/forward-proxy) works without them. Without `h3_enable_connect_protocol`, a WebSocket request over HTTP/3 is malformed, and Ferric resets its stream with `H3_MESSAGE_ERROR`.

With `h3_webtransport`, the reverse proxy passes [WebTransport sessions](/docs/configuration/proxy/reverse-proxy#webtransport) on to backends with `http3_only`.

A tunnel over HTTP/3 ends with its QUIC connection, which closes after 30 seconds without a packet. The client has to keep the connection alive (RFC 9114 section 5.1), or the application has to send something more often, such as WebSocket pings.

`h2_max_header_list_size` counts the name and the value of each header, plus 32 bytes per header, as RFC 9113 defines it. Ferric announces the limit to the client. Ferric answers a request with a larger list, or with more than 1,000 headers, with `431 Request Header Fields Too Large`. If the trailers of a request exceed the limit, its stream is reset. Other requests on the connection go on, unless the compressed headers are more than 256 KiB larger than the limit: then Ferric closes the connection.

`h3_max_field_section_size` counts the same way, and Ferric answers with `431` too. Over HTTP/3, a request can have up to 8,192 headers, and other requests on the connection always go on.

Ferric closes an HTTP/2 connection that has had no open request for 60 seconds, and one whose client takes none of the data that Ferric has to send for 60 seconds. A client has 30 seconds to complete the headers of a request once it has started to send them. Requests that take longer, such as uploads, event streams and WebSockets, keep their connection open. These limits can't be changed.

When a client cancels an HTTP/2 request, Ferric stops working on it. The request has the status `499` in the [access log](/docs/configuration/observability/logging#cancelled-requests) and the metrics. The error log has a line for the cancelled stream, unless a connection has many: it logs 20 at once, then one a second, with the number of those left out.

`h2_initial_window_size` limits how much of a request body waits in memory while the backend or handler is not ready for more. The client gets room for more as the data is read, so the value does not limit the size of uploads. A higher value can make uploads faster over connections with a high latency. All requests of a connection share a window of four times this value, and at least 4 MiB, which is also the most memory that their bodies wait in. Uploads that nobody reads use up this window. Once they fill it, other uploads on the connection wait, but requests without a body go on. With `0`, clients can't send HTTP/2 request bodies at all.

Ferric takes only a part of a response ahead of an HTTP/2 client that doesn't read it: about 256 KiB for each request, and 4 MiB for all requests of the connection together. Above 4 MiB, each request can still have one piece of its response in memory, usually up to 64 KiB, so responses that nobody reads don't stop the others. A response from a backend takes more, because the [reverse proxy](/docs/configuration/proxy/reverse-proxy#connection-pooling) also reads ahead: up to 512 KiB for each request to an HTTP/2 backend. These limits don't change how fast a client gets data, and can't be changed.

Over HTTP/3, at most 256 KiB of each response wait to be sent, and a connection keeps up to 24 MiB of data that the client has not confirmed yet. These limits can't be changed either.

Ferric also closes an HTTP/2 or HTTP/3 connection on which a client cancels too many requests before their responses start: more than 1,000 at once, or more than 33 a second for long. Requests that break the protocol count too. Cancelled downloads don't count, because their responses have started. A browser doesn't reach this limit, but a proxy or CDN in front of Ferric can, if it sends the requests of many users over one connection and passes on their cancellations. The other requests on the connection then fail as well, and the error log has `EnhanceYourCalm` for HTTP/2 or `ExcessiveLoad` for HTTP/3. If this happens, let the proxy spread its requests over more connections, or use HTTP/1.1 to Ferric. The limit can't be changed.

Ferric closes an HTTP/2 or HTTP/3 connection on which a client sends many frames that have no effect or next to none, such as unknown frames, `PRIORITY`, `PRIORITY_UPDATE`, empty `DATA`, or `RST_STREAM` for requests that have ended. Clients can send them with each request and response. The limit is meant for floods and can't be changed.

`h2_max_frame_size` limits the frames that a client may send. Ferric closes a connection that sends a larger one.

Enabling HTTP/3 also starts a QUIC listener on the same port. While it runs, Ferric adds an `Alt-Svc` header to the responses of the hosts that have `h3` in their `protocols`, so that clients discover HTTP/3. Hosts with an [optional client certificate](/docs/configuration/security/tls#client-certificate-authentication-mtls) don't get it.

A [reload](/docs/configuration/fundamentals/syntax#hot-reload) can turn HTTP/3 on or off for a port that is in use, for example when you change `protocols` or add `tls`. After HTTP/3 is turned off, Ferric refuses new HTTP/3 connections at once. It frees the UDP port when the requests in progress over HTTP/3 have ended.

Over HTTP/3, a client can have 100 requests open on one connection. At most 512 KiB of each request wait in memory until Ferric reads them, so one connection can take about 50 MiB if nobody reads its uploads, for example while they wait for a busy backend. The [`timeout`](#timeout) ends such requests and frees their memory, so don't disable it. A WebSocket or another tunnel is one of the 100 requests too, but `timeout` doesn't end it. The `tunnel_timeout` of the proxy does if nothing gets through. Ferric doesn't limit how many connections a client opens, and each can take this much. Uploads that wait don't stop other requests. A single upload gets at most 512 KiB through in each round trip: about 40 Mbit/s with a latency of 100 ms, and 200 Mbit/s with 20 ms. These limits can't be changed. For faster uploads over long distances, use HTTP/2 with a higher `h2_initial_window_size`.

#### Request priorities

Over HTTP/2 and HTTP/3, Ferric sends the responses of a connection in the order that the client asks for (RFC 9218). Browsers ask for style sheets before images, for example. A priority has two parts:

- The urgency `u`, from `0`, which goes first, to `7`. The default is `3`.
- `i` for a response that the client can use in parts. Such responses share the connection with others of the same urgency. Others go one after the other, in the order of their requests.

The client sends the priority in the `Priority` header of the request, and can change it with a `PRIORITY_UPDATE` frame. The `Priority` header of the response, from a backend or from the [`header`](/docs/configuration/content/headers) directive, overrides the parts that it names. This example lets the main image of a page go before the other images:

```ferric
example.com {
    location /images/hero.avif {
        header Priority "u=1"
    }
}
```

There are three exceptions to the order:

- Every eighth frame goes to the response that has waited the longest, so that none of them stands still.
- Ferric ignores the `Priority` header of requests with a `Forwarded`, `X-Forwarded-For` or `Via` header, which then share the connection evenly. They come from a proxy, and may belong to different users. A `PRIORITY_UPDATE` frame of the proxy and the `Priority` header of the response still count.
- As long as a client has sent no priority on a connection, its requests share the connection evenly. RFC 9218 recommends one after the other, but such a client probably doesn't expect that.

Ferric ignores the older priorities of RFC 7540, and tells HTTP/2 clients so. Priorities have no effect over HTTP/1.1. They only change the order of the data that Ferric has ready, not that of the requests to a backend.

### `url_sanitize`

`url_sanitize [bool]` enables URL path sanitization based on URL canonicalization. Ferric removes or normalizes path traversal attempts (`../`, `..\`), null bytes, and invalid percent-encodings.

Default: `true`.

Ferric applies sanitization early in request processing, before configuration resolution. The directive applies to global scope only.

Ferric treats an encoded slash (`%2F`) as a path separator when it matches `location` blocks and forwards it as written. It resolves dot segments, also when their dots are encoded (`%2e%2e`), before it matches and forwards the path.

With or without `url_sanitize`, Ferric responds with `400 Bad Request` when a `.` or `..` stands next to an encoded slash, an encoded backslash or a backslash, for example `/public/..%2Fadmin`. A backend that decodes such a path would open `/admin`, although the path matches the configuration of `/public`.

> [!note]
> Disabling sanitization can improve RFC 3986 compliance for URLs with valid but unusual encodings. The file resolution stage still canonicalizes paths and rejects requests that escape the configured webroot.
>
> Ferric still resolves the dot segments of a path when a `location` with a path matches, because it has to strip the matched prefix.

> [!warning]
> With `url_sanitize` disabled, Ferric does not protect backend services from path traversal attacks in a reverse proxy setup.
>
> `location` blocks, `status` rules and conditions on `request.uri.path` still use the path with its dot segments resolved, so `/x/../admin` counts as `/admin` there. `request.uri` and `rewrite` rules see the path as the client sent it.

### `url_reject_backslash`

`url_reject_backslash [bool]` rejects URLs that contain backslashes. Ferric responds with `400 Bad Request` for a literal `\` or a percent-encoded backslash (`%5C` or `%5c`) in the path. This prevents path interpretation problems on Windows backends.

Default: `true`.

Ferric applies the check early in request processing, before configuration resolution and URL sanitization. The directive applies to global scope only.

> [!warning]
> Disable `url_reject_backslash` only when a Windows backend legitimately uses backslashes in URLs. The change can expose backends to path interpretation vulnerabilities.

### Host of a request

In HTTP/2 and HTTP/3, `:authority` names the host of a request. In HTTP/1.1, it is the host in the request URL when the client sends an absolute one (`GET http://example.com/ HTTP/1.1`), and the `Host` header otherwise. Ferric uses this one name to choose the host block and its TLS and `client_auth` settings, for `request.host`, and as the `Host` header that backends get. A different `Host` header next to it is replaced, except over HTTP/3, where such a request is malformed (see [Invalid hosts](#invalid-hosts)).

### Invalid hosts

Ferric responds with `400 Bad Request` when the host of a request is not a host name or an IP address with an optional port. This applies to the `Host` header, `:authority` in HTTP/2 and HTTP/3, and an absolute request URL. Examples are `example.com/admin`, `user@example.com`, and an IPv6 address without brackets. An empty `Host` header is accepted. No directive changes this check.

Over HTTP/3, Ferric resets the stream with `H3_MESSAGE_ERROR` instead, without a response, when:

- `:authority` and `Host` are both missing, are empty, or name different hosts
- the host contains user information, such as `user@example.com`
- `:path` does not start with `/`, except `*` in an `OPTIONS` request, or contains `#`
- a `CONNECT` request names no port

### `protocol_proxy`

`protocol_proxy [bool]` enables PROXY protocol v1 and v2 parsing for incoming TCP connections. Ferric reads the PROXY header from HAProxy or a similar load balancer before it processes the HTTP request. The client and server addresses in the header replace the socket addresses for the life of the connection.

Default: `false`.

Ferric reads the directive from the global `http` block or from a host block without a hostname, because it parses the header before it reads the request. A named host block cannot enable it.

> [!note]
> Ferric supports PROXY protocol v1 (text) and v2 (binary). A parse failure rejects the connection and logs an error.
>
> Each listener has its own setting. To enable the PROXY protocol on the HTTP and HTTPS listeners, set it in the global `http` block, or in both `*:80` and `*:443`.

### Trace context and sampling

The `http` block also accepts `trace { generate, trust_request }` and `trace_sampling`. Ferric reads both before it routes the request. A host block can set them for one host, and the global block sets the defaults.

```ferric
{
    http {
        trace {
            trust_request
        }
        trace_sampling parentbased_traceidratio {
            ratio 0.1
        }
    }
}

noisy.example.com {
    root /var/www/noisy
    http {
        trace_sampling always_off
    }
}
```

> [!info]
> For the trace ID response header, see [`trace_id_header`](/docs/configuration/observability/tracing#trace_id_header). For all trace directives, see [Tracing](/docs/configuration/observability/tracing).

### Example

```ferric
{
    http {
        protocols h1 h2 h3
        options_allowed_methods "GET, HEAD, POST, PUT, DELETE, OPTIONS"
        timeout "30m"
        h1_enable_early_hints false
    }
}

api.example.com {
    root /var/www/api
    http {
        protocols h2 h3
        timeout "10s"
    }
}

static.example.com {
    root /var/www/static
    http {
        options_allowed_methods "GET, HEAD, OPTIONS"
    }
}
```

## TLS provider

`provider <name: string>` sets the TLS provider. It is required when TLS is enabled through the block form.

| Value    | Module      |
| -------- | ----------- |
| `manual` | `tls-manual`|
| `acme`   | `tls-acme`  |

Default: none.

> [!info]
> For crypto settings (`cipher_suite`, `ecdh_curve`, `client_auth`, `client_auth_ca`), see [Security and TLS](/docs/configuration/security/tls).
>
> For OCSP stapling, see [OCSP stapling](/docs/configuration/security/ocsp). For session ticket keys, see [TLS session ticket keys](/docs/configuration/security/session-tickets).

## `admin_email`

`admin_email <email: string>` sets the server administrator address. Ferric includes it in built-in error responses. The value supports interpolation.

Default: none.

## Metrics

The HTTP server emits these OpenTelemetry-style metrics through the observability event system:

| Metric                             | Type          | Attributes                                                                                                                          | Description                             |
| ---------------------------------- | ------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `http.server.active_requests`      | UpDownCounter | `http.request.method`, `url.scheme`, `network.protocol.name`, `network.protocol.version`                                            | Number of active HTTP requests          |
| `http.server.request.duration`     | Histogram     | `http.request.method`, `url.scheme`, `network.protocol.name`, `network.protocol.version`, `http.response.status_code`, `error.type` | How long HTTP requests take, in seconds |
| `ferric.http.server.request_count` | Counter       | `http.request.method`, `url.scheme`, `network.protocol.name`, `network.protocol.version`, `http.response.status_code`, `error.type` | Total number of HTTP requests completed |

Every metric carries `http.request.method`, `url.scheme`, `network.protocol.name`, and `network.protocol.version`. `http.server.request.duration` and `ferric.http.server.request_count` also carry `http.response.status_code` and `error.type` for 4xx and 5xx responses.

## Best practices

`ferric doctor` reports these checks for directives on this page.

### Client IP resolution

- `trusted_proxy 0.0.0.0/0` or `::/0`: trusting every source allows spoofing. Restrict `trusted_proxy` to the reverse proxy addresses.
- `client_ip_from_header` without `trusted_proxy`: without trusted ranges, Ferric ignores forwarded headers, including `X-Forwarded-Proto`. Behind a proxy that ends TLS, this causes a redirect loop. Add `trusted_proxy` entries for the reverse proxies.

### URL processing

- `url_sanitize false`: disabling path traversal normalization can expose backend path interpretation issues. Keep sanitization enabled unless a backend requires raw paths.
- `url_reject_backslash false`: allowing backslashes in request paths can confuse backend routing. Keep rejection enabled unless required.

### Timeouts

- `timeout false`: without a pipeline timeout, slow requests can exhaust server resources. Set a bounded value.

### HTTP methods

- `options_allowed_methods` with `TRACE` or `CONNECT`: advertising these methods can expose attack surface. Remove them unless the server supports them.

### TLS deployment

- HTTP-only host without TLS: for a hostname that no listener serves over TLS, `ferric doctor` emits a reminder that an upstream proxy or load balancer should terminate TLS. `localhost` names, hosts with `tls false` and Unix sockets are left out. The reminder is informational. HTTP-only is legitimate behind CDNs, load balancers, and Kubernetes ingress controllers that terminate TLS. If the host has TLS as well, see [Behind a proxy that ends TLS](#behind-a-proxy-that-ends-tls).

## Observability

### Trace spans

The HTTP server sets these attributes on per-stage spans:

| Span name                            | Attributes                                             | Description                  |
| ------------------------------------ | ------------------------------------------------------ | ---------------------------- |
| `ferric.stage.client_ip_from_header` | `ferric.client_ip.source`, `ferric.client_ip.original` | Client IP resolution stage   |
| `ferric.stage.https_redirect`        | `ferric.redirect.target`                               | HTTP to HTTPS redirect stage |
