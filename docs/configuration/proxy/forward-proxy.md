---
title: "Configuration: forward proxy"
description: "Forward proxy, CONNECT tunneling, and IP and domain access control directives."
---

Ferric can act as an HTTP forward proxy. Clients send requests to Ferric, and Ferric connects to the external destination. Ferric supports HTTP CONNECT tunneling for HTTPS and WebSocket traffic, and HTTP/1.x absolute URI forwarding. CONNECT works over HTTP/1.1, HTTP/2 and HTTP/3.

## `forward_proxy`

`forward_proxy` configures the forward proxy for a host. A second `forward_proxy` in the same block is a configuration error, unless it is `forward_proxy false`, which turns the forward proxy off.

> [!note]
> Host isolation: a named host does not inherit `forward_proxy` from the wildcard `*` host. It inherits from global defaults. A `location` block inherits it from its own host.

```ferric
proxy.example.com {
    forward_proxy {
        allow_domains "example.com" "*.example.com"
        allow_ports 80 443
        deny_ips "127.0.0.0/8" "169.254.169.254/32"

        connect_method
        http_version "1.1"
        tunnel_timeout "1h"
    }
}
```

| Nested directive | Arguments        | Description                                                                                | Default                                                    |
| ---------------- | ---------------- | ------------------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| `allow_domains`  | `<string>...`    | Allowed destination domains, without a port: a name, `*.` and a name for every domain below it, or `*` for all. An empty list denies all domains. | none (deny all) |
| `allow_ports`    | `<int>...`       | Allowed destination ports.                                                                 | `80`, `443`                                                |
| `deny_ips`       | `<CIDR>...`      | Denied destination IP ranges, checked after DNS resolution.                                | Addresses that are not public (below) |
| `connect_method` | `<bool>` or bare | Enable HTTP CONNECT tunneling. When disabled, Ferric rejects CONNECT requests with 403.    | `true`                                                     |
| `http_version`   | `1.0` or `1.1`   | HTTP version for upstream connections.                                                     | `1.1`                                                      |
| `tunnel_timeout` | `<duration>` or `false` | How long a CONNECT tunnel stays open without a byte in either direction. It has to be longer than zero. `false` turns this limit off. | `1h` |

### Default denied IP ranges

When `deny_ips` is absent, Ferric denies these ranges:

| Range                                               | Description                     |
| --------------------------------------------------- | ------------------------------- |
| `0.0.0.0/8`                                         | Current network                 |
| `::/128`                                            | IPv6 unspecified address        |
| `127.0.0.0/8`                                       | IPv4 loopback                   |
| `::1/128`                                           | IPv6 loopback                   |
| `10.0.0.0/8`                                        | RFC 1918 private network        |
| `172.16.0.0/12`                                     | RFC 1918 private network        |
| `192.168.0.0/16`                                    | RFC 1918 private network        |
| `169.254.0.0/16`, `fe80::/10`                       | Link-local                      |
| `fec0::/10`                                         | IPv6 site-local (deprecated)    |
| `100.64.0.0/10`                                     | Shared address space (RFC 6598) |
| `192.0.0.0/24`                                      | IETF protocol assignments       |
| `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` | Documentation ranges (RFC 5737) |
| `2001:db8::/32`                                     | IPv6 documentation range        |
| `198.18.0.0/15`                                     | Benchmarking (RFC 2544)         |
| `224.0.0.0/4`, `ff00::/8`                           | Multicast                       |
| `240.0.0.0/4`                                       | Reserved, and limited broadcast |
| `fc00::/7`                                          | IPv6 unique local addresses     |
| `64:ff9b:1::/48`                                    | Local-use NAT64 (RFC 8215)      |
| `100::/64`                                          | IPv6 discard prefix (RFC 6666)  |
| `169.254.169.254/32`                                | Cloud metadata endpoint         |
| `168.63.129.16/32`                                  | Azure platform services         |
| `192.88.99.0/24`                                    | 6to4 relays (deprecated)        |
| `2001::/23`                                         | IETF protocol assignments, including Teredo |
| `3fff::/20`                                         | IPv6 documentation range (RFC 9637) |
| `5f00::/16`                                         | Segment routing (RFC 9602)      |

The deny list, built-in or your own, also applies to the IPv4 address inside an IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address. For example, `64:ff9b::a00:1` is denied as `10.0.0.1`. An IPv6 range denies IPv4 addresses only if it lies inside `::ffff:0:0/96`, so `::/0` denies all of IPv6 and no IPv4 address.

### Security model

The forward proxy denies by default:

- Domains: if `allow_domains` is empty, Ferric denies every destination domain. Names match without regard to case or to a dot at the end. Write international names in their `xn--` form.
- Ports: Ferric permits only the ports in `allow_ports`, which defaults to 80 and 443.
- IPs: after DNS resolution, Ferric checks the final IP against the deny list.

DNS resolution happens at connect time. Ferric checks the resolved IP against the deny list to prevent DNS rebinding attacks.

## Request handling

### CONNECT tunneling

When a client sends an HTTP CONNECT request, Ferric:

1. Validates the destination against the domain, port, and IP ACLs.
2. Establishes a TCP connection to the target.
3. Returns `200 Connection Established` to the client.
4. Forwards raw TCP data in both directions between client and target.

The client has to name the port of the target. A `CONNECT` without a valid port, such as `CONNECT example.com`, gets `400`.

If the connection fails or the name of the target does not resolve, the client gets `502`. If the target does not answer within 10 seconds, it gets `504`. If the name of the target has several addresses, Ferric tries them one after the other within that time.

When the client or the target ends its side of the tunnel, Ferric passes that on, and the other side can still send. Ferric closes both connections once both sides have ended, or after `tunnel_timeout` without a byte in either direction. Once one side has ended, 60 seconds without a byte are enough, or `tunnel_timeout` if that is shorter. This limit also applies with `tunnel_timeout false`.

If one of the two connections breaks off, Ferric resets the other one, and if it closes a silent tunnel, it resets both, so that a transfer that was cut short does not look complete. The target is not reset if the client had ended its side before, because it then has a complete upload. An HTTP/2 client gets a stream reset with `CONNECT_ERROR`, and an HTTP/3 client one with `H3_CONNECT_ERROR`. For an HTTP/1.x client, Ferric closes the connection.

Only the forward proxy opens a tunnel for such a request. If another module answers it with a success, such as `status 200`, the client gets `501`, and Ferric logs a warning.

If an HTTP/1.x client gets any response other than the tunnel, such as `403` for a denied destination or `407` from `basic_auth`, Ferric sends `Connection: close` and closes the connection. What the client sent after the `CONNECT` is not processed, as RFC 9931 requires. To try again, for example with credentials, the client opens a new connection.

### HTTP forwarding

When a client sends an HTTP request with an absolute URI, Ferric:

1. Validates the destination against the ACLs.
2. Connects to the target host.
3. Rewrites the request URI to path-only form, and sets the `Host` header to the host and port of that URI. The client's own `Host` header is not used, because the ACLs check the URI. An `OPTIONS` request for a URI without a path, such as `http://example.com`, becomes `OPTIONS *`. This only applies to HTTP/1.x clients: Ferric answers an `OPTIONS` request for `*` over HTTP/2 or HTTP/3 itself.
4. Removes hop-by-hop headers, including every header that a `Connection` header names. Removes the credentials for the proxy (see [Authentication](#authentication)).
5. Adds itself to `Via`, after the proxies that are already in it, such as `Via: 1.1 ferric` (RFC 9110 section 7.6.3). The version is that of the message that Ferric received.
6. Forwards the request, with its content, over HTTP/1.1, or HTTP/1.0 with `http_version "1.0"`. HTTP/1.0 needs the length of the content, so a request that has content without a `Content-Length` then gets `411`.
7. Returns the upstream response to the client, without its hop-by-hop headers, and with Ferric in `Via`. `Upgrade` stays in a `426` response. Because Ferric does not forward an `Upgrade` of the client, a target that answers `101` gives `502`.

If the connection to the target fails, the client gets `503` or `502`, and `502` if the name of the target does not resolve. It gets `504` if the target does not accept the connection within 10 seconds, or does not respond within the [`timeout`](/docs/configuration/server/host) of the request.

The forward proxy has no directive that changes the headers of requests, so `Via` can't be removed from them. For responses, set [`header -Via`](/docs/configuration/content/headers).

An `OPTIONS` or `TRACE` request can say in `Max-Forwards` how many servers may forward it (RFC 9110 section 7.6.2). Ferric lowers the number by one. At `0` it does not ask the target and answers itself: `200` without content for `OPTIONS`, and `501` for `TRACE`.

Before the final response, Ferric passes interim responses of the target on to the client, such as `103 Early Hints`. HTTP/1.0 clients don't get them. Each request can have up to 32, and Ferric drops the others.

Ferric closes the connection of an HTTP/1.0 client after the response, also if the client asked for `Connection: keep-alive` (RFC 9112 section 9.3).

Ferric supports only the `http` scheme. It rejects `https` requests with 400.

### Authentication

With [`basic_auth`](/docs/configuration/security/basic-auth) on the same host, the client has to send its credentials for the proxy in `Proxy-Authorization`, as in `curl -x http://user:password@proxy.example.com http://example.com/`. Without valid credentials, it gets `407 Proxy Authentication Required` with a `Proxy-Authenticate` header. For a CONNECT request without `Proxy-Authorization`, `basic_auth` also accepts credentials in `Authorization`.

Ferric always removes `Proxy-Authorization` from a request that it forwards. `Authorization` is for the origin, and Ferric passes it on.

Requests with only a path, such as `GET /`, are not for the proxy. `basic_auth` reads `Authorization` for them and answers with `401`.

With `auth_to`, Ferric can't tell which header held the credentials and forwards `Authorization`. Have the authentication backend use `Proxy-Authorization` instead.

## Examples

### Allow specific destinations

```ferric
proxy.example.com {
    forward_proxy {
        allow_domains "example.com" "*.example.com" "api.service.internal"
        allow_ports 80 443
    }
}
```

### Disable CONNECT tunneling

```ferric
proxy.example.com {
    forward_proxy {
        allow_domains example.com
        allow_ports 80
        connect_method false
    }
}
```

> [!note]
> For HTTPS forwarding, clients must use CONNECT tunneling. Ferric does not support direct `https://` URLs in HTTP requests.

## Observability

### Metrics

| Metric                          | Type    | Attributes                                                                                                                                              | Description                                |
| ------------------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `ferric.forward_proxy.requests` | Counter | `ferric.forward_proxy.mode` (`"connect"` or `"request"`), `ferric.forward_proxy.result` (outcome), `http.response.status_code`, `error.type` (optional) | Forward proxy requests by mode and outcome |

Each request counts once. For a tunnel, that is when it opens. The results are:

- `proxied`: a response with a status below 400 from the target.
- `backend_error`: a response with a status of 400 or more from the target.
- `tunnel_established`: a `CONNECT` with `200`.
- `max_forwards`: an `OPTIONS` or `TRACE` request that Ferric answers itself, because its `Max-Forwards` is `0`.
- For a request that failed, the kind of the error, as in `error.type`: `acl_denied` (port or domain), `dns_denied_ip`, `dns_unresolved`, `dns_unavailable`, `connect_disabled`, `bad_request`, `length_required`, `unsupported_scheme`, `backend_connect_error`, `handshake_failed`, `send_request_failed` or `upgrade_failed`.

A tunnel that breaks after it opened is only in the logs.

### Logs

- `ERROR`: Ferric logs a CONNECT upgrade that produces no upgrade future. It also logs a failed backend TCP connection, a failed HTTP/1 handshake, or a failed request to the backend. The message includes the target address and error details.
- `WARN`: Ferric logs an ACL denial by port or domain, a disabled CONNECT method, a malformed request, or an unsupported scheme. It also logs a failure to set TCP_NODELAY, a DNS resolution failure, or a CONNECT tunnel error.
- `INFO`: Ferric logs a CONNECT tunnel that it closes because nothing came for too long.

### Structured logs

| Description (summary)                     | Level | Attributes                                                                                        |
| ----------------------------------------- | ----- | ------------------------------------------------------------------------------------------------- |
| Forward proxy config error                | ERROR | `error.message` (string): configuration error details                                             |
| Forward proxy CONNECT upgrade failed      | ERROR | `forward_proxy.target` (string): target address, `error.type` (string), `error.message` (string) |
| Forward proxy connection to target failed | ERROR | `forward_proxy.target` (string): target address, `error.type` (string), `error.message` (string) |
| Forward proxy CONNECT tunnel error        | WARN  | `forward_proxy.target` (string): target address, `error.type` (string), `error.message` (string) |
| Forward proxy: closed a silent tunnel     | INFO  | `forward_proxy.target` (string): target address                                                   |
| Forward proxy: upstream connect failed    | ERROR | `upstream.address` (string): target address, `error.type` (string), `error.message` (string)     |
| Forward proxy: HTTP/1 handshake failed    | ERROR | `upstream.address` (string): target address, `error.type` (string), `error.message` (string)     |
| Forward proxy: request to backend failed  | ERROR | `upstream.address` (string): target address, `error.type` (string), `error.message` (string)     |
| Forward proxy: port denied by ACL         | WARN  | `network.destination.port` (int): denied port, `error.type` (string)                             |
| Forward proxy: domain denied by ACL       | WARN  | `network.destination.name` (string): denied domain, `error.type` (string)                        |
| Forward proxy: DNS resolution failed      | WARN  | `dns.name` (string): hostname that failed resolution, `error.type` (string)                      |
| Forward proxy: DNS runtime unavailable    | WARN  | `dns.name` (string): hostname, `error.type` (string)                                             |
| Forward proxy: resolved IP denied         | WARN  | `dns.name` (string): hostname, `error.type` (string)                                             |
| Forward proxy: CONNECT disabled           | WARN  | `error.type` (string)                                                                             |
| Forward proxy: bad CONNECT request        | WARN  | `error.type` (string)                                                                             |
| Forward proxy: body without a length      | WARN  | `error.type` (string)                                                                             |
| Forward proxy: unsupported scheme         | WARN  | `url.scheme` (string): the unsupported scheme, `error.type` (string)                             |
| Forward proxy: missing host               | WARN  | `error.type` (string)                                                                             |

### Access log fields

The forward proxy module adds one field to the HTTP access log line:

| Field                | Type   | Description                                                   |
| -------------------- | ------ | ------------------------------------------------------------- |
| `ferric.fproxy.mode` | string | Forward proxy mode: `tunnel` (CONNECT) or `proxy` (standard). |

### Trace spans

The forward proxy stage sets these attributes on its `ferric.stage.forward_proxy` span:

| Attribute                   | Type   | Description                                            |
| --------------------------- | ------ | ------------------------------------------------------ |
| `ferric.fproxy.mode`        | string | Proxy mode: `tunnel` (CONNECT) or `proxy` (standard).  |
| `ferric.fproxy.upstream`    | string | The upstream host and port.                            |
| `http.response.status_code` | int    | HTTP status code returned to the client.               |
| `error.type`                | string | Error type on failure, for trace UI highlighting.      |

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

- `allow_domains "*"`: allowing any public domain defeats the purpose of a forward proxy. Restrict destinations to what your clients need.
- Custom `deny_ips` without loopback and metadata ranges: overriding the default deny list without `127.0.0.0/8`, `::1`, and `169.254.169.254/32` can expose internal services through the proxy.
