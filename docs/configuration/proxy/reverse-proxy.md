---
title: "Configuration: reverse proxying"
description: "Reverse proxy, load balancing, upstream backends, header manipulation, health checks, and observability."
---

`proxy` forwards requests to one or more upstream backends. The reverse proxy supports load balancing, connection pooling with keep-alive reuse, health checks, circuit breaking, retries, session affinity, and TLS upstream connections.

## `proxy`

`proxy` configures the reverse proxy. Use block form with nested directives, or shorthand form with upstreams as arguments. Default: none.

> [!note]
> Host isolation: a named host does not inherit `proxy` from the wildcard `*` host. It inherits from global defaults. A `location` block inherits it from its own host.

| Directive                  | Arguments          | Description                                                                                                                                                                                                                           | Default      |
| -------------------------- | ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------ |
| `proxy`                    | `<url>` or block   | Reverse proxy with one or more upstreams.                                                                                                                                                                                             | none         |
| `upstream`                 | `<url: string>`    | Backend URL. Starts with `http://` or `https://`, and can have a port and a path, but no user name, query or fragment. Nested directives: `limit`, `idle_timeout`, `unix`, `logical_dns`, `dns_servers`. A hostname resolves A/AAAA records through Hickory DNS by default, with one backend per resolved IP. | none         |
| `srv`                      | `<name: string>`   | Dynamic upstream resolved from DNS SRV records. Nested directives: `dns_servers`, `limit`, `idle_timeout`.                                                                                                                            | none         |
| `algorithm`                | `<algorithm>`      | Load balancing strategy: `random`, `round_robin`, `least_conn`, `two_random`, `p2c_ewma`. Supports nested directives under `p2c_ewma` to configure the EWMA parameters.                                                               | `two_random` |
| `circuit_breaker`          | `[bool: boolean]`  | Request-time circuit breaking per backend. Transport failures always count. Upstream `5xx` responses count with `record_5xx`. Slow responses count with `latency_threshold`. Nested directives are below.                             | `true`       |
| `retry_connection`         | `[bool: boolean]`  | Retry on a connection or HTTP request failure, if Ferric has not sent the request body yet and another backend is available.                                                                                                          | `true`       |
| `retry_budget`             | `[bool: boolean]`  | Token-bucket retry budget that limits retries to a share of steady-state traffic. Successful requests replenish the pool. When the budget runs out, Ferric refuses the retry and returns `503 Service Unavailable`.                   | `false`      |
| `max_retries_per_upstream` | `<count: integer>` | Retries of the same upstream on a transport or connection failure before failover through `retry_connection`. Only replayable requests are retried: idempotent methods with a buffered body that Ferric has not sent.                 | `1`          |
| `retry_interval`           | `<duration>`       | Delay between same-upstream retries, plus up to 25% jitter. Masks brief backend restarts such as Docker Compose recreates or Apache graceful reloads. `"0s"` retries immediately.                                                     | `"0.2s"`     |
| `metrics_resolved_ip`      | `[bool: boolean]`  | Include `ferric.proxy.backend_resolved_ip` in proxy metrics and access logs. `false` identifies backends by configured URL and optional Unix socket path, which keeps cardinality low. `true` gives each resolved IP its own label.   | `false`      |

Every backend-scoped proxy metric also carries `ferric.proxy.dns_status`: `resolved`, `logical_dns`, or `static`. The value set is fixed, so it does not raise cardinality like the resolved address does. Ferric reports it regardless of `metrics_resolved_ip`.

`max_retries_per_upstream` retries only requests it can replay. Each retry consumes a `retry_budget` token when the budget is enabled. Set it to `0` to disable same-upstream retries and fail over immediately.

An HTTP/2 backend that refuses a stream with `REFUSED_STREAM`, or an HTTP/3 backend that does it with `H3_REQUEST_REJECTED`, has done nothing with the request. Ferric can then send it again whatever its method, unless a part of its body was already sent. If the refused stream was on a pooled connection, the next attempt uses a new connection and does not count as a retry.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        upstream http://localhost:8081 {
            limit 100
            idle_timeout "30s"
        }

        algorithm two_random
    }
}
```

### Circuit breaker nested directives

`window`, `latency_threshold` and `flapping_window` have to be longer than zero. Use `circuit_breaker false` to turn the circuit breaker off, and `flapping_transitions 0` to turn only flapping detection off.

| Nested directive       | Arguments            | Description                                                                                                                                                                                                                                | Default  |
| ---------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------- |
| `max_fails`            | `<count: integer>`   | Transport failures, and `5xx` responses when `record_5xx` is enabled, within the rolling `window` needed to open the circuit.                                                                                                              | 5        |
| `window`               | `<duration: string>` | Rolling window for counting breaker failures.                                                                                                                                                                                              | `30s`    |
| `open_duration`        | `<duration: string>` | How long the circuit stays open before Ferric sends a half-open trial request.                                                                                                                                                             | `5s`     |
| `consecutive_passes`   | `<count: integer>`   | Successful half-open trial requests required to close the circuit.                                                                                                                                                                         | 1        |
| `record_5xx`           | `[bool: boolean]`    | Count upstream `5xx` responses toward tripping the circuit. Transport failures always count.                                                                                                                                               | `false`  |
| `latency_threshold`    | `<duration>`         | Response time threshold. Slower responses count as failures toward tripping the circuit, alongside transport failures and optional `5xx` responses. Use duration strings such as `"0.1s"` or `"0.5s"`.                                     | disabled |
| `flapping_transitions` | `<count: integer>`   | How often a circuit has to open or close within `flapping_window` until the upstream counts as flapping. An outage and the recovery after it are two, however long the outage is, because failed trials don't count. With the defaults, three outages within a minute are flapping. When flapping, Ferric emits one warning and no logs of the single transitions after it. An upstream stops flapping without a further transition, once these changes are older than the window. Ferric reports that with the next request to it. `0` disables flapping detection, and the highest value is `1000`.                                          | `5`      |
| `flapping_window`      | `<duration: string>` | Time window for `flapping_transitions`.                                                                                                                                                                         | `60s`    |
| `slow_start`           | `<duration: string>` | Slow-start window after a backend recovers from half-open to closed. During slow-start, the load balancer applies a decaying virtual connection penalty to prevent a thundering herd. The backend appears busier than it is. `0` disables. | `0`      |

Hosts that name the same backend share its connections, its circuit breaker and its health only if they also set the same `ca`, `no_verification`, `http2`, `http2_only`, `http3_only` and `proxy_header`, and the same directives inside `upstream` or `srv`. `http2` makes no difference together with `http2_only`. A wrong `ca` or a failing `active_check` of one host does not stop requests of a host with other settings. This state survives a reload for settings that stay the same, except the result of the active checks, which start again.

If the URL of a backend contains a request variable, clients decide how many backends there are. Ferric then forgets backends that no request used for a minute, once it knows more than 1024. It keeps those that have recent failures or active connections. It also keeps those with an open or half-open circuit, until no request has come for 10 minutes after the end of `open_duration`.

### Retry budget nested directives

| Nested directive | Arguments          | Description                                                                                                                             | Default     |
| ---------------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `max_retry_rate` | `<rate: float>`    | Maximum retry rate as a share of total requests, from 0.0 to 1.0. When exceeded, Ferric refuses retries with `503 Service Unavailable`. | `0.1` (10%) |
| `max_tokens`     | `<count: integer>` | Maximum tokens in the bucket (burst capacity). Controls how many retries can happen in a short burst before the rate limit applies.     | `10`        |
| `refill_rate`    | `<rate: float>`    | Tokens added per second. Higher values let retries recover faster after sustained traffic.                                              | `2.0`       |

```ferric
example.com {
    proxy {
        upstream http://localhost:3000
        upstream http://localhost:3001

        algorithm round_robin
        retry_connection
        retry_budget {
            max_retry_rate 0.1
            max_tokens 10
            refill_rate 2.0
        }
    }
}
```

### SSRF risk with interpolated upstream URLs

The upstream URL supports [interpolation syntax](/docs/configuration/fundamentals/conditionals#built-in-variables) for dynamic values. Do not use user-controlled request headers in upstream URLs, such as `request.header.host`, `request.header.x_forwarded_host`, or `request.header.x_forwarded_proto`. An attacker can craft requests that redirect the proxy to internal services.

```ferric
example.com {
    # DANGEROUS: attacker can set X-Forwarded-Host to 169.254.169.254 or any internal host
    proxy "http://{{request.header.x_forwarded_host}}:8080"
}
```

`request.host` is the host that the request names. It is safe only in a block for one name, because Ferric then uses the block only for requests to that name:

```ferric
example.com {
    # Safe: request.host is always example.com here
    proxy "http://{{request.host}}:8080"
}

* {
    # DANGEROUS: the client can name any host
    proxy "http://{{request.host}}:8080"
}
```

In a block such as `*.example.com`, the client can name every host in that domain. In a block for an IP address, it can name any host.

The same applies to `srv` names. `ferric doctor` reports upstreams whose server the client can choose.

Ferric preserves the incoming `Host` header by default. To set it explicitly, for example after other header rules, use the raw header variable:

```ferric
example.com {
    proxy http://localhost:8080 {
        request_header Host "{{request.header.host}}"
    }
}
```

`request.header.host` is the raw client header. It is unsafe in upstream URLs (SSRF), but correct when a shared-hosting backend distinguishes domains by `Host`. `request.host` is the same name in lowercase and without the port.

### Apache and Host-based virtual hosts

Multiple domains can share one Apache backend IP, with Apache selecting the vhost by `Host`:

- Keep the wire `Host` header intact (default).
- Isolate circuit breakers per domain. Use a separate `proxy {}` block or a distinct `upstream` URL per vhost. The breaker belongs to the upstream URL or IP and its settings, not to `Host`, so one bare `http://192.0.2.10/` shared by several domains with the same settings trips as one breaker.
- Set `idle_timeout` at or below Apache `KeepAliveTimeout`, often `5s`.
- Point `active_check.uri` at a real per-vhost path. The default probe can hit the Apache default vhost instead of your domain.
- For `https` backends, TLS SNI uses the upstream URL host, not the client `Host`. Use per-vhost upstream hostnames when Apache uses SNI-based vhosts.
- Tolerate graceful reloads. Apache closes idle keepalives. A request that Ferric had not sent by then goes out on a new connection. One that was already on its way can return `502`, unless its method is idempotent and Ferric can retry it.
- To tell a stale-pool `502` from a real outage, check `ferric.proxy.connection_reused=true` with `retry_count>0` and `ferric.proxy.circuit.state` in metrics or logs.

```ferric
example.com {
    proxy {
        upstream http://192.0.2.10:80 {
            idle_timeout "5s"
            connection_timeout "2s"
            active_check {
                uri "/health"
                expect_status "200"
                interval "10s"
            }
        }
        max_retries_per_upstream 1
        retry_interval "0.2s"
        circuit_breaker {
            max_fails 5
            window "30s"
            open_duration "5s"
        }
    }
}
```

## Upstream settings

### `upstream`

`upstream` defines a static backend server.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080 {
            limit 100
            idle_timeout "30s"
            unix /var/run/backend.sock
        }
    }
}
```

| Nested directive     | Arguments           | Description                                                                                                                                                 | Default   |
| -------------------- | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| `limit`              | `<number>`          | Maximum concurrent connections to this upstream, for all worker threads together. At least 1.                                                                                                            | unlimited |
| `idle_timeout`       | `<duration>`        | Keep-alive idle timeout. Ferric evicts connections idle longer than this from the pool.                                                                     | `60s`     |
| `connection_timeout` | `<duration\|false>` | Maximum time to connect, and before that to wait for a free connection if a limit is reached. Has to be longer than zero. Set to `false` to disable.                                                                                       | `2s`      |
| `unix`               | `<path>`            | Connect through a Unix domain socket instead of TCP. The URL scheme is still required.                                                                      | TCP       |
| `weight`             | `<number>`          | Weight for weighted load balancing. Higher values receive more requests, and the lowest is 1. Supported by all algorithms and by session affinity.                               | 1         |
| `priority`           | `<number>`          | Priority for tiered failover. Lower values are higher priority. When the highest-priority tier has no available backends, Ferric tries the next tier. Range: 0 to 65535.       | 0         |
| `cert`               | `<path: string>`    | PEM file with the client certificate chain to present to the upstream for mTLS. Use together with `key`.                                                    | disabled  |
| `key`                | `<path: string>`    | PEM file with the client private key for mTLS. Use together with `cert`.                                                                                    | disabled  |
| `logical_dns`        | `[bool: boolean]`   | Use the system's logical DNS resolution instead of strict A/AAAA resolution. Ferric passes the upstream URL through as-is without per-IP backend splitting. | `false`   |
| `dns_servers`        | `<string>`          | Comma-separated DNS server IPs for strict A/AAAA resolution. Uses Hickory's default resolvers if empty. An entry that is not an IP address, or that has a port, is a configuration error. Ferric skips empty entries, but refuses a value with only commas.                                                     | system    |

### `srv`

`srv` defines a dynamic upstream that Ferric resolves from DNS SRV records.

```ferric
example.com {
    proxy {
        srv _http._tcp.example.com {
            dns_servers "8.8.8.8,8.8.4.4"
            limit 100
            idle_timeout "30s"
        }
    }
}
```

A name that starts with `_https.`, such as `_https._tcp.example.com`, makes Ferric connect to the resolved backends over TLS and check their certificates against the hostnames in the SRV record. For every other service name, Ferric uses plain HTTP, and `cert` is a configuration error.

| Nested directive     | Arguments           | Description                                                                                                                                                            | Default   |
| -------------------- | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| `dns_servers`        | `<string>`          | Comma-separated DNS server IPs. Uses the system resolver if empty. An entry that is not an IP address, or that has a port, is a configuration error. Ferric skips empty entries, but refuses a value with only commas.                                                                                                     | system    |
| `limit`              | `<number>`          | Maximum concurrent connections per resolved backend, for all worker threads together. At least 1.                                                                                                                   | unlimited |
| `idle_timeout`       | `<duration>`        | Keep-alive idle timeout per resolved backend.                                                                                                                          | `60s`     |
| `connection_timeout` | `<duration\|false>` | Maximum time to connect, and before that to wait for a free connection if a limit is reached. Has to be longer than zero. Set to `false` to disable.                                                                                                  | `2s`      |
| `weight`             | `<number>`          | Multiplier for DNS SRV weights. Effective weight is `dns_weight × config_weight`. `1`, the lowest value, uses the DNS weights as-is. Supported by all algorithms and by session affinity. | 1         |
| `priority`           | `<number>`          | Additive offset for DNS SRV priorities. Effective priority is `dns_priority + offset`. Ferric tries lower values first. Range: 0 to 65535.                                                | 0         |
| `cert`               | `<path: string>`    | PEM file with the client certificate chain to present to resolved backends for mTLS. Use together with `key`.                                                          | disabled  |
| `key`                | `<path: string>`    | PEM file with the client private key for mTLS. Use together with `cert`.                                                                                               | disabled  |

## Load balancing

`algorithm` selects the strategy. `weight` on each `upstream` changes how often a backend is selected.

| Algorithm     | Description                                                                                                                                                                                                                         |
| ------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `random`      | Selects a random backend, weighted by configured weights.                                                                                                                                                                           |
| `round_robin` | Smooth weighted round-robin. Distributes requests in proportion to backend weights.                                                                                                                                                 |
| `least_conn`  | Selects the backend with the fewest active tracked connections multiplied by its weight.                                                                                                                                            |
| `two_random`  | Picks two random backends and selects the one with lower weighted load (connections divided by weight).                                                                                                                             |
| `p2c_ewma`    | Power of Two Choices with EWMA latency scoring. Picks two random backends and selects the one with the lower score: EWMA response latency plus active connection penalty, divided by weight. Adapts to backend performance changes. |

### `algorithm` nested directives (for `p2c_ewma` algorithm)

| Nested directive     | Arguments    | Description                                                                                                                                                                                                                             | Default          |
| -------------------- | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------- |
| `alpha`              | `<float>`    | This directive sets the EWMA smoothing factor parameter for EWMA load balancing. Higher values weight the most recent observation more heavily. It must be greater than 0, but less or equal to 1. Used only with `p2c_ewma` algorithm. | `0.3`            |
| `decay_half_life`    | `<duration>` | This directive sets the half-life in seconds for time-based decay of unused backends. After this duration without updates, the EWMA decays by 50%. Used only with `p2c_ewma` algorithm.                                                 | 5 seconds        |
| `connection_penalty` | `<float>`    | This directive sets the Penalty multiplier applied to active connection count in the combined score. It must be greater or equal to 0. Used only with `p2c_ewma` algorithm.                                                             | `0.5`            |
| `default_ewma`       | `<duration>` | This directive sets the default EWMA value (in seconds) assigned to backends with no recorded data yet. Used only with `p2c_ewma` algorithm.                                                                                            | 100 milliseconds |

### Weighted round robin

```ferric
example.com {
    proxy {
        upstream http://localhost:8080 {
            weight 5
        }
        upstream http://localhost:8081 {
            weight 2
        }
        upstream http://localhost:8082 {
            weight 1
        }

        algorithm round_robin
    }
}
```

The first backend receives about 62.5% of requests (5/8), the second 25% (2/8), and the third 12.5% (1/8). Smooth weighted round-robin spreads requests evenly over time. It does not send all requests to one backend before moving to the next.

## Session affinity

Session affinity (sticky sessions) sends the same client to the same backend. Use it for stateful applications, WebSocket-heavy workloads, and cache locality. Configure it with `affinity` inside a `proxy` block. There are four affinity types.

### Cookie affinity

Reads and sets a cookie to track which backend receives a client's requests. With no cookie present, Ferric selects a backend and sets a cookie on the response.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        upstream http://localhost:8081

        affinity cookie {
            name ferric_sticky
            ttl "24h"
            path "/"
            httponly
            samesite lax
        }
    }
}
```

#### Cookie nested directives

| Nested directive | Arguments    | Description                                                               | Default                  |
| ---------------- | ------------ | ------------------------------------------------------------------------- | ------------------------ |
| `name`           | `<string>`   | Cookie name. Printable ASCII, without spaces, `=`, `;`, and `,`.    | `ferric_sticky`          |
| `ttl`            | `<duration>` | Cookie time-to-live.                                                      | Session (browser closes) |
| `path`           | `<string>`   | Cookie path. Printable ASCII, without `;`.                                | `/`                      |
| `domain`         | `<string>`   | Cookie domain. `""` is the current domain. Write a name that is not ASCII in its `xn--` form.         | Current domain           |
| `secure`         | `[bool]`     | Send the cookie only over HTTPS.                                          | `false`                  |
| `httponly`       | `[bool]`     | Prevent JavaScript access to the cookie.                                  | `true`                   |
| `samesite`       | `<mode>`     | SameSite attribute: `strict`, `lax`, or `none`. `none` requires `secure`. | `lax`                    |

The values of `name`, `ttl`, `path`, `domain`, and `samesite` cannot have variables such as `{{env.NAME}}`. Browsers accept a cookie with the name prefix `__Secure-` or `__Host-` only with `secure`, and one with `__Host-` only with the path `/` and without a domain. Ferric refuses other combinations when the configuration loads.

> [!important]
> With HTTP caching (caching reverse proxy), set the cache `vary_cookies` setting to the same cookie name configured in the `proxy` block. Otherwise cookie-based affinity does not work correctly.
>
> ```ferric
> example.com {
>     cache {
>         vary_cookies ferric_sticky
>     }
> }
> ```

### Header affinity

Routes by a request header value using consistent hashing.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        upstream http://localhost:8081

        affinity header {
            name X-Backend-Id
        }
    }
}
```

> [!important]
> With HTTP caching, set the cache `vary` setting to the same header name configured in the `proxy` block. Otherwise header-based affinity does not work correctly.
>
> ```ferric
> example.com {
>     cache {
>         vary X-Backend-Id
>     }
> }
> ```

### IP affinity

Routes by the client IP address using consistent hashing. The same IP routes to the same backend while that backend is healthy.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        upstream http://localhost:8081

        affinity ip
    }
}
```

> [!warning]
> HTTP caching with IP affinity is not supported. It can cause session affinity correctness issues.

### Hash affinity

Routes by a hashed variable value. Supports any built-in variable or request header.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        upstream http://localhost:8081

        affinity hash {
            # Variable name you'd use in string interpolations, but with quotes instead of double-curly-braces.
            variable "request.header.x-tenant-id"
        }
    }
}
```

### Affinity behavior

- A client stays on its backend while that backend is available. Otherwise the affinity key selects another backend, always the same one for the same client. The client returns when its backend is available again. The clients of the other backends do not move.
- With several [`priority` tiers](#priority-based-failover), the key selects among the backends of the tier in use. If a tier has no available backend, clients stick to a backend of the next tier, and return when the earlier tier is available again.
- With `retry_connection` enabled, a request that fails on its backend is retried on the backend that the client gets while its own is unavailable. The same applies if the backend has no free connection because of `limit`.
- Cookie affinity sets the cookie on the first request when no valid cookie is present.
- Ferric uses the affinity key with a consistent hash ring for deterministic routing. If the URL or the `unix` path of an upstream, or the name in `srv`, contains a request variable such as `{{request.host}}`, it uses rendezvous hashing instead. That needs no ring for each value, and also keeps a client on its backend.
- When backends are added or removed, for example by a DNS change, only the clients of a removed backend and a share of the others for each new backend move. The order of the addresses in a DNS answer does not matter.

## Priority-based failover

Backends can carry numeric priorities for tiered failover. Lower values are higher priority. When every backend in the highest-priority tier is unavailable, Ferric uses the next tier. A backend is unavailable if it is unhealthy, has an open circuit, or was already tried.

```ferric
example.com {
    proxy {
        upstream http://primary:8080 {
            priority 0
        }
        upstream http://secondary:8080 {
            priority 1
        }
        upstream http://standby:8080 {
            priority 2
        }
    }
}
```

Ferric tries the primary tier first, then the secondary tier, and so on. Within a tier, the load balancing algorithm selects the backend, or the client's key with [session affinity](#session-affinity). Priority chooses the tier. Weight distributes requests within a tier.

For `srv` upstreams, `priority` is an additive offset to DNS SRV priorities. Effective priority is `dns_priority + offset`. If DNS returns priorities 10 and 20, `priority 5` shifts them to 15 and 25.

```ferric
example.com {
    proxy {
        srv _http._tcp.example.com {
            priority 5
        }
    }
}
```

## Strict DNS resolution

When an `upstream` URL contains a hostname instead of an IP literal or `localhost`, Ferric resolves A and AAAA records with Hickory DNS. Each resolved IP becomes a separate backend. This enables per-IP load balancing, circuit breaking, and health checking.

For example, if `http://myapp.example.com:8080` resolves to three IPs, Ferric creates three backends, one per IP. Ferric keeps the original hostname for TLS SNI and the HTTP `Host` header. Circuit breaker state and active health check state are tracked per address.

```ferric
example.com {
    proxy {
        upstream http://myapp.example.com:8080 {
            dns_servers "8.8.8.8,8.8.4.4"
        }
    }
}
```

### DNS caching

Ferric keeps the answers for `upstream` hostnames and `srv` names for the TTL that the DNS server gives. After that, the next request starts a new lookup, and all requests for that name share it.

| Result of the new lookup                              | Effect                                                                                                                              |
| ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Records                                               | Ferric uses them from now on.                                                                                                       |
| The name does not exist or has no records             | Requests get a `502 Bad Gateway`. Ferric looks the name up again after 5 seconds at the earliest.                                   |
| No usable answer, such as a timeout or a server error | Ferric keeps the last known records for up to 24 hours after their TTL, and tries again every 30 seconds. It logs a warning. Without known records, requests get a `502 Bad Gateway`, and the next lookup follows after 5 seconds at the earliest. |

For one hostname, Ferric asks for A and AAAA records, and also tries the search domains of `/etc/resolv.conf` if the name does not end with a dot. The name counts as gone only if the DNS server says so to all of these questions. If only the A or only the AAAA lookup fails, Ferric uses the new records of the other one together with the last known records of the failed one.

A slow DNS server delays requests by at most 1.8 seconds if Ferric still has the last known records. The lookup goes on in the background. Without them, requests wait for the answer. A lookup with all its tries ends after 5 seconds.

An `srv` record with the target `.` says that the service is not available (RFC 2782), so it adds no backend.

An old address can belong to another service by the time Ferric uses it. If that matters to you, use `https://` upstreams: Ferric then checks the certificate of the backend on every new connection.

### Opting out with `logical_dns`

Set `logical_dns true` to disable strict A/AAAA resolution. Ferric passes the upstream URL through as-is, and the system resolver handles address selection. Use it when the upstream uses DNS for logical routing, for example geographic steering. You get one logical backend instead of one backend per IP.

```ferric
example.com {
    proxy {
        upstream http://myapp.example.com:8080 {
            logical_dns
        }
    }
}
```

> [!important]
> For ephemeral network addresses, for example when you use Ferric as a Kubernetes ingress controller, define upstreams with DNS hostnames such as `http://my-service.default.svc.cluster.local:8080`. Do not use individual Pod IPs as upstream URLs. DNS hostnames stay stable across restarts and scaling, and Pod IPs change often. Do not rely on per-IP metric dimensions (`metrics_resolved_ip true`). They can cause cardinality explosion in time-series databases, which degrades observability and increases storage cost.

## Forwarding headers

The reverse proxy manages these headers automatically:

| Header                 | Behavior                                                                                                                                                            |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `X-Forwarded-For` | Set to the client IP, which replaces the value of the request. When the client IP is itself a `trusted_proxy`, Ferric appends it to the existing chain instead. |
| `X-Forwarded-Proto`    | Always set to the incoming request scheme (`http` or `https`), without regard to an `X-Forwarded-Proto` header in the request.                                                                                                |
| `X-Real-IP`            | Always set to the client IP.                                                                                                                                        |
| `Forwarded` (RFC 7239) | Set to a single element (`for=...;proto=...;by=...`), or appended under the same condition as `X-Forwarded-For`. Ferric quotes IPv6 addresses per RFC 7239. |

The client IP is the address of the connecting peer, or the one that [`client_ip_from_header`](/docs/configuration/server/host#client-ip-from-forwarded-headers) finds. Ferric sends no client address for connections on a `unix` listener.

Ferric also adds itself to `Via`, after the proxies that are already in it (RFC 9110 section 7.6.3). The version is that of the request that Ferric received: `Via: 1.1 ferric` for HTTP/1.1, `2.0` for HTTP/2 and `3.0` for HTTP/3. To remove the header, set `request_header -Via`.

> [!info]
> nginx does not compress its responses to requests with `Via`, unless [`gzip_proxied`](https://nginx.org/en/docs/http/ngx_http_gzip_module.html#gzip_proxied) allows it. If an nginx backend should compress, set `gzip_proxied any` there, or remove `Via` in Ferric. Ferric can also compress the responses itself.

## Trace context injection

When a trace context exists, the reverse proxy injects W3C Trace Context headers into the upstream request. This enables distributed tracing across Ferric and your backend services.

| Header        | Behavior                                                                                                |
| ------------- | ------------------------------------------------------------------------------------------------------- |
| `traceparent` | Always injected when a trace context is present. Format: `00-{trace_id}-{span_id}-{flags}`.             |
| `tracestate`  | Injected only if the incoming request or Ferric's trace context carries a non-empty `tracestate` value. |
| `baggage`     | Injected only if the incoming request or Ferric's trace context carries non-empty `baggage` values.     |

Injection happens after Ferric applies all `request_header` transformations:

- `request_header +traceparent "..."` adds a custom value.
- `request_header -traceparent` removes the injected header to suppress propagation.
- `headers_to_remove` cannot remove injected headers because injection happens last.

> [!info]
> By default, Ferric discards incoming `traceparent` headers. Ferric creates trace context when `http { trace { generate true } }` (the default) is active and trace sinks are configured. To trust incoming trace context, enable `trust_request true` inside the `trace` block. See [Tracing configuration](/docs/configuration/observability/tracing) for details.

## Connection pooling

Ferric keeps a keep-alive connection pool for upstream backends:

- Connection reuse: Ferric reuses pooled connections for later requests to the same upstream. `proxy` blocks share a connection only if the upstream, its client certificate, `ca`, `no_verification`, `http2`, `http2_only`, and `http3_only` are the same. A configuration reload retires all pooled connections, and Ferric closes the idle ones within about a second.
- Idle eviction: Ferric closes a connection within about a second after it has been idle for `idle_timeout`, also if no request comes.
- HTTP/2 multiplexing: HTTP/2 connections share one TCP connection for multiple concurrent requests. When as many streams are open on it as the backend allows (`SETTINGS_MAX_CONCURRENT_STREAMS`), or 1,024 if the backend allows more, Ferric opens another connection. Open tunnels count too.
- Unread uploads: a backend can answer, for example with `413`, before it has read the whole request body. The upload can then go on for at most 10 seconds after the end of the response, or until Ferric stops. Over HTTP/3, Ferric resets the stream of this request. Over HTTP/1.1 and HTTP/2, it sends no new requests on the connection, and closes it when the other requests on it have ended.
- HTTP/3 multiplexing: the same applies to HTTP/3 connections, whose limit for streams is that of QUIC (RFC 9000 section 4.6). Other requests can use such a connection as soon as it exists. An HTTP/2 connection first has to get its first response.
- Slow clients: Ferric reads only a part of a response ahead of a client that doesn't read it. This is at most 512 KiB from an HTTP/2 or HTTP/3 backend, and a few pieces of up to 64 KiB from an HTTP/1.1 backend. Such clients don't stop other responses on a shared connection. Such a backend gets at most 512 KiB of one response through in each round trip: at most about 200 Mbit/s with a latency of 20 ms. For faster downloads from distant backends, use HTTP/1.1. These limits can't be changed.

> [!tip]
> If you get 502 errors from backends, verify that the `upstream` URLs are reachable and check the circuit breaker settings (`max_fails`).

### Global connection limit

`proxy_concurrent_conns` sets the global maximum number of concurrent TCP connections in the keep-alive pool across all upstream backends. Unix socket connections are always unbounded. The limit must be at least 1. If you remove the directive, the next reload restores the default.

Ferric divides the limit evenly among the CPU threads and rounds up, so one thread can reach its share before the server reaches the limit. Idle connections count toward the limit, but they don't keep a request waiting: Ferric closes an idle connection to make room, a closed or expired one first, and else the least recently used one. A request waits only while other requests use every connection that the limit allows.

The `limit` of an upstream counts the connections that requests use, from all worker threads together. Requests that wait get a connection in the order in which they came. Each open tunnel, such as a WebSocket, takes one of these connections until it ends, so set the limits higher than the number of tunnels that you expect.

Idle connections don't count toward `limit`. Each worker thread keeps its own until `idle_timeout`, so a backend can have more connections open than `limit`, but Ferric uses at most `limit` of them at once. If the backend can't take more open connections than that, set `keepalive false`. Host blocks share the limit of a backend if their settings for it are the same. Several Ferric servers each apply it on their own.

A request waits for a free connection for at most the `connection_timeout` of the upstream, whether `proxy_concurrent_conns` or the `limit` of the upstream is reached. Ferric then tries another backend if `retry_connection` allows it, and otherwise returns `503 Service Unavailable` and logs an error with the `error.type` `no_free_connection`. This doesn't count as a failure of the backend for the circuit breaker. If you use `limit` to queue requests for a slow backend, raise `connection_timeout` to the longest acceptable wait. With `connection_timeout false`, only the [`timeout`](/docs/configuration/server/host) of the request ends the wait.

> [!note]
> Host isolation: a named host does not inherit `proxy_concurrent_conns` from the wildcard `*` host. It inherits from global defaults. Default: `16384`.

```ferric
{
    proxy_concurrent_conns 10000
}

example.com {
    proxy http://localhost:8080 {
        keepalive
    }
}
```

### Connection directives

| Directive          | Arguments         | Description                                                                                                                                  | Default |
| ------------------ | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | ------- |
| `keepalive`        | `[bool: boolean]` | Enable HTTP keep-alive connection pooling.                                                                                                   | `true`  |
| `tunnel_timeout` | `<duration>` or `false` | How long a tunnel, such as a WebSocket, stays open without a byte in either direction. It has to be longer than zero. `false` turns this limit off. | `1h` |
| `http2`            | `[bool: boolean]` | Enable HTTP/2 for upstream connections.                                                                                                      | `false` |
| `http2_only`       | `[bool: boolean]` | Use only HTTP/2 for upstream connections.                                                                                                    | `false` |
| `http3_only`       | `[bool: boolean]` | Use only HTTP/3 for upstream connections. See [HTTP/3 backends](#http3-backends).                                                            | `false` |
| `intercept_errors` | `[bool: boolean]` | Replace upstream 4xx and 5xx responses with Ferric error pages. To use the HTTP/1.x connection again, Ferric reads the rest of the replaced body, and closes the connection if that takes longer than 1 second or is more than 256 KiB. When `false`, Ferric passes the upstream body and headers through unchanged. | `false` |

### HTTP/3 backends

With `http3_only`, Ferric reaches the backends of the `proxy` block over HTTP/3 (RFC 9114), which uses QUIC over UDP:

```ferric
example.com {
    proxy {
        http3_only
        ca "/etc/ferric/backend-ca.pem"
        upstream "https://backend.internal:8443" {
            cert "/etc/ferric/edge.crt"
            key "/etc/ferric/edge.key"
        }
    }
}
```

There is no fallback to TCP: if the backend can't be reached over HTTP/3, the request fails. Ferric also ignores the `Alt-Svc` header of backends, so it never changes to HTTP/3 on its own.

HTTP/3 always uses TLS, so the URL has to start with `https://`, and the name of an `srv` record with `_https.`. The certificates, `ca`, `no_verification` and the key exchange work [as over TCP](#tls). Ferric never sends requests in the first packets of a resumed connection (0-RTT), because an attacker could send these packets again.

`http3_only` can't be used together with `http2`, `http2_only`, `proxy_header` or `unix`. If a URL depends on the request and turns out not to start with `https://`, the client gets `502`.

> [!warning]
> Open the port of the backend for UDP in the firewalls between Ferric and the backend. UDP does not say when nobody listens on a port or a firewall drops the packets. Ferric then only notices it after `connection_timeout`, and the client gets `504`.

- If a host has several addresses, Ferric tries the next one when an address fails or has not answered for 250 ms, and uses the first that answers.
- Ferric sends a small packet on an open connection every 5 seconds. If a backend no longer answers, for example because its machine has crashed, new requests go to a new connection about 1 second after the first request without an answer, or after four round trips if that is longer. Ferric gives the old connection up after 10 to 15 seconds, and the requests on it fail.
- If the headers of a request are larger than the backend accepts (`SETTINGS_MAX_FIELD_SECTION_SIZE`), the client gets `431`. Ferric does not send such a request, tries no other backend, and does not count this as a failure of the backend.
- Large responses need more CPU time than over HTTP/2. In a test on one machine, downloads of 20 MB from another Ferric server were about half as fast. Small responses under load were equally fast. In a network without packet loss, HTTP/2 is often the better choice.
- The backend can be another Ferric server with [`client_auth`](/docs/use-cases/https/mtls#ferric-as-the-backend). It checks the client certificate over HTTP/3 as over TCP.

### TLS

| Directive         | Arguments         | Description                                                              | Default                           |
| ----------------- | ----------------- | ------------------------------------------------------------------------ | --------------------------------- |
| `no_verification` | `[bool: boolean]` | Disable TLS certificate checks for HTTPS upstreams.                      | `false`                           |
| `ca`              | `<path: string>`  | CA bundle path for TLS certificate verification of upstream connections. | none (system and Mozilla CA roots) |

> [!warning]
> Use `no_verification true` only in testing or trusted internal networks. For trusted internal networks, prefer `ca` with a CA bundle path.

`ca` replaces the default roots. With it, Ferric trusts only the certificate authorities in the bundle, so a certificate from a public CA is no longer accepted. The bundle also applies to active health checks. Ferric checks the hostname or the IP address in the upstream URL against the names in the certificate. A bundle that Ferric cannot read, or that has no valid certificate, is a configuration error: startup fails, and a reload keeps the old configuration. The bundle can also hold [CAs that issue Merkle Tree Certificates](/docs/configuration/security/tls#trust-a-merkle-tree-ca).

Without `ca`, Ferric reads the system certificates once per configuration load. It logs a warning for those that it cannot load, and uses the others. Reload the configuration after you change them.

HTTPS upstreams must support TLS 1.3 with ML-KEM key exchange, for example `x25519mlkem768`. Ferric offers only post-quantum key exchange groups, so a backend without them fails the handshake and the request gets a `502 Bad Gateway`. See [Post-quantum key exchange](/docs/configuration/security/tls#post-quantum-key-exchange).

Ferric resumes TLS sessions, so that most new connections to a backend need a shorter handshake. A resumed session does not check the certificate of the backend again. For new connections, Ferric therefore makes a full handshake with each backend at least once an hour, and after each configuration reload. A connection that is already open stays in use, also after the certificate has expired.

Connections share sessions only if they present the same client certificate, trust the same `ca`, and use the same `no_verification`, `http2`, `http2_only` and `http3_only` settings. The backend decides whether sessions can be resumed. A Ferric host with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls) doesn't allow it, so that it checks the client certificate on each connection.

### Client certificate authentication (mTLS)

To authenticate to an HTTPS upstream, present a client certificate with `cert` and `key` on the upstream:

```ferric
example.com {
    proxy {
        upstream https://backend.internal:443 {
            cert /etc/ferric/client-cert.pem
            key /etc/ferric/client-key.pem
        }
    }
}
```

Ferric requires both `cert` and `key`. Both files must be PEM-encoded. A credential that Ferric cannot use is a configuration error, and Ferric never connects without the certificate instead. This covers a missing or unreadable file, a file without a certificate or key, an unsupported key type, and a key that does not belong to the certificate. Startup fails, and a reload keeps the old configuration. `cert` on an upstream whose URL does not start with `https://`, such as `http://backend` or `backend:8443`, is an error too. If the URL depends on the request or on a variable, such a request gets a `502 Bad Gateway`.

`ferric validate` checks files that exist, and `ferric doctor` also reports missing ones. If a path contains a request variable such as `{{request.host}}`, Ferric checks the files when a request needs them, and keeps the 1024 that requests used last. It reads others again when a request needs them. A request whose files cannot be used gets a `502 Bad Gateway`.

If the backend refuses the certificate, the client gets a `502 Bad Gateway`. The error log names the upstream and the TLS alert, such as `CertificateRequired`, `UnknownCA`, or `CertificateExpired`. In TLS 1.3 the refusal arrives after the handshake, so the log can show a closed connection instead if the backend resets it first.

Credentials are scoped per upstream, so different backends can use different client certificates. Active health checks also use the configured mTLS credentials. Ferric keeps the credentials in memory, so replacing the files alone has no effect.

To rotate a certificate, replace both files and then [reload the configuration](/docs/configuration/server/core-directives). New requests use the new files. Ferric does not reuse connections from before the reload: requests in progress finish on them, and Ferric closes the idle ones within about a second. This also applies to `ca`.

### PROXY protocol

`proxy_header` prepends an HAProxy PROXY protocol header to upstream connections. Supported versions are `v1` and `v2`. Default: disabled. When the client and local addresses are in different address families, Ferric sends the IPv4 address as an IPv4-mapped IPv6 address. An IPv4-mapped IPv6 address on both sides is sent as IPv4.

```ferric
example.com {
    proxy {
        upstream http://localhost:8080
        proxy_header v2
    }
}
```

A backend takes the addresses in this header for those of every request on the connection. Ferric therefore reuses a connection, also with HTTP/2, only for requests from the same client connection: the source address and port and the destination address and port have to be equal. This has a cost:

- Each client connection needs at least one connection of its own to the backend, with its own TCP and TLS handshake. A client that sends a single request per connection never uses one again.
- These connections stay open until their idle timeout or until the pool needs their place, so the backend has more open connections. Clients share no HTTP/2 connection.

If the backend only needs the address of the client, `X-Forwarded-For` avoids this cost.

### Request headers

An `OPTIONS` or `TRACE` request can say in `Max-Forwards` how many servers may forward it (RFC 9110 section 7.6.2). Ferric lowers the number by one. At `0` it does not ask the backend and answers itself: `200` without content for `OPTIONS`, and `501` for `TRACE`.

Ferric does not forward the headers that are only for one connection, such as `Keep-Alive`, `TE` and `Upgrade` without `Connection: upgrade`. This includes every header that a `Connection` line of the client or of the backend names (RFC 9110 section 7.6.1). Ferric removes those of the client before it adds its own, so a client cannot use `Connection` to drop a header that `request_header` or `auth_to` sets. Ferric ignores `Host`, `Content-Length`, `Transfer-Encoding`, `Early-Data`, `X-Forwarded-*` and the headers with the client address in `Connection`, because every server needs them. Those are `Forwarded`, `X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP` and `Fastly-Client-IP`. An HTTP/2 or HTTP/3 backend gets `TE: trailers` if the client sent it, because gRPC servers can require it. An `Upgrade` in the response of a backend only reaches the client with the status `101` or `426`, because it otherwise offers something for the connection to the backend.

> [!warning]
> If a proxy other than Ferric is in front of Ferric, it must not pass on the `Connection` header of its client. Otherwise a client can name any other header that this proxy adds, such as one with a user name, and Ferric removes it.

Ferric forwards an upgrade to any protocol except another version of HTTP, such as `h2c`. The rules of Ferric would not apply to requests inside such a connection. The request itself goes to the backend without `Upgrade` and `HTTP2-Settings`. To use HTTP/2 to a backend, set `http2` or `http2_only`.

A backend can only switch to a protocol that Ferric offered it in `Upgrade`. If it answers `101` to a request without an upgrade, or with an `Upgrade` that is missing or names another protocol, the client gets `502` and no tunnel is opened (RFC 9110 section 7.8).

Ferric passes interim responses of HTTP/1.1 and HTTP/3 backends on to the client before the final response, such as `103 Early Hints` and `102 Processing`, without a change by other directives. HTTP/1.0 clients don't get them. Each request can have up to 32, and Ferric drops the others. It also drops those of HTTP/2 backends. Ferric answers `Expect: 100-continue` itself, so a `100 Continue` of the backend stays with it. [`h1_enable_early_hints`](/docs/configuration/server/host) has no effect on this.

Upgrades, such as WebSocket, work between all versions that the client and the backend can use:

| Client   | How the client asks                                                                                            | HTTP/1.1 backend                                                                | HTTP/2 or HTTP/3 backend    |
| -------- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- | --------------------------- |
| HTTP/1.1 | `Connection: upgrade`                                                                                          | Passed on                                                                       | Extended CONNECT (RFC 8441, RFC 9220) |
| HTTP/2   | Extended CONNECT, if [`h2_enable_connect_protocol`](/docs/configuration/server/host#http2-and-http3-tuning) is set | `Connection: upgrade`, with a `Sec-WebSocket-Key` from Ferric for WebSocket     | Extended CONNECT            |
| HTTP/3   | Extended CONNECT (RFC 9220), if [`h3_enable_connect_protocol`](/docs/configuration/server/host#http2-and-http3-tuning) is set | As for HTTP/2 | Extended CONNECT |

- An HTTP/2 or HTTP/3 backend has to announce extended CONNECT. Each attempt waits for that at most the `connection_timeout`, or 10 seconds with `connection_timeout false`. If an HTTP/2 backend does not announce it, Ferric opens an HTTP/1.1 connection for the upgrade, provided that the upstream uses `https://` and `http2`. With `http2_only` or `http3_only`, or with `http2` and an `http://` upstream, the client gets `502`, and the log says that the backend does not support upgrades. This does not count as a failure of the backend.
- Ferric does not pass on upgrades to another version of HTTP, such as `h2c`. An extended CONNECT for one gets `501`.
- Only the reverse proxy opens such a tunnel. If another module answers an extended CONNECT with a success, such as with a static file, the client gets `501`, and Ferric logs a warning.
- An HTTP/2 or HTTP/3 backend does not get the `Sec-WebSocket-Key` of the client. Ferric computes the `Sec-WebSocket-Accept` for an HTTP/1.1 client, and answers `400` if the client sent no valid key.
- For an HTTP/2 or HTTP/3 client, Ferric does the WebSocket handshake with an HTTP/1.1 backend itself. The `101` of the backend needs `Upgrade: websocket`, `Connection: Upgrade` and the right `Sec-WebSocket-Accept`. Otherwise the client gets `502`.
- An open tunnel counts as one connection toward `limit`, `proxy_concurrent_conns` and the load balancing until it ends, also if it shares an HTTP/2 or HTTP/3 connection. The `timeout` of the `http` block and a reload do not end it.
- Ferric ends a tunnel after `tunnel_timeout` without a byte in either direction. Once the client or the backend has ended its side, 60 seconds without a byte in the other direction are enough, or `tunnel_timeout` if that is shorter. This limit also applies with `tunnel_timeout false`. An HTTP/2 client then gets a stream reset with `CANCEL`, and an HTTP/3 client one with `H3_REQUEST_CANCELLED`, as after a broken connection to the backend, and not a regular end (RFC 8441 section 5, RFC 9220 section 3). A tunnel that is one stream of an HTTP/2 or HTTP/3 connection counts by its own bytes. If your application can be silent for longer, let it send pings, such as those of WebSocket.
- A tunnel over HTTP/3 also ends when its QUIC connection has carried no packet for 30 seconds. The client has to keep that connection alive.
- Ferric also turns on TCP keepalive for the connections to clients and backends, with a first probe after 60 seconds, then one every 15 seconds. After 5 probes without an answer, the system closes the connection. While sent data is not acknowledged, the retransmission timeout of the system applies instead. OpenBSD uses its system-wide times instead.

`request_header` changes request headers before Ferric forwards the request. It supports three forms:

| Form                           | Effect                                                    |
| ------------------------------ | --------------------------------------------------------- |
| `request_header +Name "value"` | Add the header. Appends and allows duplicates.            |
| `request_header -Name`         | Remove all instances of the header.                       |
| `request_header Name "value"`  | Replace the header. Removes existing values and sets one. |

Many backends, such as CGI and WSGI applications, cannot tell `X-User` from `X_User` or `X.User`. If you replace or remove a header, Ferric also drops client headers whose name differs only in characters that are not letters or digits. The same applies to `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Real-IP`. To remove only one spelling, name it: `request_header -X_User` removes `X_User` and keeps `X-User`. Ferric forwards other headers with such characters.

```ferric
example.com {
    proxy http://localhost:8080 {
        request_header +X-Custom-Header value
        request_header -X-Sensitive-Header
        request_header Host "new-host.example.com"
    }
}
```

Every request to a backend has a `Host`. It is the one of the client, unless `request_header` replaces it. If the client sent none, which only HTTP/1.0 allows, or if you remove it with `request_header -Host`, the backend gets the host and port of the URL of the upstream.

An HTTP/2 or HTTP/3 backend gets this value as `:authority` and no separate `Host` field, because some servers, such as nginx 1.26, refuse a request with both. Servers normally give it to applications as `Host`. Its `:scheme` is that of the URL of the upstream, `https` with TLS and `http` without, because servers can refuse a scheme that does not match the connection. The scheme that the client used is in `X-Forwarded-Proto`.

Two kinds of requests go to an HTTP/2 or HTTP/3 backend with `Host` and without `:authority`, and over HTTP/2 their `:scheme` is always `http`, also with TLS: `OPTIONS *`, which must not have an authority (RFC 9113 section 8.3.1), and requests whose `Host` is no valid authority, such as `a%20b`.

### WebTransport

WebTransport gives a web application many streams and datagrams in one session over HTTP/3. Ferric passes sessions on if the client's host has [`h3_webtransport`](/docs/configuration/server/host#http2-and-http3-tuning) and the backend is reached over HTTP/3:

```ferric
example.com {
    http {
        protocols h1 h2 h3
        h3_webtransport
    }

    proxy https://backend.example:4433 {
        http3_only
    }
}
```

- Ferric supports draft-ietf-webtrans-http3-17, and draft-ietf-webtrans-http3-02, the version that Chrome 158 uses. It chooses the version for each side on its own, so a browser reaches a backend with either of them.
- The backend has to check the `Origin` header of the request, and refuse other websites with `403`. Ferric passes the header on, but doesn't check it. Browsers let any website open a session to your server.
- The settings of HTTP/3 are for a whole connection, so the host that the client named in the TLS handshake decides whether it can have sessions, also for other hosts that it reaches over the same connection.
- If `h3_webtransport` is off for the host, but `h3_enable_connect_protocol` is on, or if the backend isn't reached with `http3_only` or doesn't support WebTransport, the client gets `405`.
- Each session has a connection to the backend of its own, which counts as one toward `limit` and `proxy_concurrent_conns`. A client can have one session at a time on a connection. Browsers open a connection for each session, unless the application allows pooling.
- Each side can have about 100 streams of either kind open at a time. The requests of a client count toward its streams in both directions, and three of its streams in one direction are those of HTTP/3 itself.
- The end of a session, with its code and message, reaches the other side, and all of its streams end. If one of the two connections breaks off, the other side gets a reset.
- Datagrams can get lost, as everywhere in WebTransport. Ferric also drops those that are too large for the connection on the other side, and the oldest when more than 256 KiB of them wait for a slow receiver.
- `tunnel_timeout` counts streams and datagrams as well.

## Health checking

### Circuit breaking

Circuit breaking is passive health checking. Ferric records request-time failures per backend without background probes, then temporarily ejects unstable backends from the load balancer. Transport failures include TCP connect errors and TLS errors.

1. Ferric counts transport failures and, optionally, upstream `5xx` responses per backend in a rolling window.
2. When the backend reaches `max_fails` failures within `window`, Ferric opens the circuit and stops selecting that backend.
3. After `open_duration`, Ferric allows one half-open trial request.
4. When the trial succeeds, Ferric closes the circuit after `consecutive_passes` successful half-open requests.
5. When the half-open trial fails, Ferric reopens the circuit immediately.
6. When the half-open trial has no result after `open_duration` (at least one second), the next request becomes the trial. The earlier one still counts if it succeeds before the circuit opens or closes, so a slow backend can recover. If it fails, the circuit stays half-open, but the count of `consecutive_passes` starts again.

A result counts only in the state that Ferric sent the request in. For example, a slow request from before the circuit opened neither passes nor fails a trial, and does not extend `open_duration`.

A request that fails on a reused connection does not count either, because a healthy backend may close an idle connection at any time. If Ferric had not sent the request yet, or an HTTP/2 or HTTP/3 backend refused the stream, Ferric sends it on a new connection, whatever its method. If that connection fails too, the failure counts. Ferric never repeats a request with a non-idempotent method, such as `POST`, if the backend might have received it.

A request that fails because of the client, for example because the client breaks off an upload, does not count, and Ferric does not retry it. The client gets a `400 Bad Request` if it still listens.

By default, only transport failures count. Set `record_5xx true` to count upstream `5xx` responses. Set `latency_threshold` to count slow responses.

`latency_threshold` and the `p2c_ewma` algorithm use the time from the end of the request to the response headers. The time that a client takes to send its body or to read the response does not count. If a backend answers before the client has sent the whole body, Ferric records no latency for the request. With `latency_threshold`, a half-open trial then has no result, unless `record_5xx` makes it a failure, and the next request becomes the trial.

Circuit breaking does not retry upstream `5xx` responses. It only changes which backends are eligible for future requests.

> [!note]
> Half-open recovery allows one trial request at a time. If recovery is too aggressive for your workload, increase `open_duration` or `consecutive_passes`. Circuit breaking and active health checks work together, and either can make a backend temporarily ineligible.

```ferric
example.com {
    proxy {
        upstream http://localhost:3000
        upstream http://localhost:3001

        algorithm round_robin
        retry_connection false

        circuit_breaker {
            max_fails 5
            window "30s"
            open_duration "10s"
            consecutive_passes 1
            record_5xx
            latency_threshold "0.5s"
        }
    }
}
```

### Active health checking

Active health checks probe backend health on a schedule, independent of incoming traffic. They detect backend failures before client requests reach the failed backend.

For an upstream with `unix`, probes connect to the socket. Otherwise, Ferric probes each resolved address separately and tracks health per address, so one unreachable address does not remove the other addresses behind the same hostname. A probe connects to the address it reports on, but keeps the hostname in the `Host` header and the TLS server name. An upstream that routes by `Host` or requires a matching certificate still answers correctly.

Configure active health checks per upstream with an `active_check` block.

#### `active_check` nested directives

`interval`, `timeout` and `response_time_threshold` have to be longer than zero.

| Nested directive          | Arguments             | Description                                                                                                                           | Default   |
| ------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | --------- |
| `uri`                     | `<path: string>`      | Endpoint to probe.                                                                                                                    | `/health` |
| `method`                  | `<method: string>`    | HTTP method for probes: `GET` or `HEAD`.                                                                                              | `GET`     |
| `interval`                | `<duration: string>`  | Interval between probes.                                                                                                              | `10s`     |
| `timeout`                 | `<duration: string>`  | Maximum time for a whole probe, with the response body if `body_match` is set.                                                                                                    | `5s`      |
| `expect_status`           | `<status: string>`    | Expected status codes for a successful probe: `2xx`, `3xx`, `2xx,3xx`, specific codes such as `200,204`, or ranges such as `200-299`. A list can combine them, and codes go from `100` to `599`. | `2xx,3xx` |
| `response_time_threshold` | `<duration: string>`  | Optional response time threshold. A slower probe marks the upstream unhealthy.                                                        | disabled  |
| `body_match`              | `<substring: string>` | Optional substring to match in the first 1 MiB of the response body. With `method HEAD`, it is a configuration error, because the response has no body.                                                                           | disabled  |
| `consecutive_fails`       | `<count: integer>`    | Consecutive failures before Ferric marks the upstream unhealthy.                                                                      | 2         |
| `consecutive_passes`      | `<count: integer>`    | Consecutive successes before Ferric marks a recovering upstream healthy.                                                              | 2         |
| `no_verification`         | `[bool: boolean]`     | Skip TLS certificate checks for HTTPS probes.                                                                                         | `false`   |

```ferric
example.com {
    proxy {
        upstream http://localhost:3000 {
            active_check {
                uri /health
                interval "10s"
                timeout "5s"
                expect_status "200,204"
                consecutive_fails 2
                consecutive_passes 2
            }
        }
        upstream https://localhost:3001 {
            active_check {
                uri /api/status
                method HEAD
                response_time_threshold "1s"
                no_verification
            }
        }
        algorithm two_random
    }
}
```

Hosts whose `proxy` blocks have the same upstream with the same settings share its health state and its probes. The logs and metrics of a probe go to the observability settings of the host that made it.

> [!tip]
> The `no_verification` setting of the `proxy` block does not apply to probes. If the certificate of a backend cannot be checked, set it in `active_check` too, or better, set `ca`, which applies to both.
>
> If the URL, the `unix` path or the `srv` name contains a request variable, Ferric starts to probe a backend with the first request that uses it, and stops 10 minutes after the last one. It probes at most 1024 such upstreams for each configuration.
>
> Probes connect the way requests do. They use the `unix` socket, the client certificate, `ca`, `http2`, `http2_only` and `http3_only` of the upstream. With `proxy_header`, they send a PROXY protocol header that names Ferric itself as the client.
>
> Make sure the probe endpoint is reachable on all backends and keep probes lightweight. Use HEAD requests when you do not need the response body. If Ferric marks upstreams unhealthy incorrectly, check the logs and verify `expect_status`.

## Retry budgets

The retry budget is a token bucket shared across all requests for one proxy configuration block:

1. The bucket starts full with `max_tokens` tokens.
2. Each successful request deposits one token, up to capacity. Retry capacity therefore tracks steady-state traffic.
3. Each retry consumes one token. This includes same-upstream retries (`max_retries_per_upstream`) and cross-backend failovers (`retry_connection`). If the bucket is empty, Ferric refuses the retry and returns `503 Service Unavailable` with a `Retry-After` header.
4. Ferric refills tokens lazily based on elapsed time and `refill_rate`.

The budget caps retry amplification when several backends fail at once. With `max_retry_rate 0.1` and three backends where two fail, at most about 10% of total traffic becomes retries. The remaining healthy backend is not overwhelmed.

> [!note]
> Ferric scopes the retry budget per proxy config block, so different hosts or locations can have independent budgets. The budget limits the count of retries, not their timing. It adds no delay. For delay-based retry control, use `retry_interval` for same-upstream waits and circuit breakers with `open_duration`.

> [!tip]
> Start with the defaults (`max_retry_rate 0.1`, `max_tokens 10`, `refill_rate 2.0`). Increase `max_retry_rate` only if the budget rejects legitimate transient failures. Increase `max_tokens` for bursty traffic that needs more retry headroom.

## Observability

### Metrics

In the table, `backend` is the backend URL or Unix socket path. `ip` is the resolved IP address, present when `metrics_resolved_ip` is `true`. `dns` is `ferric.proxy.dns_status`. Metrics marked `worker` also carry a thread identifier.

| Metric                                         | Type      | Attributes                                                                                    | Description                                                                                                                                                               |
| ---------------------------------------------- | --------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ferric.proxy.backends.selected`               | Counter   | `backend`, `ip`, `dns`                                                                        | Backends selected during load balancing                                                                                                                                   |
| `ferric.proxy.backends.selected_per_request`   | Counter   | `backend`, `ip`, `dns`                                                                        | Backends selected per request, including retries                                                                                                                          |
| `ferric.proxy.backends.unhealthy`              | Counter   | `backend`, `ip`, `dns`, `ferric.proxy.health_check_type` (`active` or `circuit_breaker`)      | Backends marked unhealthy                                                                                                                                                 |
| `ferric.proxy.requests`                        | Counter   | `backend`, `ip`, `dns`, `ferric.proxy.connection_reused`, `http.response.status_code`         | Completed upstream proxy requests                                                                                                                                         |
| `ferric.proxy.tls_handshake_failures`          | Counter   | `backend`                                                                                     | TLS handshake failures with upstream backends                                                                                                                             |
| `ferric.proxy.pool.waits`                      | Counter   | `backend`                                                                                     | Times the pool ran out of connections and a request had to wait                                                                                                           |
| `ferric.proxy.pool.wait_time`                  | Histogram | `backend`                                                                                     | Wait time for a pooled connection. Buckets: 1ms, 5ms, 10ms, 50ms, 100ms, 500ms, 1s, 5s                                                                                    |
| `ferric.proxy.lb.active_connections`           | Gauge     | `backend`                                                                                     | Active tracked connections for the selected backend                                                                                                                       |
| `ferric.proxy.lb.ewma_latency`                 | Gauge     | `backend`                                                                                     | Current EWMA response latency (`p2c_ewma` algorithm)                                                                                                                      |
| `ferric.proxy.lb.warmup_state`                 | Gauge     | `backend`                                                                                     | Whether the selected backend is in EWMA warm-up (1) or settled (0)                                                                                                        |
| `ferric.proxy.lb.score`                        | Gauge     | `backend`, `ip`                                                                               | Combined load-balancer score for the selected backend. Lower is more preferred. Emitted for `two_random` and `p2c_ewma`.                                                  |
| `ferric.proxy.backends.excluded`               | Counter   | `backend`, `ip`, `dns`, `ferric.proxy.reason` (`circuit_open`, `already_tried`, `overloaded`) | Backend excluded from selection                                                                                                                                           |
| `ferric.proxy.retry.count`                     | Counter   | `backend`, `http.request.method`, `ferric.proxy.method_idempotent`                            | Retry attempts for a request, including same-upstream and cross-backend retries                                                                                           |
| `ferric.proxy.same_upstream_retry.count`       | Counter   | `backend`, `http.request.method`, `ferric.proxy.method_idempotent`                            | Same-upstream retries on a transport failure before another backend. Incremented together with `ferric.proxy.retry.count`. Use it to tell transient blips from failovers. |
| `ferric.proxy.retry.final`                     | Gauge     | `backend`, `http.request.method`, `ferric.proxy.method_idempotent`                            | Whether the final retry attempt succeeded (`1`) or failed (`0`)                                                                                                           |
| `ferric.proxy.retry.budget_exhausted`          | Counter   | `backend`                                                                                     | Requests where Ferric refused a retry because the retry budget ran out                                                                                                    |
| `ferric.proxy.retry.budget_tokens_available`   | Gauge     | `backend`                                                                                     | Current available retry budget tokens                                                                                                                                     |
| `ferric.proxy.pool.hit`                        | Counter   | `backend`                                                                                     | Pooled connection reused successfully                                                                                                                                     |
| `ferric.proxy.pool.miss`                       | Counter   | `backend`                                                                                     | No pooled connection available, so Ferric established a new connection                                                                                                    |
| `ferric.proxy.pool.idle`                       | Gauge     | `backend`, `worker`                                                                           | Current idle connections in the pool. Ferric stops reporting a backend without connections after a last `0`.                                                                                                                                      |
| `ferric.proxy.pool.outstanding`                | Gauge     | `backend`, `worker`                                                                           | Current in-use connections in the pool                                                                                                                                    |
| `ferric.proxy.pool.local_limit`                | Gauge     | `backend`                                                                                     | Current connection limit (`limit`) of a backend, for backends that have connections                                                                                                                      |
| `ferric.proxy.pool.global_limit`               | Gauge     | none                                                                                          | Current global connection limit for the reverse proxy                                                                                                                     |
| `ferric.proxy.connect.latency`                 | Histogram | `backend`                                                                                     | Time to establish a TCP or TLS connection to the backend                                                                                                                  |
| `ferric.proxy.ttfb`                            | Histogram | `backend`                                                                                     | Time to first response byte from the backend                                                                                                                              |
| `ferric.proxy.upstream.duration`               | Histogram | `backend`                                                                                     | Upstream request-response time                                                                                                                                            |
| `ferric.proxy.health.success`                  | Counter   | `backend`, `ip`, `dns`                                                                        | Health check probe succeeded                                                                                                                                              |
| `ferric.proxy.health.failure`                  | Counter   | `backend`, `ip`, `dns`                                                                        | Health check probe failed                                                                                                                                                 |
| `ferric.proxy.health.partial_success`          | Gauge     | `backend`, `ip`, `dns`                                                                        | Partial health probe success. When one upstream has several socket addresses and `metrics_resolved_ip` is disabled, the value is the success percentage from 0.0 to 1.0.  |
| `ferric.proxy.health.duration`                 | Histogram | `backend`, `ip`, `dns`                                                                        | Health check probe duration                                                                                                                                               |
| `ferric.proxy.circuit.state`                   | Gauge     | `backend`, `ip`, `dns`                                                                        | Circuit breaker state: `0` closed, `1` open, `2` half-open. With multiple addresses, Ferric uses the best state (closed, then half-open, then open).                      |
| `ferric.proxy.circuit.partial_state`           | Gauge     | `backend`, `ip`, `dns`, `ferric.proxy.upstream.circuit_state` (`closed`, `open`, `half_open`) | Number of circuit breakers in each state for each backend address                                                                                                         |
| `ferric.proxy.circuit.open_total`              | Gauge     | `backend`, `ip`, `dns`                                                                        | `1` when the backend circuit is open, `0` otherwise. Sum it across backends to count open circuits.                                                                       |
| `ferric.proxy.circuit.flapping`                | Gauge     | `backend`, `ip`, `dns`                                                                        | `1` when the backend is flapping, `0` when stable. With multiple addresses, Ferric uses the worst state.                                                                  |
| `ferric.proxy.circuit.half_open_timeouts`      | Counter   | `backend`, `ip`, `dns`                                                                        | Half-open trial requests abandoned before the upstream answered, because the client cancelled, or the pipeline `timeout` or `open_duration` elapsed                                                           |
| `ferric.proxy.failures`                        | Counter   | `http.response.status_code`, `error.type`                                                     | Proxy failures that returned an error before a backend response                                                                                                           |
| `ferric.proxy.dns.cache_hit`                   | Counter   | none                                                                                          | DNS cache hits for strict DNS and SRV lookups                                                                                                                             |
| `ferric.proxy.dns.cache_miss`                  | Counter   | none                                                                                          | DNS cache misses or expiries for strict DNS and SRV lookups                                                                                                               |
| `ferric.proxy.dns.cache_ttl_remaining_seconds` | Gauge     | `aggregation` (`min`, `max`, `avg`)                                                           | Remaining TTL across all DNS cache entries, aggregated                                                                                                                    |
| `ferric.proxy.dns.cache_entries`               | Gauge     | none                                                                                          | Active DNS cache entries                                                                                                                                                  |
| `ferric.proxy.upstream.response_truncated`     | Counter   | `backend`                                                                                     | Upstream responses that ended before the declared Content-Length                                                                                                          |

Every circuit is in one state of `ferric.proxy.circuit.partial_state`, and the other states of its backend have the value 0 unless other circuits are in them. After a reload, a circuit counts in the metrics of the new configuration from the first request that could use the backend. Until then it stays in those of the previous configuration if their target is still in use. About a minute after the reload, circuits that no request has needed, such as those of removed backends, leave the metrics.

> [!note]
> The connection pool and DNS result cache are process wide. Ferric reports `ferric.proxy.pool.*` and `ferric.proxy.dns.cache_*` once for the whole server, and only to an observability backend configured in the global block. A provider configured inside a host block receives that host's per-request proxy metrics, active health check probe metrics, and circuit breaker metrics, but not the process-wide pool and DNS cache metrics.

### Logs

- `ERROR`: Ferric logs a proxy setup error during parsing, or a proxy execution error such as a connection or transport failure.
- `WARN`: active health checks marked an upstream unhealthy.
- `INFO`: an upstream recovered after consecutive successful probes.
- `DEBUG`: Ferric initialized a health check loop for an upstream.

### Structured logs

| Description (summary)                                   | Level | Attributes                                                                                                                                                                                                                                           |
| ------------------------------------------------------- | ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Reverse proxy config error                              | ERROR | `error.message` (string): setup error details                                                                                                                                                                                                        |
| Reverse proxy: `<error type>`                           | ERROR | `error.type` (string): error type classification, `error.message` (string): error details                                                                                                                                                            |
| Upstream marked unhealthy                               | WARN  | `upstream.address` (string): backend server URL, `ferric.proxy.backend_url` (string): backend server URL, `ferric.proxy.backend_unix_path` (string): backend server Unix path, `ferric.proxy.backend_resolved_ip` (string): resolved backend address |
| Upstream recovered                                      | INFO  | `upstream.address` (string): backend server URL, `ferric.proxy.backend_url` (string): backend server URL, `ferric.proxy.backend_unix_path` (string): backend server Unix path, `ferric.proxy.backend_resolved_ip` (string): resolved backend address |
| Initializing health check                               | DEBUG | `ferric.proxy.health.address` (string): backend identifier, `ferric.proxy.health.method` (string): HTTP method, `ferric.proxy.health.uri` (string): health check URI                                                                                 |
| Upstream circuit opened                                 | WARN  | `upstream.address` (string): backend server URL                                                                                                                                                                                                      |
| Upstream circuit closed                                 | INFO  | `upstream.address` (string): backend server URL                                                                                                                                                                                                      |
| Upstream circuit reopened after half-open trial failure | WARN  | `upstream.address` (string): backend server URL                                                                                                                                                                                                      |
| Upstream half-open trial timed out                      | WARN  | `upstream.address` (string): backend server URL                                                                                                                                                                                                      |
| Upstream flapping                                       | WARN  | `upstream.address` (string): backend server URL                                                                                                                                                                                                      |
| Upstream flapping resolved                              | INFO  | `upstream.address` (string): backend server URL, `ferric.proxy.upstream.circuit_state` (string): state of the circuit by then                                                                                                                                                                                                      |
| Upstream circuit transitioned to half-open              | INFO  | `upstream.address` (string): backend server URL, `ferric.proxy.circuit.open_duration_ms`: open duration in milliseconds                                                                                                                              |
| Reverse proxy: closed a silent tunnel | INFO | `ferric.proxy.backend_url` (string): backend server URL, `ferric.proxy.backend_unix_path` (string): backend server Unix path |
| Upstream response truncated                             | WARN  | `ferric.proxy.backend_url` (string): backend server URL, `upstream.bytes_received` (int): bytes received, `upstream.content_length` (int): expected Content-Length                                                                                   |

### Access log fields

The reverse proxy module adds these fields to the HTTP access log line:

| Field                                    | Type   | Description                                                             |
| ---------------------------------------- | ------ | ----------------------------------------------------------------------- |
| `ferric.proxy.backend_url`               | string | Backend URL that served the proxied request.                            |
| `ferric.proxy.backend_resolved_ip`       | string | Resolved IP address of the backend (strict DNS only).                   |
| `ferric.proxy.backend_unix_path`         | string | Unix socket path of the backend, if applicable.                         |
| `ferric.proxy.connection_reused`         | bool   | Whether the module reused a pooled connection.                          |
| `ferric.proxy.retry_count`               | int    | Number of retry attempts (0 if none). Includes same-upstream retries.   |
| `ferric.proxy.same_upstream_retry_count` | int    | Number of same-upstream retries (0 if none).                            |
| `ferric.proxy.circuit_breaker_state`     | string | Circuit breaker state of the backend: `closed`, `open`, or `half_open`. |

### Trace spans

The reverse proxy stage sets these attributes on its `ferric.stage.reverse_proxy` span:

| Attribute                                    | Type   | Description                                                                                                                   |
| -------------------------------------------- | ------ | ----------------------------------------------------------------------------------------------------------------------------- |
| `http.response.status_code`                  | int    | HTTP status code returned by the upstream backend.                                                                            |
| `error.type`                                 | string | Error type on failure, for example `connection_refused` or `timeout`, for trace UI highlighting.                              |
| `ferric.proxy.backend_url`                   | string | URL of the upstream backend selected for the request.                                                                         |
| `ferric.proxy.backend_unix_path`             | string | Unix socket path of the backend, when using Unix sockets.                                                                     |
| `ferric.proxy.connection_reused`             | bool   | Whether the module reused the connection from the pool.                                                                       |
| `ferric.proxy.retry_count`                   | int    | Retry attempts during the request, including same-upstream retries.                                                           |
| `ferric.proxy.same_upstream_retry_count`     | int    | Same-upstream retries during the request.                                                                                     |
| `ferric.proxy.upstream.circuit_state`        | string | Circuit breaker state of the selected backend: `closed`, `open`, or `half_open`.                                              |
| `ferric.proxy.upstream.is_flapping`          | bool   | Whether the selected backend is flapping (its circuit breaker states oscillate quickly).                                      |
| `ferric.proxy.upstream.slow_start`           | bool   | Whether the selected backend is in slow-start after a circuit breaker recovery. Present only when `slow_start` is configured. |
| `ferric.proxy.upstream.health_status`        | string | Active health check status of the selected backend: `healthy` or `unhealthy`. Present only when health checks are configured. |
| `ferric.proxy.upstream.consecutive_failures` | int    | Consecutive health check failures for the selected backend. Present only when health checks are configured.                   |
| `ferric.proxy.upstream.active_connections`   | int    | Approximate active connections to the selected backend at routing time.                                                       |

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

### TLS verification

- `proxy { no_verification }`: disable TLS certificate checks for HTTPS upstreams only in testing or tightly controlled internal networks.
- `active_check { no_verification }`: disable TLS checks on health check probes only for strictly internal endpoints.

### Upstream SSRF risk

- Upstream with `request.header.*`, `request.cookie.*`, `request.uri*` or `request.path_info` before the path of the URL: the client chooses the server (SSRF). Use a fixed upstream, or variables that the client does not control.
- Upstream with `request.host` outside a block for one name: under `*`, a wildcard, an IP address or in the global block, the client chooses the name. Use a host block for each name.
