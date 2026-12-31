---
title: "Configuration: rate limiting"
description: "Token bucket rate limits per IP address, URI, or request header, with an optional Valkey backend."
---

`rate_limit` limits requests with token buckets. A client that exceeds the limit gets `429 Too Many Requests` with a `Retry-After` header.

```ferric
example.com {
    rate_limit {
        rate 100
        burst 50
        key remote_address
        deny_status 429
        bucket_ttl 600
        max_buckets 100000
    }

    location /api {
        rate_limit {
            rate 10
            burst 5
            key remote_address
            log_rejections
        }
    }
}
```

You can define several `rate_limit` blocks to apply several rules at once, for example one per IP and one per API key.

| Nested directive | Arguments  | Description                                                       | Default          |
| ---------------- | ---------- | ----------------------------------------------------------------- | ---------------- |
| `rate`           | `<int>`    | Sustained requests per second. Required.                          | none             |
| `burst`          | `<int>`    | Extra tokens above `rate`. Capacity is `rate + burst`.            | `0`              |
| `key`            | `<string>` | Bucket key. See key types below.                                  | `remote_address` |
| `deny_status`    | `<int>`    | Status code when the limit is exceeded.                           | `429`            |
| `bucket_ttl`     | `<duration>` | Time before Ferric removes an unused bucket, at least 1 second. A number is in seconds. | `600`            |
| `max_buckets`    | `<int>`    | Maximum buckets per rule. Prevents memory exhaustion.             | `100000`         |
| `zone`           | `<string>` | Named zone shared across hosts.                                   | none             |
| `throttle`       | `<bool>`   | Delay requests instead of rejecting them when the bucket is empty. | `false`          |
| `log_rejections` | `[bool]`   | Per-request rejection debug logs.                                 | `false`          |

A `rate_limit` without a block, or with an argument, is a configuration error. So is a block without `rate`, except a global one that only names a `zone`.

Without `log_rejections`, Ferric logs only the first rejection for a key, then at most one per minute. Ferric tracks up to 10,000 keys for this. While that many keys were logged within the last minute, rejections of further keys are not logged, but the metrics still count them.

## Key types

| Value                   | Bucket key                                                          |
| ----------------------- | ------------------------------------------------------------------- |
| `remote_address`        | Client IP address. This is the default.                             |
| `uri`                   | Request URI path.                                                   |
| `request.header.<name>` | Value of a request header, for example `request.header.X-Api-Key`.  |

Every value of a header has its own bucket, also an empty one and one that is not valid text. In logs, bytes outside printable ASCII appear as escapes such as `\xff`.

If a request has the header several times, it needs a token from the bucket of each different value, because the backend may use any of them. If one of the buckets is empty, the request is refused and uses no tokens. Requests with more than 3 different values share one bucket.

> [!warning]
> Don't use `request.header.X-Forwarded-For` or `request.header.Forwarded` to limit each client. Clients can send these headers themselves, and some proxies add their own line, which is the same for all clients, so that all of them share one limit. Set [`client_ip_from_header`](/docs/configuration/server/host#client-ip-from-forwarded-headers) with the address of the proxy as `trusted_proxy`, and use `key remote_address`. Ferric logs a warning for these two headers.

A request without the header skips the rule. Clients decide which headers they send, so add a second `rate_limit` block with `key remote_address` to limit requests without the header too:

```ferric
example.com {
    rate_limit {
        rate 50
        key request.header.X-Api-Key
    }
    rate_limit {
        rate 100
        key remote_address
    }
}
```

## Behavior

By default Ferric keeps rate limit state in memory, per server instance. For shared state across instances, configure a `rate_limit_backend` block with `type valkey`.

### Token bucket algorithm

Each key gets its own bucket:

- Capacity is `rate + burst` tokens, and the bucket starts full.
- Ferric refills `rate` tokens per second, lazily on each request.
- Each request consumes one token. If a `handle_error` block handles it again, a limit that already checked the request gives the same answer and takes no other token. Two equal rules in the same zone, such as a global rule and one of the host, also take only one. A limit that only this block has still applies.

When the bucket is empty, Ferric rejects the request with `deny_status`. The response carries `Retry-After` with the number of seconds to wait.

### Bucket eviction

A bucket without activity for longer than `bucket_ttl` is stale. Ferric removes stale buckets when a rule has reached `max_buckets` and a new key needs a place, usually a few of them for each such request. If many buckets that seemed old were used again in the meantime, one request looks at up to 10,000 of them, and the next one goes on from there.

`max_buckets` is a hard upper limit per rule. At the limit, Ferric rejects requests with a new key until a bucket is stale. Requests whose key has a bucket are not affected. `max_buckets` applies only to the in-memory backend. Valkey keys expire through `bucket_ttl`.

### Distributed backend with Valkey

`rate_limit_backend` is a sibling of `rate_limit`, not a nested directive. A host or location without its own block inherits the global block. Without any block, Ferric uses the in-memory backend.

A named host does not inherit `rate_limit_backend` from the wildcard `*` host. It still inherits the global block.

```ferric
{
    rate_limit_backend {
        type valkey
        url valkey://127.0.0.1:6379/0
        key_prefix "ferric:rl:"
        timeout 200
        fail_open
    }
}

example.com {
    rate_limit {
        rate 100
        burst 50
        key remote_address
    }
}
```

| Nested directive | Arguments    | Description                                                                 | Default      |
| ---------------- | ------------ | --------------------------------------------------------------------------- | ------------ |
| `type`           | `<string>`   | `memory` or `valkey`.                                                       | `memory`     |
| `url`            | `<string>`   | URL of the Valkey server. Required for `type valkey`.                       | none         |
| `key_prefix`     | `<string>`   | Prefix for every Valkey key. Zone, rule fingerprint, and user key are appended. | `ferric:rl:` |
| `timeout`        | `<duration>` | Valkey timeout for each check in milliseconds, or a duration string such as `"2s"`. Must be above zero. | `200`        |
| `fail_open`      | `<bool>`     | Allow (`true`) or deny (`false`) requests on Valkey errors.                 | `true`       |

`url` has the form `valkey://user:password@host:port/database`, or `valkeys://` for [TLS](#tls-to-valkey). Only the host is required. Without a port, Ferric uses 6379, and without a database, 0. Without a user, the password is the one of the default user. Write special characters in the user and the password percent-encoded, such as `%40` for `@`. Other URLs, also those with a query, are a configuration error.

#### TLS to Valkey

A URL with `valkeys://` instead of `valkey://` uses TLS. Without it, passwords and client addresses go over the network in the clear, so use it unless Valkey runs on the same machine.

```ferric
{
    rate_limit_backend {
        type valkey
        url "valkeys://ferric:secret@valkey.internal:6379/0"
        ca /etc/ferric/valkey-ca.pem
        cert /etc/ferric/valkey-client.pem
        key /etc/ferric/valkey-client.key
    }
}
```

| Nested directive | Arguments | Description                                                                                   | Default                                    |
| ---------------- | --------- | --------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `ca`             | `<path>`  | PEM file with the certificate authorities that the certificate of the server must come from.  | The authorities of the operating system    |
| `cert`           | `<path>`  | PEM file with the client certificate that Ferric shows to the server. Needs `key`.            | none                                       |
| `key`            | `<path>`  | PEM file with the key of the client certificate. Needs `cert`.                                | none                                       |

The certificate of the server must be valid for the host in the URL. This check can't be turned off. Valkey asks for a client certificate by default (`tls-auth-clients yes`), so set `cert` and `key` or change that setting.

As everywhere in Ferric, connections use TLS 1.3 with a post-quantum key exchange. Valkey supports this if it is built with OpenSSL 3.5 or later, as in the official `valkey/valkey:9-alpine` image.

Ferric reads the files when it loads the configuration, and refuses the configuration if one can't be used. After a reload with other certificates in the files, it opens a new connection.

#### Behavior of the backend

Each check of a rule has its own `timeout`, so a request with several rules can take longer in total while Valkey is slow. After the first check that times out, Ferric doesn't ask Valkey for the remaining rules of the request, and `fail_open` decides about them. A Valkey server that hangs thus delays a request only once.

If the server then gives no answer for 3 seconds, Ferric opens a new connection in the background, uses it once Valkey answers on it, and logs a warning. After a failover behind the same address, the limits thus work again within a few seconds.

Valkey Cluster is not supported without a proxy, because Ferric doesn't follow the slots of a cluster: a rule can then fail, and with `fail_open`, which is on by default, its requests pass without a limit.

Valkey uses the same token bucket rules as memory, through an atomic Lua script: capacity `rate + burst`, refill `rate` per second, and key TTL `bucket_ttl`. The script uses the clock of the Valkey server, so the clocks of the Ferric instances don't need to match.

If you restrict the Valkey user with an ACL, allow it to use the keys under `key_prefix` and the commands `EVALSHA`, `SCRIPT LOAD`, `HMGET`, `HSET`, `PEXPIRE` and `TIME`, and `SELECT` if the URL has a database.

All requests share one connection to a server. While a server is down or refuses the sign-in, Ferric tries to connect at most twice per second, and requests in between don't wait for it.

At startup and after a reload, Ferric runs the script for the limits once on each Valkey server, with the key `check` under `key_prefix`. If that fails, it logs an error that says that rate limits don't work. The server starts anyway, and the limits work as soon as Valkey runs the script.

`fail_open true`, the default, favors availability. Traffic is allowed during a Valkey outage. For high-security endpoints such as login, set `fail_open false`. Either way, Ferric emits `ferric.ratelimit.backend_errors` and a `WARN` log on backend failures.

With `throttle true` over Valkey, Ferric sleeps once for `Retry-After`, capped at 30 seconds, and retries once. Memory throttling can wait longer through the bucket.

Override the backend for one location:

```ferric
example.com {
    rate_limit_backend {
        type valkey
        url valkey://127.0.0.1:6379/0
    }

    rate_limit {
        rate 100
        burst 50
    }

    location /internal {
        rate_limit_backend {
            type memory
        }

        rate_limit {
            rate 1000
            burst 100
        }
    }
}
```

### Per-location limits

A `rate_limit` block inside a `location` applies only to requests that match that path. Ferric evaluates host rules and location rules. A request must pass all of them.

### Rate limit zones

By default each host has its own buckets. A zone lets several hostnames share buckets, or lets a host opt out of a global zone.

Zone resolution order:

1. The host `rate_limit` block has `zone name`. The host joins the named zone.
2. The host has its own `rate_limit` block without `zone`, and a global zone exists. The host gets a per-host zone and opts out of the global zone.
3. A global `rate_limit` block exists without `zone` blocks. All hosts without an explicit zone share the global zone.
4. None of the above apply. Each host gets a per-host zone.

Zones never share buckets, even if a named zone has the name of a host or is called `global`.

All rules of a host use one zone. If the rules of a block have several zone names, the first one counts, and `ferric doctor` reports the others.

Global zone. Both hosts share one pool, keyed by client IP.

```ferric
{
    rate_limit {
        rate 10
        burst 5
        key remote_address
    }
}

example.com {
    rate_limit {
        rate 10
        burst 5
        key remote_address
    }
}

api.example.com {
    rate_limit {
        rate 50
        burst 10
        key remote_address
    }
}
```

Named zone. Both hosts join `api` and share buckets.

```ferric
{
    rate_limit {
        zone api
    }
}

api.example.com {
    rate_limit {
        zone api
        rate 50
        burst 10
        key remote_address
    }
}

api-v2.example.com {
    rate_limit {
        zone api
        rate 50
        burst 10
        key remote_address
    }
}
```

Opt out of a global zone. `internal.example.com` has its own `rate_limit` block, so it gets a per-host zone. `example.com` keeps using the global zone.

```ferric
{
    rate_limit {
        rate 10
        burst 5
        key remote_address
    }
}

example.com {
    # Inherits global zone
}

internal.example.com {
    rate_limit {
        rate 100
        burst 20
        key remote_address
    }
    # Has its own rate_limit block, which uses per-host zone (opting out of global)
}
```

### Configuration reload

In-memory buckets survive a configuration reload if their rule still exists, with the same `rate`, `burst`, `key`, `bucket_ttl` and `max_buckets`. Ferric drops the buckets of other rules, and closes connections to Valkey that the new configuration does not use. A configuration that Ferric refuses changes nothing. Valkey-backed buckets survive reloads because they live in Valkey and expire through `bucket_ttl`.

## Examples

Basic IP-based limit: 15 requests burst, then 10 per second for each IP.

```ferric
example.com {
    rate_limit {
        rate 10
        burst 5
        key remote_address
    }
}
```

API key limit: 150 requests burst, then 50 per second for each key.

```ferric
api.example.com {
    rate_limit {
        rate 50
        burst 100
        key request.header.X-Api-Key
    }
}
```

## Observability

### Metrics

| Metric                            | Type    | Attributes                                                                                                        | Description                                                          |
| --------------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `ferric.ratelimit.allowed`        | Counter | `ferric.ratelimit.zone`, `ferric.ratelimit.key_type` (`ip`, `header`, `uri`), `ferric.ratelimit.backend`          | Requests that passed rate limiting.                                  |
| `ferric.ratelimit.rejected`       | Counter | `ferric.ratelimit.zone`, `ferric.ratelimit.key_type` (`ip`, `header`, `uri`), `ferric.ratelimit.backend`          | Requests rejected by empty buckets or a registry at capacity.        |
| `ferric.ratelimit.throttled`      | Counter | `ferric.ratelimit.zone`, `ferric.ratelimit.key_type` (`ip`, `header`, `uri`), `ferric.ratelimit.backend`          | Requests delayed by throttling.                                      |
| `ferric.ratelimit.backend_errors` | Counter | `ferric.ratelimit.zone`, `ferric.ratelimit.key_type`, `ferric.ratelimit.backend`                                  | Backend errors, such as Valkey unavailable or a timeout.              |

`ferric.ratelimit.zone` is `global` for the shared zone, the zone name for named zones, and the hostname for per-host zones. `ferric.ratelimit.backend` is `memory` or `valkey`.

### Logs

- `INFO`: the first rejection for a key, then at most one per minute while the key stays over limit. The raw key is omitted because it can identify a client. The `ferric.ratelimit.rejected` counter shows rejection volume.
- `DEBUG`: per-request `Rate limit bucket exhausted` logs, only with `log_rejections`.
- `WARN`: the registry reaches `max_buckets` and applies backpressure.
- `WARN`: the Valkey backend errors (`Rate limit backend error`). Fail-open allows the request, fail-closed denies it.

| Event                       | Level | Attributes                                                                                                                                         |
| --------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Rate limit rejecting key    | INFO  | `ferric.ratelimit.zone` (string), `ferric.ratelimit.key_type` (`ip`, `uri`, `header`), `ferric.ratelimit.backend` (string), `ferric.ratelimit.limit` (int). |
| Rate limit bucket exhausted | DEBUG | `ferric.ratelimit.zone` (string), `ferric.ratelimit.key` (string), `ferric.ratelimit.key_type` (`ip`, `uri`, `header`). Only with `log_rejections`.     |

### Access log fields

| Field                               | Type   | Description                                          |
| ----------------------------------- | ------ | ---------------------------------------------------- |
| `ferric.ratelimit.result`           | string | `allowed` or `rejected`.                             |
| `ferric.ratelimit.zone`             | string | Rate limit zone identifier.                          |
| `ferric.ratelimit.retry_after_secs` | int    | Seconds until the next allowed request. Rejection only. |

### Trace spans

The rate limit stage sets these attributes on its `ferric.stage.rate_limit` span.

| Attribute                           | Type   | Description                                                       |
| ----------------------------------- | ------ | ----------------------------------------------------------------- |
| `ferric.ratelimit.result`           | string | `allowed`, `throttled`, or `rejected`.                            |
| `ferric.ratelimit.zone`             | string | Rate limit zone name.                                             |
| `ferric.ratelimit.key_type`         | string | Key extractor type: `ip`, `uri`, or `header`.                     |
| `ferric.ratelimit.backend`          | string | Backend type: `memory` or `valkey`.                                |
| `ferric.ratelimit.limit`            | int    | Configured rate limit in requests per second.                     |
| `ferric.ratelimit.retry_after_secs` | int    | Seconds until the bucket is available. Rejection only.            |
