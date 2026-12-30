---
title: "Configuration: abuse protection"
description: "Temporary IP bans for clients that exceed abuse thresholds."
---

`abuse_protection` bans an IP address for a fixed time when it exceeds a threshold. Ferric counts abuse events from rate limiting, basic authentication, error responses, and custom `abuse_event` rules. Bans live in memory and expire on their own.

```ferric
example.com {
    abuse_protection {
        ban_duration "15m"
        log_rejections

        rate_limit_threshold {
            events 5
            window "300s"
        }

        brute_force_threshold {
            events 3
            window "120s"
        }
    }
}
```

Place the `abuse_protection` block inside an HTTP host block. A host block can have only one. A bare `abuse_protection` enables it with defaults.

| Nested directive        | Arguments                 | Description                                   | Default              |
| ----------------------- | ------------------------- | --------------------------------------------- | -------------------- |
| `ban_duration`          | `<duration>`              | How long to ban an IP.                        | `"15m"` (15 minutes) |
| `rate_limit_threshold`  | block                     | Ban after N rate limit events in the window.  | 5 in 300s            |
| `brute_force_threshold` | block                     | Ban after N brute force failures in the window. | 3 in 120s          |
| `custom_threshold`      | block                     | Ban after N custom events in the window.      | none                 |
| `error_rate_threshold`  | block                     | Ban after N error responses in the window.    | none                 |
| `allowlist`             | `<string> [<string> ...]` | IP addresses or CIDR ranges exempt from bans. | none                 |
| `log_rejections`        | `[bool]`                  | Per-request ban rejection debug logs.         | `false`              |

`ban_duration` and `window` must be from 1 second to 100 years. A threshold directive without a block is a configuration error. You can repeat a threshold directive, for example with a short and a long window. Ferric bans an IP when any of them is reached.

You can specify `allowlist` more than once. Ban starts and expirations always log. Per-request rejections stay quiet by default because a ban wave would flood the log. Set `log_rejections` to get `DEBUG` rejection logs, and watch the `ferric.abuseban.rejected` counter for rejection volume.

## Threshold blocks

`rate_limit_threshold`, `brute_force_threshold`, and `custom_threshold` share the same shape. A threshold fires when the event count inside the window reaches `events`. Ferric bans the IP immediately.

| Nested directive | Arguments    | Description                            |
| ---------------- | ------------ | -------------------------------------- |
| `events`         | `<int>`      | Events needed to trigger a ban. Required. |
| `window`         | `<duration>` | Time window for counting events. Required. |

### Error rate threshold

`error_rate_threshold` bans clients that produce many error responses, such as vulnerability scanners.

| Nested directive | Arguments                 | Description                              | Default |
| ---------------- | ------------------------- | ---------------------------------------- | ------- |
| `events`         | `<int>`                   | Error responses needed to trigger a ban. | 50      |
| `window`         | `<duration>`              | Time window for counting errors.         | `"60s"` |
| `status_codes`   | `<string> [<string> ...]` | Status codes that count as errors.       | `"404"` |

```ferric
example.com {
    abuse_protection {
        error_rate_threshold {
            events 10
            window "60s"
            status_codes "404" "403"
        }
    }
}
```

This configuration bans an IP after 10 responses with status 404 or 403 within 60 seconds.

The answer of a [`status`](/docs/configuration/routing/response) rule does not count, because you chose its code. A maintenance page with `status 503` bans nobody.

### Tune the thresholds

These thresholds ban an IP for 30 minutes after 3 rate limit events in 60 seconds, or after 2 brute force failures in 120 seconds.

```ferric
example.com {
    abuse_protection {
        ban_duration "30m"

        rate_limit_threshold {
            events 3
            window "60s"
        }

        brute_force_threshold {
            events 2
            window "120s"
        }
    }
}
```

### Exempt trusted clients

```ferric
example.com {
    abuse_protection {
        allowlist "10.0.0.0/8" "192.168.1.1"
    }
}
```

Ferric never bans an IP in the `allowlist`, even when it exceeds a threshold. Use this for internal networks, monitoring systems, and other trusted infrastructure. An IPv4-mapped IPv6 address or range such as `::ffff:192.0.2.0/120` counts as the IPv4 one, here `192.0.2.0/24`.

### Disable abuse protection

```ferric
example.com {
    abuse_protection false
}
```

## `abuse_event`

`abuse_event <name>` registers a custom abuse event. The name is a label for the event, and all custom events count toward the `custom_threshold` block.

```ferric
example.com {
    abuse_protection {
        custom_threshold {
            events 5
            window "300s"
        }
    }

    match WORDPRESS_SCAN {
        request.uri.path ~ r"/wp-(?:admin|login)(?:.php$|/|$)"
    }

    if WORDPRESS_SCAN {
        abuse_event wordpress_scan # <-- register WordPress scanning
    }
}
```

Place `abuse_event` inside an HTTP host block. Use it to protect a site from automated scanners, or to build a honeypot inside Ferric.

## Behavior

### Event tracking

Ferric tracks events per IP address and per event type:

- Rate limit events: emitted by the rate limiting module when a client exceeds its limit.
- Brute force events: emitted by the basic authentication module after repeated failed logins.
- Custom events: emitted by other modules or by `abuse_event`.
- Error rate events: counted by the abuse protection module after the pipeline completes, when the final status code matches `status_codes`. For example, 404 and 403. A request that the client cancels before it has a response counts as `499`.

Events sit in a sliding window. When the count inside the window reaches the threshold, Ferric bans the IP.

A request counts at most once for each kind of event and each list of `status_codes`, also when a `handle_error` block handles it again. Ferric checks for a ban again before that block runs, but a request that causes a ban still gets its answer. A threshold that only the block has counts the request, too.

### Ban mechanics

Bans have these properties:

- Fixed duration, set by `ban_duration`. The ban duration is independent from the event counting window.
- Expiry by TTL. No background eviction task is needed. Ferric removes and reports an expired ban, also of a client that never returns, with the next request to a host with abuse protection. One request reports up to 32 bans, and later requests report the rest.
- Per-IP and per-event-type tracking. One IP can have separate counts and bans for each event type.
- Memory only. Bans do not survive a server restart.

> [!warning]
> You cannot lift a ban manually. Wait for it to expire.

If Ferric bans your own IP immediately, check the thresholds. `events 1`, `events 2`, or a short `window` such as 10 seconds are easy to trip. Increase `events` to require more violations, or lower `ban_duration` to shorten the ban.

### Allowlist behavior

The allowlist check runs before the ban check. Matching IPs skip ban checks entirely.

## Observability

### Metrics

| Metric                        | Type    | Attributes                                                                 | Description                       |
| ----------------------------- | ------- | -------------------------------------------------------------------------- | --------------------------------- |
| `ferric.abuseban.rejected`    | Counter | `ferric.abuseban.reason` (`rate_limit`, `brute_force`, `error_rate`, `custom`) | Requests rejected by an IP ban.   |
| `ferric.abuseban.triggered`   | Counter | `ferric.abuseban.reason` (`rate_limit`, `brute_force`, `error_rate`, `custom`) | Requests that triggered a ban.    |
| `ferric.abuseban.expired`     | Counter | `ferric.abuseban.reason` (`rate_limit`, `brute_force`, `error_rate`, `custom`) | Bans that expired.                |
| `ferric.abuseban.active_bans` | Gauge   | none                                                                       | Current number of active bans.    |

### Logs

| Event          | Level | Attributes                                                                                                   |
| -------------- | ----- | ------------------------------------------------------------------------------------------------------------ |
| Ban rejection  | DEBUG | `client.address`, `ferric.abuseban.reason`, `ferric.abuseban.remaining_secs`. Only when `log_rejections` is set. |
| Ban triggered  | WARN  | `client.address`, `ferric.abuseban.reason`                                                                   |
| Ban expired    | INFO  | `client.address`, `ferric.abuseban.reason`                                                                   |

`ferric.abuseban.reason` is `rate_limit`, `brute_force`, `error_rate` or `custom` (from `custom_threshold`), depending on the source. The message of the log has the details, such as the limit. `ferric.abuseban.remaining_secs` counts the seconds left on the ban. `client.address` holds the client IP address.

### Access log fields

| Field                            | Type   | Description                                  |
| -------------------------------- | ------ | -------------------------------------------- |
| `ferric.abuseban.action`         | string | `skip` (not banned) or `rejected` (banned).  |
| `ferric.abuseban.reason`         | string | Ban reason. Set on rejection only.           |
| `ferric.abuseban.remaining_secs` | int    | Seconds remaining on the ban. Rejection only. |

### Trace spans

The abuse protection stage sets these attributes on its `ferric.stage.abuse_protection` span.

| Attribute                        | Type   | Description                                                            |
| -------------------------------- | ------ | ---------------------------------------------------------------------- |
| `ferric.abuseban.action`         | string | `skip` (not banned) or `rejected` (banned).                            |
| `ferric.abuseban.reason`         | string | Ban reason, when rejected.                                             |
| `ferric.abuseban.remaining_secs` | int    | Remaining ban duration in seconds, when rejected.                      |
| `error.type`                     | string | `ip_banned` when Ferric rejects the request. Highlights the span in the trace UI. |

## Best practices

`ferric doctor` reports these checks for directives on this page.

- `abuse_protection false`: disabling IP banning removes a layer of protection against repeated abuse. Keep it enabled unless another layer handles abusive clients.
- `allowlist` with a wildcard: exempting every source address applies only to known trusted clients.

## See also

- [Rate limiting](/docs/configuration/content/rate-limit)
- [HTTP basic authentication](/docs/configuration/security/basic-auth)
- [Routing and URL processing](/docs/configuration/routing/url-processing)
