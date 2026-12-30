---
title: "Configuration: StatsD metrics"
description: "Send Ferric metrics to a StatsD server over UDP, with optional DogStatsD extensions."
---

The `observability-statsd` module sends Ferric metrics to a StatsD server over UDP. It supports the [StatsD protocol](https://github.com/statsd/statsd) and optional [DogStatsD extensions](https://docs.datadoghq.com/developers/dogstatsd/), which you enable with `datadog`.

## Directives

```ferric
example.com {
    observability {
        provider statsd
        host 127.0.0.1
        port 8125
        prefix myapp
        datadog
    }
}
```

| Directive  | Arguments    | Description                                                             | Default       |
| ---------- | ------------ | ----------------------------------------------------------------------- | ------------- |
| `provider` | `"statsd"`   | Selects the StatsD provider. Required.                                  | none          |
| `host`     | `<hostname>` | Hostname or IP address of the StatsD server.                            | `"127.0.0.1"` |
| `port`     | `<number>`   | UDP port of the StatsD server, from 1 to 65535.                         | `8125`        |
| `prefix`   | `<string>`   | Prefix for every metric name, separated by a `.`.                       | none          |
| `datadog`  | `[bool]`     | Enable DogStatsD extensions: metric tags and the histogram type. Without a value, it is on. | `false` |
| `baggage`  | `{ ... }`    | Promote W3C Baggage keys into DogStatsD tags.                           | none          |

Ferric sends each metric as a separate UDP datagram and does not wait for acknowledgments. A missing or slow StatsD server does not slow down Ferric.

After a configuration reload, Ferric sends the metrics collected so far to their server. After that, it sends metrics only to the servers in the new configuration. Requests that are still running at the reload are counted if their server is one of them, and not counted otherwise.

> [!note]
> UDP is a best-effort protocol. Ferric notices only some failures, such as a host name without an address or a closed port. It reports them in its own log, at most once a minute for each reason. After a host name could not be resolved, Ferric drops the metrics for this server and tries again after 10 seconds. When Ferric stops, it sends the metrics that are still queued, and waits up to 5 seconds for that. Monitor the StatsD server health separately.

`host` and `prefix` can have variables of the environment, such as `"{{env.STATSD_HOST}}"`. A variable without a value is a configuration error.

## Metric name prefixes

`prefix` prepends a namespace and a `.` to every metric name. This separates services that share one StatsD server. With `prefix myapp`, the metric `ferric.http.server.request_count` becomes `myapp.ferric.http.server.request_count`.

Without `prefix`, the module sends metric names unchanged. Ferric metric names already start with `ferric.`, so you usually do not need a prefix.

> [!note]
> The prefix must not contain the StatsD reserved characters `:`, `|`, `#`, or `@`.

## Metric type mapping

Ferric maps its OpenTelemetry-style metric events to StatsD types:

| Ferric metric type | StatsD type | Value semantics                   |
| ------------------ | ----------- | --------------------------------- |
| `Counter`          | `c`         | Increment delta                   |
| `Gauge`            | `g`         | Absolute value                    |
| `UpDownCounter`    | `g`         | Absolute value, every 10 seconds  |
| `Histogram`        | `ms` or `h` | Single observation                |

The values of an `UpDownCounter` are [levels](/docs/configuration/observability/metrics#levels). A StatsD server keeps the last value of a gauge, so Ferric sends `0` once when a level is gone, for example that of a removed backend. Without `datadog` there are no tags, so the gauge is the sum over all attributes.

Histogram metrics become timers with the `ms` type. When the metric unit is seconds, the module converts the value to milliseconds, which matches the StatsD timer convention.

With `datadog`, histograms use the DogStatsD histogram type `h` instead of `ms`. The module does not convert the unit in Datadog mode because DogStatsD applies its own histogram aggregation.

## Datadog extensions

`datadog` enables two extensions:

- Metric tags. The module renders metric attributes as DogStatsD tags, for example `|#ferric.host:localhost,http.response.status_code:200`. Control plane metadata keys use the `ferric_control_plane_` prefix.
- Histogram metric type. Histograms use the DogStatsD type `h`.

Tag names and values are sanitized for DogStatsD syntax. The reserved characters `,`, `#`, `:`, and `|` become `?`, which prevents a client from adding tags or other datagram fields.

Without `datadog`, the module adds no tags and sends all histograms as `ms` timers.

## Baggage promotion

The `baggage` sub-directive promotes W3C Baggage keys into DogStatsD tags. Use it to add request-scoped context, such as tenant IDs or user roles, without custom instrumentation. Promoted keys are emitted only when `datadog` is enabled, because vanilla StatsD has no tag syntax.

```ferric
example.com {
    observability {
        provider statsd
        datadog

        baggage {
            key tenant.id {
                attribute tenant.id
                max_distinct 100
            }
        }
    }
}
```

Each `key` entry configures one baggage key:

| Directive      | Arguments           | Description                                                                           | Default                 |
| -------------- | ------------------- | ------------------------------------------------------------------------------------- | ----------------------- |
| `key`          | `<string>`          | W3C Baggage key to extract. Required.                                                 | none                    |
| `attribute`    | `<string>`          | DogStatsD tag name.                                                                   | same as the baggage key |
| `max_distinct` | `<number> \| false` | Maximum distinct tag values before dropping. Prevents high-cardinality tag explosion. `false` means no limit. A negative number is a configuration error. | 100                     |

If two keys have the same `attribute`, the first one in the configuration that the client sends is used, with its own `max_distinct`.

> [!warning]
> Tags with high-cardinality values can reduce performance in the receiving backend. Always set `max_distinct` on baggage keys with unbounded values, such as user IDs or request IDs. Values above the cap are dropped.

## Example

```ferric
example.com {
    observability {
        provider statsd
        host statsd.internal.example.com
        port 8125
        prefix web
    }
}
```

This configuration sends metrics such as `web.ferric.http.server.request_count:1|c` to `statsd.internal.example.com:8125`.

## See also

- [Metrics](/docs/configuration/observability/metrics): metrics that Ferric emits
- [DogStatsD extensions](https://docs.datadoghq.com/developers/dogstatsd/): tag and histogram syntax
