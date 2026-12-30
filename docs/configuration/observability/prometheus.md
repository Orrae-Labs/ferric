---
title: "Configuration: Prometheus metrics"
description: "Export Ferric metrics in Prometheus format over an HTTP endpoint."
---

The `observability-prometheus` module serves Ferric metrics in Prometheus format over HTTP. Prometheus, Grafana, and other OpenMetrics-compatible systems can scrape the endpoint.

## Directives

```ferric
example.com {
    observability {
        provider prometheus
        endpoint_listen 127.0.0.1:8889
        endpoint_format text
        endpoint_auth_token my-scrape-token
    }
}
```

| Directive                    | Arguments          | Description                                                        | Default                        |
| ---------------------------- | ------------------ | ------------------------------------------------------------------ | ------------------------------ |
| `provider`                   | `"prometheus"`     | Selects the Prometheus provider. Required.                         | none                           |
| `endpoint_listen`            | `<socket_address>` | IP address and port for scrape requests.                           | `"127.0.0.1:8889"`             |
| `endpoint_format`            | `<format>`         | Output format: `"text"` or `"protobuf"`.                           | `"text"`                       |
| `endpoint_native_histograms` | `[bool]`           | Add native exponential histograms. Needs `endpoint_format protobuf`. | `false`                        |
| `endpoint_auth_token`        | `<token>`          | Require `Authorization: Bearer <token>` on scrape requests.        | none (authentication disabled) |

`endpoint_auth_token` accepts `{{env.NAME}}`, for example `endpoint_auth_token "{{env.METRICS_TOKEN}}"`. A token that is missing, blank, or names an unset variable is a configuration error, so the endpoint never starts without the authentication you asked for. Set the variable for `ferric validate` and `ferric doctor` too.

Several `observability` blocks can use the same `endpoint_listen`, for example one block per host. They share one listener, so all of them must have the same `endpoint_auth_token`, `endpoint_format` and `endpoint_native_histograms`, or all must omit it. Anything else is a configuration error. The `baggage` block can differ, and applies to the metrics of its own `observability` block.

A configuration reload closes the open connections of the endpoint, after at most 5 seconds if a response is in progress. A scraper with an old token therefore loses access at the reload.

The metrics of an endpoint go on after a reload if the new configuration has an endpoint with the same `endpoint_listen`, whatever its other settings are. Only the histograms start again if `endpoint_native_histograms` changes. Requests that are still running at the reload are counted as well.

The counters and histograms of a new address start at zero. Its gauges start with the next value that Ferric reports. The [levels](/docs/configuration/observability/metrics#levels), such as `process_memory_usage_bytes`, are right with the first scrape.

Ferric opens the endpoints when the configuration starts, before the first request.

If Ferric cannot listen on the address, for example because another program uses the port, it does not start. A reload with such an address is refused.

### Socket address format

`endpoint_listen` takes an IP address with a port. Anything else, such as a host name or only a port, is a configuration error:

- IPv4: `"127.0.0.1:8889"`
- IPv6: `"[::1]:8889"`
- All IPv4 or all IPv6 addresses: `"0.0.0.0:8889"`, `"[::]:8889"`

> [!warning]
> Binding to `0.0.0.0` or `[::]` exposes the metrics endpoint to all network interfaces. Bind to localhost (`127.0.0.1` or `::1`), restrict access with firewall rules, or place Ferric behind an authenticated reverse proxy.

### Native histograms

Set `endpoint_native_histograms` and `endpoint_format "protobuf"` to include native exponential histogram data alongside classic bucket histograms. Native histograms give high-resolution percentiles from 1ms to 100s without manual bucket allocation.

Text format exposes classic bucket histograms only. Each histogram uses the bucket boundaries its metric defines, such as the request duration buckets in the example below, or default boundaries from 0.005 to 10 when it defines none. The OpenMetrics text format does not support native histograms, so `endpoint_native_histograms` with it is a configuration error.

> [!note]
> Native histograms require Prometheus 2.40+ or a compatible client. Older Prometheus versions ignore the native histogram data and use the classic buckets.

### Metric exemplars

When a request has an active trace context, the Prometheus module attaches exemplars to counter and histogram observations. An exemplar links a metric observation to a specific trace, so you can move from a metric spike to the request that caused it.

Each exemplar contains:

- `trace_id`: the W3C trace ID of the request
- `span_id`: the W3C span ID of the request

Counters carry exemplars by default. Histograms carry exemplars when `endpoint_native_histograms` is `false` (the default). Native histograms and exemplars are mutually exclusive in the Ferric Prometheus module.

> [!note]
> In OpenMetrics text format, exemplars appear as comments at the end of the metric line. The protobuf format supports them natively. Prometheus 2.26+ and Grafana can display exemplars for trace-to-metric correlation.

### Baggage promotion

The `baggage` sub-directive promotes W3C Baggage keys into Prometheus metric labels. Use it to add request-scoped context, such as tenant IDs or user roles, without custom instrumentation.

```ferric
example.com {
    observability {
        provider prometheus

        baggage {
            key tenant.id {
                attribute tenant.id
                max_distinct 100
            }
        }
    }
}
```

An `observability` block can have one `baggage` block. Each `key` entry configures one baggage key:

| Directive      | Arguments           | Description                                                                               | Default                 |
| -------------- | ------------------- | ----------------------------------------------------------------------------------------- | ----------------------- |
| `key`          | `<string>`          | W3C Baggage key to extract. Required.                                                     | none                    |
| `attribute`    | `<string>`          | Prometheus label name. See [Metric naming](#metric-naming).                               | same as the baggage key |
| `max_distinct` | `<number> \| false` | Maximum distinct label values before dropping. Prevents high-cardinality label explosion. `false` means no limit. A negative number is a configuration error. | 100                     |

> [!warning]
> High-cardinality labels can reduce performance and increase memory use in Prometheus. Always set `max_distinct` on baggage keys with unbounded values, such as user IDs or request IDs. Values above the cap are dropped.

## Metrics endpoint

When configured, the module starts an HTTP server and exposes metrics at `/metrics`:

```bash
curl http://localhost:8889/metrics
```

If the endpoint cannot accept a connection, for example because Ferric ran out of file descriptors, it logs "Prometheus endpoint failed to accept a connection" and retries. The wait starts at 10 ms and doubles after each failure, up to 1 second. If a scrape gets a response with the status 500, the log has the reason after "Prometheus endpoint cannot write the metrics".

Example output in text format:

```text
# HELP http_server_active_requests Number of active HTTP requests
# TYPE http_server_active_requests gauge
http_server_active_requests 5

# HELP http_server_request_duration_seconds Duration of HTTP requests in seconds
# TYPE http_server_request_duration_seconds histogram
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.005"} 100
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.01"} 150
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.025"} 175
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.05"} 180
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.075"} 182
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.1"} 185
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.25"} 190
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.5"} 192
http_server_request_duration_seconds_bucket{http_request_method="GET",le="0.75"} 193
http_server_request_duration_seconds_bucket{http_request_method="GET",le="1.0"} 193
http_server_request_duration_seconds_bucket{http_request_method="GET",le="2.5"} 194
http_server_request_duration_seconds_bucket{http_request_method="GET",le="5.0"} 195
http_server_request_duration_seconds_bucket{http_request_method="GET",le="7.5"} 195
http_server_request_duration_seconds_bucket{http_request_method="GET",le="10.0"} 195
http_server_request_duration_seconds_bucket{http_request_method="GET",le="+Inf"} 195
http_server_request_duration_seconds_sum{http_request_method="GET"} 12.345
http_server_request_duration_seconds_count{http_request_method="GET"} 195
```

> [!tip]
> If the metrics endpoint does not start, check for a port conflict with `netstat -tuln | grep 8889`. If you bind to a non-loopback address, allow traffic to the metrics port in the firewall.

### Metric naming

Ferric converts OpenTelemetry metric names and types to Prometheus format:

- OpenTelemetry metric names become snake_case.
- The unit becomes a suffix, unless the name already ends with it: `_seconds` for `s`, `_bytes` for `By`, and `_ratio` for `1` on a gauge. The name of a counter ends with `_total`. For example, `process.cpu.time` becomes `process_cpu_time_seconds_total`.
- Attributes, promoted baggage keys and control plane metadata become Prometheus labels.
- Counters, gauges, and histograms keep their type. An `UpDownCounter` becomes a gauge.

In a label name, every character other than an ASCII letter, a digit or `_` becomes `_`, so the baggage key `user-tier` becomes `user_tier`. A name that then starts with a digit or `_`, and the name `le`, gets the prefix `exported_`, because Prometheus reserves these names or doesn't accept them.

Each label name appears once per time series. If several names become the same, Ferric keeps the first one: the attributes of the metric come first, then the baggage keys in the order of the configuration, then the control plane metadata. To keep both of two baggage keys, give one of them another name with `attribute`.

## Configuration examples

### Basic local monitoring

```ferric
example.com {
    observability {
        provider prometheus
        endpoint_listen 127.0.0.1:8889
    }
}
```

### Multiple hosts with different endpoints

```ferric
example.com {
    observability {
        provider prometheus
        endpoint_listen 127.0.0.1:9001
    }
}

api.example.com {
    observability {
        provider prometheus
        endpoint_listen 127.0.0.1:9002
    }
}
```

## Prometheus server configuration

Add this to `prometheus.yml` to scrape Ferric metrics:

```yaml
scrape_configs:
  - job_name: "ferric"
    static_configs:
      - targets: ["localhost:8889"]
    scrape_interval: 15s
    scrape_timeout: 10s
```

## Best practices

`ferric doctor` reports these checks for directives on this page:

### Endpoint authentication

- **`endpoint_listen` on a non-loopback address without `endpoint_auth_token`**: the metrics endpoint allows unauthenticated access from all network interfaces. Bind to a loopback address, set `endpoint_auth_token` to require a bearer token, or restrict access with network controls.

### High cardinality

- **`max_distinct false` in baggage**: do not set high-cardinality attributes in baggage. They can increase memory use and reduce performance.

## See also

- [Observability and logging](/docs/configuration/observability/logging): general observability configuration
- [OTLP export](/docs/configuration/observability/otlp): OpenTelemetry-based monitoring
