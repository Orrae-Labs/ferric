---
title: "Configuration: metrics"
description: "Process, admin API, HTTP, and TLS metrics emitted by Ferric."
---

Ferric emits OpenTelemetry-style metrics through the observability event system. Each module documents its own metrics:

| Area              | Metrics                                                              | Page                                                                                                              |
| ----------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| Core HTTP server  | Active requests, request duration, request count                     | [HTTP host directives](/docs/configuration/server/host#metrics)                                                   |
| Cache             | Hits, misses, entries, stores, evictions, and purges, by zone        | [HTTP caching](/docs/configuration/content/cache#metrics)                                                         |
| Rate limiting     | Allowed and rejected requests, by zone                               | [Rate limiting](/docs/configuration/content/rate-limit#metrics)                                                   |
| Response control  | Aborted connections, IP blocks, status rule matches                  | [HTTP response control](/docs/configuration/routing/response#metrics)                                             |
| Static files      | Files served and bytes sent, with compression and cache attributes   | [Static file serving](/docs/configuration/content/static-files#metrics)                                           |
| URL rewriting     | Applied rewrites and invalid rewrite errors                          | [URL rewriting](/docs/configuration/routing/rewrite#metrics)                                                      |
| Reverse proxy     | Backend selection, health, connection pooling, TLS failures          | [Reverse proxying](/docs/configuration/proxy/reverse-proxy#metrics)                                               |
| CGI, FastCGI, SCGI | Request counts, failures, upstream duration, stderr errors          | [CGI](/docs/configuration/content/cgi#metrics), [FastCGI](/docs/configuration/content/fastcgi#metrics), [SCGI](/docs/configuration/content/scgi#metrics) |

For export setup, see [Prometheus metrics](/docs/configuration/observability/prometheus), [OTLP observability](/docs/configuration/observability/otlp), and [StatsD metrics](/docs/configuration/observability/statsd).

## Metric types

Ferric uses OpenTelemetry metric types. The type determines the correct PromQL or OTLP query:

| Type            | Behavior                                                   | Typical use                                 |
| --------------- | ---------------------------------------------------------- | ------------------------------------------- |
| `Counter`       | Monotonically increases. Resets to zero on process restart. | Request counts, error counts, reload counts |
| `Gauge`         | Goes up or down. Absolute value at measurement time.        | Active connections, queue length, uptime    |
| `UpDownCounter` | Goes up or down. The present level, which can be summed.    | Memory usage, requests in progress          |

### Levels

Ferric reads the value of an `UpDownCounter` when a backend exports it, like an observable instrument of OpenTelemetry. The value does not depend on earlier exports or on events that were dropped:

- An observability backend that a reload adds has the right level with its first export. Prometheus reads it at each scrape, OTLP at each `read_interval`, and StatsD gets it every 10 seconds.
- A request that is still running after a reload counts at the backends of the configuration that accepted it, if they are still in use.
- `http.server.active_requests` stays at 0 when no request is in progress. The other levels leave the metrics when nothing counts for them any more, for example `ferric.tls.connections.active` of a host without connections.
- Circuits of a [reverse proxy](/docs/configuration/proxy/reverse-proxy#metrics) move to the new configuration with the first request that could use the backend.

OTLP exports start with the first other metric, log or trace for the endpoint. Levels have no exemplars and no promoted baggage, because they describe the server and not one request.

## Exponential histograms

The OTLP backend uses Base2 exponential histograms for all histogram metrics instead of fixed linear buckets.

- Bucket boundaries come from a base-2 exponential formula. You do not tune them.
- The default layout uses 160 buckets from sub-millisecond to 100 seconds, with less than 5% relative error. Tail percentiles (p99, p99.9) keep their resolution.
- The SDK applies the aggregation through an OpenTelemetry View. No configuration is required.

> [!tip]
> If histogram metrics are missing in your backend, disable native exponential histograms with `native_histograms false` in the `metrics` sub-block. See [OTLP observability](/docs/configuration/observability/otlp#metrics-collection-tuning).

The Prometheus backend also supports native exponential histograms with `endpoint_native_histograms` and `endpoint_format "protobuf"`. In text format, it uses explicit bucket histograms with predefined boundaries.

## Metric exemplars

An exemplar connects a metric observation to the trace that produced it. Ferric adds exemplars in the Prometheus and OTLP backends when the request carries a W3C trace ID and span ID.

Each exemplar contains:

- `trace_id`: the W3C trace ID of the request
- `span_id`: the W3C span ID of the request

Counters carry exemplars by default. Prometheus histograms carry exemplars only when `endpoint_native_histograms` is `false` (the default). Native histograms and exemplars are mutually exclusive in this module, so enabling native histograms removes exemplars from histogram metrics.

> [!note]
> Exemplars require a tracing backend, for example OTLP, in the server configuration.

For configuration details, see [Prometheus metrics](/docs/configuration/observability/prometheus#metric-exemplars) and [OTLP observability](/docs/configuration/observability/otlp#metrics-collection-tuning).

## Process metrics

The `metrics-process` module collects process metrics when you configure an observability backend. On Linux it reads `/proc/self/stat`. On Windows it uses the `GetProcessTimes` and `GetProcessMemoryInfo` APIs. The collection interval is 1 second on both platforms.

The module supports Linux and Windows. On other platforms it does nothing.

| Metric                              | Type          | Attributes                          | Description                                                       |
| ----------------------------------- | ------------- | ----------------------------------- | ----------------------------------------------------------------- |
| `process.cpu.time`                  | Counter       | `cpu.mode` (`"user"` or `"system"`) | Total CPU seconds by mode                                         |
| `process.cpu.utilization`           | Gauge         | `cpu.mode` (`"user"` or `"system"`) | CPU use since the last measurement, from the second one on        |
| `process.memory.usage`              | UpDownCounter | None                                | Physical memory in use (RSS)                                      |
| `process.memory.virtual`            | UpDownCounter | None                                | Committed virtual memory (VMS)                                    |
| `process.unix.file_descriptor.count` | UpDownCounter | None                               | Open Unix file descriptors (Linux only) |

`process.cpu.utilization` is a share of the CPUs that Ferric can use. On Linux, the CPU affinity and a cgroup quota count, such as `--cpus` of Docker. A quota is rounded down to whole CPUs, but not below one, so with a quota of 1.5 CPUs the user and system values together can reach 1.5.

## Admin API metrics

The `metrics-admin` module collects these metrics when you configure an observability backend.

| Metric                                       | Type    | Attributes | Description                                                    |
| -------------------------------------------- | ------- | ---------- | -------------------------------------------------------------- |
| `ferric.admin.uptime`                        | Gauge   | None       | Time since the server started                                  |
| `ferric.admin.connections_active`            | Gauge   | None       | Open TCP connections across all HTTP listeners                 |
| `ferric.admin.requests_total`                | Counter | None       | HTTP requests served across all listeners                      |
| `ferric.admin.reloads`                       | Counter | None       | Configuration reloads performed                                |
| `ferric.admin.observability_events_dropped`  | Counter | None       | Observability events dropped due to backpressure               |
| `ferric.admin.observability_event_queue_len` | Gauge   | None       | Approximate current length of the observability event queue    |
| `ferric.admin.config_mtime`                  | Gauge   | None       | Last modification time of the configuration source, in epoch seconds |
| `ferric.admin.config_drift`                  | Gauge   | None       | Configuration drift detected: `1` is drift, `0` is no drift    |

### Admin API request metrics

The admin API emits per-request metrics for all endpoints except `/health`. `/health` is a high-frequency probe with low signal.

| Metric                          | Type      | Attributes                                                     | Description                                     |
| ------------------------------- | --------- | -------------------------------------------------------------- | ----------------------------------------------- |
| `ferric.admin.request.duration` | Histogram | `http.request.method`, `url.path`, `http.response.status_code` | Admin API request duration in seconds           |
| `ferric.admin.request.count`    | Counter   | `http.request.method`, `url.path`, `http.response.status_code` | Total admin API requests                        |
| `ferric.admin.reload.count`     | Counter   | `http.response.status_code`                                    | Config reload attempts (`POST /reload` only)    |

For `url.path`, a path that is not an admin API endpoint is reported as `_other`.

### Admin API runtime metrics

The module also collects runtime status metrics:

- `ferric.admin.runtime.primary_threads` (Gauge): number of primary threads, usually the CPU count.
- `ferric.admin.runtime.io_uring_supported` (Gauge): whether the system supports `io_uring` (`1` is yes, `0` is no).
- `ferric.admin.runtime.io_uring_runtime_enabled` (Gauge): whether `io_uring` is enabled at runtime (`1` is yes, `0` is no).

These metrics expose the same data as the admin API `GET /status` endpoint.

## Reload metrics

The `metrics-reload` module emits a counter around configuration reload lifecycle events.

| Metric           | Type    | Attributes                                                              | Description                                                   |
| ---------------- | ------- | ----------------------------------------------------------------------- | ------------------------------------------------------------- |
| `ferric.reloads` | Counter | `ferric.reload.successful` (bool), `error.message` (string, on failure) | Configuration reloads, annotated with success or failure      |

## HTTP metrics

Ferric also emits these request-path metrics:

| Metric                                         | Type    | Attributes                                        | Description                                                                   |
| ---------------------------------------------- | ------- | ------------------------------------------------- | ----------------------------------------------------------------------------- |
| `ferric.http.server.pre_handler_request_count` | Counter | None                                              | Malformed or timed-out requests rejected before the HTTP handler completes    |
| `ferric.http.server.redirects`                 | Counter | None                                              | Core server redirects, including trailing-slash and HTTP-to-HTTPS redirects   |
| `ferric.http.server.client_ip_rewrites`        | Counter | None                                              | Requests whose client IP was rewritten from a trusted proxy header            |
| `ferric.http.server.cors_preflights`           | Counter | None                                              | CORS preflight requests handled before the main pipeline                      |
| `ferric.http.server.connection_errors`         | Counter | `network.transport`, `ferric.connection.stage`    | Listener and handshake failures                                               |

## Prometheus scrape metrics

The Prometheus endpoint registers self-referential metrics in the same registry that serves `/metrics`. They appear in every scrape response.

| Metric                                      | Type      | Attributes | Description                        |
| ------------------------------------------- | --------- | ---------- | ---------------------------------- |
| `ferric_prometheus_scrape_duration_seconds` | Histogram | None       | Prometheus scrape request duration |
| `ferric_prometheus_scrape_total`            | Counter   | None       | Total Prometheus scrape requests   |
| `ferric_prometheus_scrape_errors_total`     | Counter   | None       | Failed Prometheus scrape requests  |

> [!tip]
> Use `ferric_prometheus_scrape_duration_seconds` to monitor scrape latency. If p99 exceeds your Prometheus `scrape_timeout`, reduce the number of registered metrics or increase the timeout.

## TLS metrics

The core server emits per-host TLS metrics for every HTTPS connection. Each metric carries `ferric.host`: the SNI hostname, or `"_global"` when the connection has no SNI.

| Metric                             | Type          | Attributes                                                                               | Description                       |
| ---------------------------------- | ------------- | ---------------------------------------------------------------------------------------- | --------------------------------- |
| `ferric.tls.certificate_not_after` | Gauge         | `ferric.host`, `ferric.tls.provider`, `crypto.certificate.serial_number`                 | Certificate `notAfter` in epoch seconds |
| `ferric.tls.handshake.duration`    | Histogram     | `ferric.host`, `tls.protocol.version`, `tls.cipher_suite`, `ferric.tls.handshake.result` | TLS handshake latency             |
| `ferric.tls.handshake.total`       | Counter       | `ferric.host`, `ferric.tls.handshake.result`, `ferric.tls.ech`                           | TLS handshake attempts            |
| `ferric.tls.connections.active`    | UpDownCounter | `ferric.host`                                                                            | Open TLS connections              |

`ferric.tls.ech` is only there with [Encrypted Client Hello](/docs/configuration/security/ech) on, for successful handshakes. It is `accepted`, `not_accepted` or `not_offered`. Browsers without the HTTPS record of a host often send random data in place of an encrypted name, which also counts as `not_accepted`.

## Alerting patterns

Suggested thresholds for core metrics. Adjust them for your deployment size and traffic.

| Alert                  | Metric                                                 | Suggested threshold            |
| ---------------------- | ------------------------------------------------------ | ------------------------------ |
| High error rate        | `ferric.http.server.connection_errors`                 | Rate > 10/s for 1m             |
| Connection saturation  | `ferric.admin.connections_active`                      | Approaching configured limit   |
| Config reload failures | `ferric.admin.reloads`                                 | Count > 0 with error attribute |
| Config drift detected  | `ferric.admin.config_drift`                            | Value = 1 for > 1m             |
| Export backpressure    | `ferric.admin.observability_events_dropped`            | Rate > 0                       |
| Queue buildup          | `ferric.admin.observability_event_queue_len`           | > 1000                         |
| Memory growth          | `process.memory.usage`                                 | Sustained increase over hours  |
| CPU saturation         | `process.cpu.utilization`                              | > 0.9 sustained                |
| TLS handshake failures | `ferric.tls.handshake.total{ferric.tls.handshake.result="error"}` | Rate > 5/s for 1m   |
| Slow TLS handshakes    | `ferric.tls.handshake.duration` p99                    | > 500ms                        |

## Cardinality guidance

Observability sinks can drop events under load. Use `ferric.admin.observability_events_dropped` and `ferric.admin.observability_event_queue_len` to detect drops and tune exporter queues.

With Prometheus or OTLP baggage promotion, monitor label cardinality. High-cardinality labels, such as user IDs or request IDs, degrade Prometheus performance and increase memory use. Set `max_distinct` on baggage keys to cap distinct label values. Values above the cap are dropped.
