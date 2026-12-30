---
title: "Configuration: OTLP observability"
description: "Export logs, metrics, and traces to OpenTelemetry collectors over OTLP."
---

The `observability-otlp` module exports logs, metrics, and traces to OpenTelemetry collectors. You can send the data to Jaeger, Loki, Prometheus, or a commercial APM.

## Directives

Configure OTLP export in an `observability` block with `provider otlp`:

```ferric
example.com {
    observability {
        provider otlp

        logs https://collector:4318/v1/logs
        metrics https://collector:4318/v1/metrics
        traces https://collector:4317/v1/traces

        service_name my-service
    }
}
```

### Signals

Each signal has its own endpoint, an `http` or `https` URL. When you omit a signal, it is disabled for that host.

| Directive | Arguments    | Purpose              | Default  |
| --------- | ------------ | -------------------- | -------- |
| `logs`    | `<endpoint>` | OTLP logs endpoint.  | disabled |
| `metrics` | `<endpoint>` | OTLP metrics endpoint. | disabled |
| `traces`  | `<endpoint>` | OTLP traces endpoint. | disabled |

Each signal sub-block accepts these directives:

| Directive       | Arguments  | Description                                                      | Default                                      |
| --------------- | ---------- | ---------------------------------------------------------------- | -------------------------------------------- |
| `protocol`      | `<string>` | Transport protocol: `grpc`, `http/protobuf`, or `http/json`.     | `grpc` (port 4317), `http/protobuf` (others) |
| `authorization` | `<string>` | HTTP `Authorization` header (HTTP) or gRPC metadata (gRPC).      | none                                         |
| `gzip`          | `[bool]`   | Compress export requests with gzip. Works for HTTP and gRPC.     | `false`                                      |

### Batching

The `logs` and `traces` sub-blocks support batching tuning:

| Directive           | Arguments    | Description                                       | Default |
| ------------------- | ------------ | ------------------------------------------------- | ------- |
| `export_interval`   | `<duration>` | Flush interval for a partially full export batch. | `5s`    |
| `export_batch_size` | `<number>`   | Finished items that trigger an export.            | `512`   |

### Metrics collection tuning

The `metrics` sub-block supports collection tuning:

| Directive           | Arguments    | Description                                                                                      | Default |
| ------------------- | ------------ | ------------------------------------------------------------------------------------------------ | ------- |
| `read_interval`     | `<duration>` | Interval at which the metric reader collects and exports all series.                             | `30s`   |
| `exemplars`         | `[bool]`     | Attach the last sampled measurement per series as an exemplar.                                   | `true`  |
| `native_histograms` | `[bool]`     | Aggregate histograms with the exponential layout. Set to `false` for explicit bucket boundaries. | `true`  |

Durations accept a number in seconds, a float in seconds, or a quoted string such as `"10s"`, `"5m"`, or `"1h"`. They must be more than zero.

Example with per-signal tuning:

```ferric
example.com {
    observability {
        provider otlp

        logs https://collector:4318/v1/logs {
            export_interval "10s"
            export_batch_size 256
        }
        metrics https://collector:4318/v1/metrics {
            read_interval "60s"
        }
        traces https://collector:4317/v1/traces {
            export_interval "5s"
        }
    }
}
```

> [!tip]
> If the collector connection fails, check reachability with `curl -v https://collector:4317` and check the firewall rules.

> [!note]
> Exemplar export follows the OpenTelemetry convention. Ferric keeps only the last sample per series, and only when the sample carries a trace ID and span ID.

### Global options

| Directive         | Arguments  | Description                                                                                                                           | Default    |
| ----------------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| `service_name`    | `<string>` | OTLP resource service name.                                                                                                           | `"ferric"` |
| `no_verification` | `[bool]`   | Disable TLS certificate verification. Use with caution. Without it, Ferric trusts the CA certificates of the operating system, or those of Mozilla if the system has no store.                                                                               | `false`    |
| `authorization`   | `<string>` | Fallback HTTP `Authorization` header (HTTP) or gRPC metadata (gRPC), when a signal has no value of its own.                           | none       |

After a configuration reload, an `otlp` block with the same settings as before keeps its connection and counters. If a block was changed or removed, Ferric sends the telemetry collected so far to the old endpoint, with the old credentials, and then stops using them. Requests that belong to the old block and end after that point are not reported.

> [!tip]
> OTLP resources include the `process.pid` and `process.creation.time` attributes of the semantic conventions. Backends use them to separate process lifetimes, so counters from different lifetimes do not mix.

### Baggage promotion

The `baggage` sub-directive promotes W3C Baggage keys into telemetry attributes for logs, metrics, and traces. Use it to add request-scoped context, such as tenant IDs or user roles, without custom instrumentation.

```ferric
{
    observability {
        provider otlp

        traces https://collector:4317/v1/traces

        baggage {
            key "tenant.id" {
                attribute "tenant.id"
                signals traces logs
                max_distinct 1000
            }
        }
    }
}
```

An `otlp` block can have one `baggage` block. Each `key` entry configures one baggage key:

| Directive      | Arguments           | Description                                                                                     | Default                 |
| -------------- | ------------------- | ----------------------------------------------------------------------------------------------- | ----------------------- |
| `key`          | `<string>`          | W3C Baggage key to extract. Required.                                                           | none                    |
| `attribute`    | `<string>`          | OpenTelemetry attribute name.                                                                   | same as the baggage key |
| `signals`      | `<string>...`       | Signals that receive the attribute: `traces`, `logs`, `metrics`.                                | all signals             |
| `max_distinct` | `<number> \| false` | Maximum distinct values for metrics before dropping. Prevents high-cardinality label explosion. `false` means no limit. A negative number is a configuration error. | 100                     |

> [!tip]
> A promoted key does not replace an attribute that Ferric sets itself, such as `http.route`. If two keys have the same `attribute`, the first one in the configuration that the client sends is used, with its own `max_distinct`.

> [!tip]
> Ferric parses the `baggage` header and attaches it to spans. Use `baggage` to promote specific keys into telemetry attributes.

> [!info]
> Configure trace sampling in the `http` block. See [Tracing](/docs/configuration/observability/tracing#trace-sampling) for sampling modes, ratio-based sampling, and attribute-based sampling.

### Log records

The body of an OTLP log record is a short OpenTelemetry-friendly summary, for example `"Upstream circuit opened"`. Per-event attributes use OpenTelemetry types (string, boolean, integer, float).

Access logs use a body of `"Access log (<protocol>)"`. The record timestamp comes from the access event. Access-log fields are mapped to OpenTelemetry semantic-convention attribute names. There is no `format` directive for OTLP.

The most common mappings:

| Access-log field                           | OpenTelemetry attribute                                          |
| ------------------------------------------ | ------------------------------------------------------------------ |
| `path`                                     | `url.path`                                                         |
| `path_and_query`                           | `url.full`                                                         |
| `method`                                   | `http.request.method`                                              |
| `version`                                  | `network.protocol.version`                                         |
| `scheme`                                   | `url.scheme`                                                       |
| `client_ip_canonical`                      | `client.address`                                                   |
| `client_port`                              | `client.port`                                                      |
| `server_ip_canonical`                      | `server.address`                                                   |
| `server_port`                              | `server.port`                                                      |
| `auth_user`                                | `user.name`                                                        |
| `status`                                   | `http.response.status_code`                                        |
| `content_length`                           | `http.response.body.size`                                          |
| `duration_secs`                            | `http.server.request.duration`                                     |
| `header_<name>`                            | `http.request.header.<name>`                                       |
| `res_header_<name>`                        | `http.response.header.<name>`                                      |
| `timestamp`, `trace_id`, `span_id`, `*_ip` | dropped. Use the record timestamp and standard attributes instead. |
| fields with `.`                            | `<field_name>`                                                     |
| other fields                               | `ferric.custom.<field_name>`                                       |

## Configuration examples

### Basic OTLP configuration

```ferric
example.com {
    observability {
        provider otlp
        service_name my-ferric-instance

        traces https://otlp-collector:4317/v1/traces
    }
}
```

### Complete observability setup

```ferric
example.com {
    observability {
        provider otlp
        service_name ferric-production

        logs https://logs-collector:4318/v1/logs {
            protocol http/protobuf
            authorization "Bearer my-secret-token"
        }

        metrics https://metrics-collector:4318/v1/metrics {
            protocol http/json
        }

        traces https://traces-collector:4317/v1/traces
    }
}
```

### Disable TLS verification (development only)

```ferric
example.com {
    observability {
        provider otlp
        service_name ferric-dev
        no_verification

        traces https://localhost:4317/v1/traces
    }
}
```

> [!warning]
> Use `no_verification` only for development or testing with self-signed certificates.

### Production trace sampling

```ferric
example.com {
    http {
        trace_sampling parentbased_traceidratio {
            ratio 0.1
        }
    }

    observability {
        provider otlp
        service_name ferric-production

        traces https://collector:4317/v1/traces
    }
}
```

## Protocol options

| Protocol        | Use                                                        |
| --------------- | ---------------------------------------------------------- |
| `grpc`          | Binary gRPC. Recommended for production.                   |
| `http/protobuf` | HTTP with Protocol Buffers. For HTTP-based collectors.     |
| `http/json`     | HTTP with JSON. For debugging and development.             |

> [!note]
> Not all collectors support all protocols. Check your collector documentation.

## Signal correlation

Traces, request-scoped logs, and access logs from the same request share one span context when Ferric has a request trace. Ferric attaches values from the incoming `baggage` header to the span context. Backends can then query by baggage key, for example `userId`.

### Trace context propagation

Ferric does the following for each request:

1. Generates a trace ID when the request has no trace context.
2. Propagates trace context in the W3C headers `traceparent` and `tracestate`.
3. Propagates baggage in the W3C `baggage` header.
4. Creates one local request span and nests pipeline, stage, and error-pipeline spans under it.
5. Adds the request span context to OTLP logs and access logs.

When a request carries a `baggage` header, Ferric parses it and attaches the key-value pairs to the OpenTelemetry span context. Downstream spans and the backend can then read the baggage.

> [!note]
> All signals from the same request share the same trace context.

OTLP metrics do not carry per-request trace or span IDs. Correlate metrics by semantic attributes, resource attributes, and timestamps. A metric data point does not join directly to a single trace.

## Failed exports

Ferric sends a batch up to three times if the collector can't be reached or answers with an error that may pass: 408, 429, 502, 503 or 504 over HTTP, or the retryable status codes of OTLP over gRPC. It waits about 1 second before the second attempt and about 2 seconds before the third.

An untrusted certificate is not such an error, so Ferric gives the batch up at once.

If the collector says how long to wait, with `Retry-After` over HTTP or `RetryInfo` over gRPC, Ferric waits for that time instead. An export takes at most 30 seconds, including all attempts and waits. If the collector asks for a longer wait, Ferric makes no further attempt, and gives up the batch when the 30 seconds are over. No other batch of this signal is sent in the meantime.

Ferric doesn't send a batch of more than 64 MiB before compression, and gives it up at once. If batches get too large, lower `export_batch_size`.

If the collector rejects a part of a batch, or accepts it with a warning, Ferric logs its message as a warning. Only the first message for each signal is logged, until the `otlp` block changes or Ferric restarts.

Logs and traces of a batch that Ferric gives up are lost. Metrics are cumulative, so the next export contains them. While exports fail, up to 2048 finished log records and 2048 finished spans wait, and Ferric drops new ones after that.

When Ferric stops, it exports what is left. It waits up to 5 seconds for this, so with a collector that can't be reached a stop can take that long.

## Export error logs

Ferric writes the reason of a failed export to its own log, not to the `observability` backends:

| Message                                                               | Level | Meaning                                                                       |
| --------------------------------------------------------------------- | ----- | ----------------------------------------------------------------------------- |
| `OTLP export failed, so log records are lost: <reason>`               | ERROR | Ferric gave up a batch of logs. For traces, the message says `spans`          |
| `OTLP export failed, the next one has these metrics too: <reason>`    | ERROR | The collector did not get the metrics of one interval                         |
| `OTLP log records dropped`                                            | WARN  | Too many log records wait for an export. For traces, it says `trace spans`    |
| `OTLP cannot export <signal>, because the exporter could not be set up: <reason>` | ERROR | Nothing is exported for this signal until the `otlp` block changes |

The reason has the cause, such as a refused connection, an untrusted certificate, or the status and the start of the response of the collector. For an export that ended after 30 seconds, it names the last failed attempt. Ferric logs the same failure at most once a minute.

## Best practices

`ferric doctor` reports these checks for directives on this page:

- **`max_distinct false` in baggage**: do not set high-cardinality attributes in baggage. They can increase memory use and reduce performance.
- **Service name not set**: without `service_name`, Ferric uses `"ferric"`. This can attribute data incorrectly.
- **`no_verification` enabled**: disable TLS verification only for testing.

## See also

- [Observability and logging](/docs/configuration/observability/logging): general observability configuration
- [Tracing](/docs/configuration/observability/tracing): W3C Trace Context and Baggage propagation
- [Prometheus metrics](/docs/configuration/observability/prometheus): native Prometheus metrics export
- [Core directives](/docs/configuration/server/core-directives#observability): global observability settings
