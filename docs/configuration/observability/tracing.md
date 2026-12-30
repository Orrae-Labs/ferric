---
title: "Configuration: tracing"
description: "W3C Trace Context propagation, trace spans, trace sampling, and trace ID response headers."
---

Ferric generates and propagates W3C Trace Context and W3C Baggage, creates request spans, samples traces, and can return the trace ID in a response header.

## W3C Trace Context

Ferric supports `traceparent` and `tracestate` propagation and generation, plus W3C Baggage in the `baggage` header.

### Incoming trace context

By default, Ferric discards the incoming `traceparent`, `tracestate`, and `baggage` headers. It generates a new trace ID for every request, so each request that enters Ferric starts with a new server-generated trace identity.

With `trace { trust_request }`, Ferric parses the incoming `traceparent` and `tracestate` headers and uses them as the parent of the internal `ferric.request` span. Ferric creates a local request span with the same trace ID and a new span ID. It reuses that span context for upstream propagation, access logs, and request-scoped OTLP logs.

Ferric ignores a `traceparent` that the W3C recommendation calls invalid, and starts a new trace: one with the version `ff`, with a trace ID or parent ID of only zeros, or with uppercase letters. It reads versions above `00` and ignores what they add at the end.

If the request has no trace context, Ferric can still generate one when `generate` is active.

With `trust_request`, Ferric also parses the incoming `baggage` header and attaches it to the local request span context. Ferric propagates the baggage to upstream services and includes it in OTLP span exports. Application-defined key-value pairs then flow through the request path.

### Sampling threshold in `tracestate`

When Ferric starts a trace, it owns the sampling decision. With a ratio, it records the decision in the OpenTelemetry `ot` entry of the W3C `tracestate`:

```ferric
http {
    trace_sampling traceidratio { ratio 0.1 }
}
```

Sampled traces carry `tracestate: ot=th:e6666666666666` in the headers sent to upstreams and on the exported span. `th` is the rejection threshold from [OpenTelemetry probability sampling](https://opentelemetry.io/docs/specs/otel/trace/tracestate-probability-sampling/): 0.9 as a fraction of 2^56, in hexadecimal without the zeros at the end. Backends that extrapolate sampled traces read it to scale trace-derived counts back up. Without it, a 10% sampler looks like a 10x drop in traffic.

A trace is sampled when the last 56 bits of its trace ID reach the threshold. Other services that follow the OpenTelemetry rule with the same ratio sample the same traces. Traces that Ferric does not sample go upstream with the sampled flag of `traceparent` off and without `ot`.

Ferric omits `ot` when no ratio applies. This covers `always_on`, `always_off`, `parentbased_always_on`, any ratio of `1.0` or `0.0`, and `attribute_based`. `attribute_based` decides per trace, not by ratio.

With `trust_request` and an incoming `tracestate`, Ferric passes the value through unchanged. The caller owns the sampling decision for its own trace, so Ferric does not overwrite its `ot` entry.

### Trace configuration

These directives go inside the `http` block.

| Directive       | Arguments | Description                                                                                       | Default |
| --------------- | --------- | ------------------------------------------------------------------------------------------------- | ------- |
| `trace`         | none      | Opens a block for trace-related configuration.                                                    | none    |
| `generate`      | boolean   | Generate a new trace context when none exists, either from trust or from generation.              | `true`  |
| `trust_request` | boolean   | Use the incoming `traceparent`, `tracestate`, and `baggage` headers as the parent trace context. When disabled, Ferric discards incoming trace headers and generates a new trace ID. | `false` |

Ferric reads these directives before it routes the request, so you can set them per host. A host block inherits values from the global `http` block.

> [!note]
> The directives apply to the matched host block only. They do not apply to `location`, `if`, or `if_not` blocks. Put them in the host block or in the global `http` block.

### W3C Baggage

Baggage carries application-defined key-value pairs, such as tenant ID, user segment, or request flags, across service boundaries. Ferric propagates it with the trace context headers.

#### Propagation

1. By default, Ferric discards incoming `baggage` headers. With `trust_request`, it reads the `baggage` header from the request.
2. Ferric stores the baggage string in the request trace context, when available.
3. When Ferric forwards a request to an upstream service and the trace context has non-empty baggage, it sends the `baggage` header with `traceparent` and `tracestate`.
4. With OTLP export, Ferric parses baggage and attaches it to the OpenTelemetry span context.

#### Header format

The `baggage` header follows the [W3C Baggage specification](https://www.w3.org/TR/baggage/). Multiple items are comma-separated:

```text
baggage: userId=alice,serverNode=5;props;otherKey=otherValue
```

Each item is a `key=value` pair with optional semicolon-separated properties. Values use URL encoding.

#### Baggage promotion

You can promote specific baggage keys into OpenTelemetry attributes on logs, metrics, and traces. The `baggage` sub-directive inside an observability backend block configures the promotion:

```ferric
{
    observability {
        provider otlp

        traces https://collector:4317/v1/traces {
            protocol grpc
        }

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

> [!info]
> See [OTLP observability](/docs/configuration/observability/otlp#baggage-promotion) and [Prometheus metrics](/docs/configuration/observability/prometheus#baggage-promotion) for the full `baggage` directive reference.

#### Examples

Without `trust_request`, Ferric discards client trace headers. A client sends:

```http
GET /api/data HTTP/1.1
Host: example.com
traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01
baggage: userId=alice,tenantId=acme
```

Ferric ignores the incoming `traceparent` and `baggage`. It generates a fresh trace ID and span ID. No baggage goes upstream unless a module adds it.

With `trust_request`, Ferric reads the headers:

```ferric
example.com {
    http {
        trace {
            generate
            trust_request
        }
    }
}
```

Ferric reads `traceparent`, `tracestate`, and `baggage`. It stores baggage in the request trace context and passes the trace headers to upstream services. With the OTLP provider, it also attaches the baggage to the span context.

> [!tip]
> The reverse proxy, CGI, FastCGI, and SCGI modules inject `traceparent`, `tracestate`, and `baggage` into outgoing requests when a trace context exists. No per-module configuration is needed.
>
> The `trace` block `generate` and `trust_request` directives control this injection, and a configured trace sink also matters. Ferric reads both before it routes the request, so a host block sets them for its own requests.
>
> For CGI, FastCGI, and SCGI backends, the modules map the headers to `HTTP_TRACEPARENT`, `HTTP_TRACESTATE`, and `HTTP_BAGGAGE`. Application code can read these variables without special header parsing.

> [!note]
>
> - Trace headers carry unique identifiers. Confirm that this complies with your privacy requirements.
> - With `trust_request`, Ferric propagates incoming baggage as-is without validation or modification.
> - With OTLP, Ferric attaches baggage items to spans. High-cardinality keys can increase span storage costs.

### Trace ID response header

Ferric can inject the trace ID of the current request into a response header. Clients can then correlate requests with server-side traces and logs.

> [!note]
> A named host does not inherit `trace_id_header` from the wildcard `*` host. It still inherits from global defaults. A `location` block inherits the directive from its host.

#### `trace_id_header`

`trace_id_header` configures whether and how Ferric injects the trace ID into response headers.

```ferric
example.com {
    trace_id_header {
        header_name X-Request-Trace-Id
        reflect_request
    }
}
```

| Nested directive  | Arguments  | Description                                                                              | Default             |
| ----------------- | ---------- | ---------------------------------------------------------------------------------------- | ------------------- |
| `header_name`     | `<string>` | Response header that receives the trace ID.                                              | `X-Ferric-Trace-Id` |
| `reflect_request` | `[bool]`   | Inject the trace ID only when the request contains `X-Ferric-Trace-Reflect: 1`.           | `false`             |

In this example, Ferric writes the trace ID to `X-Request-Trace-Id`, and only when the request asks for reflection.

`header_name` can't be a header that clients and proxies act on, such as `Content-Length`, `Transfer-Encoding`, `Content-Type`, or `Location`. Ferric reports that as a configuration error.

Use bare `trace_id_header` to inject `X-Ferric-Trace-Id` into every response, including error responses. Use `trace_id_header false` to disable injection.

With `reflect_request`, Ferric injects the header only when the request includes `X-Ferric-Trace-Reflect: 1`. This is useful for development and debugging when you want trace IDs on demand.

#### Behavior

- Ferric takes the trace ID from the trace context of the current request. This is the W3C `traceparent` context when present, or the generated trace ID.
- Ferric injects the header into custom responses, for example from reverse proxy or static file serving. It also injects the header into built-in error responses, such as 404 and 500.
- With `reflect_request`, Ferric injects the trace ID only when the request carries `X-Ferric-Trace-Reflect: 1`.

> [!note]
> If no trace context exists for the request, Ferric does not inject the header. This can happen when the configuration sets `trace { generate false }` and the request has no `traceparent` header.

## Trace spans

Each HTTP request creates a root span and nested spans for pipeline execution.

### Root request span

`ferric.request` starts when the request enters the handler. It has these attributes:

- `http.request.method`, `url.full`, `url.scheme`, `server.address`, `server.port`, `client.address`, `ferric.host`
- For HTTPS connections: `tls.protocol.version` (for example `"TLSv1.3"`) and `tls.cipher_suite` (for example `"TLS_AES_256_GCM_SHA384"`)

`ferric.request` ends when the request completes. It adds `http.response.status_code`, `http.route` when applicable, and `error.type` when the status is 400 or higher.

`ferric.host` is the requested virtual host from the `Host` header or the SNI hostname. Ferric omits it when the request has neither. Group by this attribute for multi-tenant filtering. It matches the `ferric.host` attribute on TLS metrics, so traces and metrics join on the same key.

`server.address` is the bound socket address, an IP address or the Unix socket path. It is not the virtual host.

`http.route` is the matched route template, built from the `location` block names from root to leaf. Given this configuration:

```ferric
api.example.com {
    location /api {
        location /users/:id { proxy http://localhost:8080 }
    }
}
```

A request to `/api/users/42` reports `http.route` as `/api/users/:id`. The concrete request path is not used, so the attribute stays low-cardinality. When no `location` block matches, Ferric omits `http.route`.

### Pipeline execution span

`ferric.pipeline.execute` wraps the entire pipeline execution, including all forward and inverse stages. The span is a child of `ferric.request`.

### File resolution span

`ferric.pipeline.file_resolve` wraps static file path resolution with a `root` directive. The span is a child of `ferric.pipeline.execute`.

- Attributes: `ferric.file_resolve.request_path`, `ferric.file_resolve.root_path`, `ferric.file_resolve.outcome`
- On success: `ferric.file_resolve.resolved_path`
- On error: `ferric.file_resolve.last_candidate_path`

### Per-stage spans

Each pipeline stage and file-serving stage generates a forward span (`ferric.stage.<stage_name>`) and an inverse span (`ferric.stage.<stage_name>.inverse`). These spans are children of `ferric.pipeline.execute`, which enables flame graph analysis. Every per-stage span carries a `ferric.stage.name` attribute.

### Error pipeline span

`ferric.pipeline.execute_error` wraps error pipeline execution when Ferric generates error responses. It carries `http.response.status_code`. The spans of the stages that write the response, such as `ferric.stage.json_error`, are its children.

Tracing backends such as OTLP consume these spans. All spans from one request share the same `trace_id`. Access logs carry the matching request span context when available.

## Trace sampling

`trace_sampling` in the `http` block controls which traces Ferric samples and exports. Sampling reduces trace volume while keeping representative coverage.

Set `trace_sampling` per host. Ferric reads it before it routes the request, so a host block sets the sampling mode for its own requests. A host block that does not set it inherits the global value.

| Mode                       | Description                                                                                     |
| -------------------------- | ----------------------------------------------------------------------------------------------- |
| `always_on`                | Sample every trace. Use it for development.                                                     |
| `always_off`               | Sample no traces. This disables trace export.                                                   |
| `parentbased_always_on`    | Follow the parent sampling decision. Always sample root spans, which have no parent. This is the default. |
| `traceidratio`             | Sample a fixed ratio of traces by the last 56 bits of the trace ID.                                                     |
| `parentbased_traceidratio` | Sample root spans by ratio and follow the parent decision for child spans. Recommended for production. |
| `attribute_based`          | Sample by the attributes of the request span that Ferric knows when it creates that span.       |

```ferric
example.com {
    http {
        trace {
            generate
        }

        # Sample 10% of root spans, respect parent for child spans
        trace_sampling parentbased_traceidratio {
            ratio 0.1
        }
    }
}
```

> [!note]
> The default mode, `parentbased_always_on`, samples all traces. Use `parentbased_traceidratio` in production.

### Ratio-based sampling

`traceidratio` and `parentbased_traceidratio` accept a `ratio` sub-directive, a float from `0.0` to `1.0`:

```ferric
example.com {
    http {
        trace_sampling parentbased_traceidratio {
            ratio 0.05   # 5% of root spans
        }
    }
}
```

Use `parentbased_traceidratio` instead of bare `traceidratio` in distributed systems. It keeps sampling decisions consistent across service boundaries. With `traceidratio`, a child span can be sampled when the parent is not, which produces partial traces.

### Attribute-based sampling

`attribute_based` samples whole requests by the attributes that the `ferric.request` span has when Ferric creates it. The other spans of the request follow that decision. Configure rules in a `rules` block:

```ferric
example.com {
    http {
        trace_sampling attribute_based {
            # What to do with requests that don't match any rule
            default_action sample

            rules {
                # Always sample requests with http.request.method == POST
                rule exact http.request.method POST

                # Sample requests where url.path starts with "/api/"
                rule prefix url.path /api/
            }
        }
    }
}
```

Each `rule` takes 2 or 3 arguments:

| Argument       | Description                                                                   |
| -------------- | ----------------------------------------------------------------------------- |
| `<match_type>` | One of `exact`, `prefix`, or `exists`.                                        |
| `<attribute>`  | Attribute of the request span to match.                                       |
| `<value>`      | Value to match. Required for `exact` and `prefix`, omitted for `exists`.      |

The arguments are strings without variables. Put a number in quotes, for example `rule exact server.port "8443"`.

Any matching rule samples the request. When no rule matches, `default_action` decides:

| Value    | Behavior                                                    |
| -------- | ----------------------------------------------------------- |
| `drop`   | Drop requests that match no rule. This is the default.      |
| `sample` | Sample requests even when they match no rule.               |

> [!warning]
> `attribute_based` without an explicit `default_action` drops all non-matching requests from the traces silently. For example, rules that sample `/api/` routes also drop health checks, static assets, and everything else. Set `default_action sample` unless you deliberately want to drop non-matching spans.

> [!note]
> These HTTP request attributes exist during the sampling decision: `http.request.method`, `url.path`, `url.scheme`, `server.address`, `server.port`, `client.address`, `ferric.host`, `tls.protocol.version`, and `tls.cipher_suite`.

> [!important]
> `attribute_based` supports head sampling only. For tail sampling, configure your collector instead.

`http.route` is not in that list. It describes the routing outcome, which happens after the sampling decision, so an `attribute_based` rule can never match it. Use `ferric.host` to sample one virtual host, or `url.path` with a `prefix` matcher to sample a path prefix.

## See also

- [W3C Trace Context](#w3c-trace-context): incoming trace context parsing, trace configuration, baggage propagation, and trace ID response headers
- [Trace sampling](#trace-sampling): sampling modes and configuration
- [OTLP observability](/docs/configuration/observability/otlp): export traces over OpenTelemetry Protocol
- [Prometheus metrics](/docs/configuration/observability/prometheus): native Prometheus metrics export
- [Access logging](/docs/configuration/observability/logging): access log configuration
