---
title: "Configuration: control plane"
description: "Embed control plane metadata and span links in access logs, metrics, and traces."
---

The `control_plane` block embeds metadata and static OpenTelemetry span links from the server configuration into access logs and traces. A control plane (for example, a Kubernetes ingress controller) writes the configuration. The data plane serves requests.

## Directives

| Sub-block    | Arguments       | Adds                                                      |
| ------------ | --------------- | --------------------------------------------------------- |
| `metadata`   | `<key> <value>` | `ferric.control_plane.*` attributes on observability data |
| `span_links` | none            | Static links on every `ferric.request` span               |

### Metadata injection

Metadata keys appear on every signal:

| Signal             | Form                                                      |
| ------------------ | --------------------------------------------------------- |
| OTLP traces        | `ferric.control_plane.<key>` on the `ferric.request` span |
| OTLP logs          | `ferric.control_plane.<key>` on log records               |
| OTLP metrics       | `ferric.control_plane.<key>` on metric data points        |
| Access logs        | `ferric.control_plane.<key>` on access log records        |
| Console/file logs  | `[key=value]` prefix on log lines                         |
| Prometheus metrics | `ferric_control_plane_<key>` constant label               |

### Span links

Each `span_links` block defines one link:

| Directive    | Type    | Required | Description                                              |
| ------------ | ------- | -------- | -------------------------------------------------------- |
| `trace_id`   | string  | yes      | Trace ID of the linked span. 32 hex characters, not all 0. |
| `span_id`    | string  | yes      | Span ID of the linked span. 16 hex characters, not all 0.  |
| `sampled`    | boolean | no       | Whether the linked span was sampled. Default `false`.     |
| `attributes` | block   | no       | Key-value pairs that describe the relationship.          |

For example, `attributes { relationship triggers }`.

A link without a valid `trace_id` and `span_id`, and a key in `metadata` or `attributes` without exactly one string value, are configuration errors.

## Precedence

`control_plane` can appear at three levels. The most specific level wins:

1. `location` block inside a host.
2. Host block, for example `example.com { ... }`.
3. Global block at the top level of the configuration.

The most specific block replaces the others. Metadata and span links are not merged across levels.

> [!tip]
> Most Ferric directives merge or inherit values across levels. `control_plane` does not.

## Variable interpolation

Metadata values and the `attributes` of span links support environment variables, such as `{{env.POD_NAME}}`. Metadata values also support request variables:

```ferric
{
    control_plane {
        metadata {
            request_url "{{request.scheme}}://{{request.host}}{{request.uri}}"
        }
    }
}
```

Only access logs and OTLP traces belong to one request, so only they have the values with request variables. Ferric leaves a value out where one of its variables has no value.

## Examples

### Global metadata

```ferric
{
    control_plane {
        metadata {
            cluster production-us-east-1
            controller ferric-ingress
        }
    }
}

*:80 {
    root /var/www/ferric
}
```

### Per-host metadata with span links

```ferric
{
    control_plane {
        metadata {
            cluster production
        }
    }
}

api.example.com:80 {
    control_plane {
        metadata {
            service api-gateway
            version v2
        }
        span_links {
            trace_id "0af7651916cd43dd8448eb211c80319c"
            span_id "00f067aa0ba902b7"
            sampled
            attributes {
                relationship deploys
            }
        }
    }

    proxy http://backend:3000
}
```

### Kubernetes ingress controller

A Kubernetes ingress controller writes the configuration from the `Ingress` resource:

```ferric
{
    control_plane {
        metadata {
            cluster prod-us-east-1
        }
        span_links {
            trace_id "0af7651916cd43dd8448eb211c80319c"
            span_id "00f067aa0ba902b7"
            sampled
            attributes {
                relationship manages
                resource_type ingress
                resource_name my-app
                resource_namespace default
            }
        }
    }
    root /var/www/my-app
    observability {
        provider otlp
        service_name my-app
        traces http://otlp-collector:4318/v1/traces {
            protocol http/protobuf
        }
    }
}
```

Use the metadata and links to:

- Find all requests for an ingress with `ferric.control_plane.ingress_name`.
- Join traces with control plane events by the span link trace ID.
- Compare clusters by filtering metrics on `ferric.control_plane.cluster`.

### Signal output

With metadata `{ org_id acme team platform }`:

| Signal                  | Appearance                                  |
| ----------------------- | ------------------------------------------- |
| OTLP trace attribute    | `ferric.control_plane.org_id: "acme"`       |
| Console log             | `[org_id=acme] [team=platform] request ...` |
| Prometheus metric label | `ferric_control_plane_org_id{...}`          |

## See also

- [OTLP observability](/docs/configuration/observability/otlp): OTLP export configuration
- [Tracing](/docs/configuration/observability/tracing): W3C Trace Context and sampling
- [Prometheus metrics](/docs/configuration/observability/prometheus): native Prometheus metrics export
