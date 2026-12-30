---
title: "Configuration: logging"
description: "Access logs, application logs, log formats, log fields, and trace IDs in log output."
---

Ferric writes two log signals:

| Signal           | Records                                                            |
| ---------------- | ------------------------------------------------------------------ |
| Access logs      | One entry per HTTP request: method, path, status, duration, and similar fields |
| Application logs | Server messages: startup, configuration reloads, errors, debug output |

Configure access logs per host with the `log` directive. Ferric chooses the logs of a request before it matches the path, so it refuses the logging directives and `observability` in `location`, `if`, `if_not` and `handle_error` blocks. Configure application logs with `console_log` and `error_log`, or with an `observability` block that uses `provider console` or `provider file`.

There is no separate error log signal. The `error_log` directive is the file sink for the application log signal.

## Access logs

```ferric
example.com {
    log access.log {
        format json
        fields method path status duration_secs
    }
}
```

| Directive | Arguments     | Description                                                          | Default    |
| --------- | ------------- | -------------------------------------------------------------------- | ---------- |
| `format`  | `<string>`    | Formatter name. Available formatters depend on the loaded modules.   | none       |
| `fields`  | `<string>...` | Fields to include. When you omit this, the server emits all fields.  | all fields |

`log` and `error_log` always write to the file that they name, and `console_log` to the console. `log` or `error_log` without a path is an error, and `false` instead of the path turns the directive off. Their blocks therefore cannot have a `provider`, nor `access_log` in `log` or `error_log` in `error_log`. Use an `observability` block to choose the provider.

> [!tip]
> If Ferric does not write log files, check the file path and the write permissions of the Ferric process. For global settings, see [Core directives](/docs/configuration/server/core-directives#observability).

### Access log fields

| Field                 | Description                                              |
| --------------------- | -------------------------------------------------------- |
| `path`                | Request URI path, for example `/index.html`              |
| `path_and_query`      | Request URI with path and query                          |
| `method`              | HTTP request method, for example `GET` or `POST`         |
| `version`             | HTTP version, for example `HTTP/1.1` or `HTTP/2.0`       |
| `scheme`              | Request scheme: `http` or `https`                        |
| `client_ip`           | Client IP address                                        |
| `client_port`         | Client port number                                       |
| `client_ip_canonical` | Client IP in canonical form                              |
| `server_ip`           | Server IP address                                        |
| `server_port`         | Server port number                                       |
| `server_ip_canonical` | Server IP in canonical form                              |
| `auth_user`           | Authenticated username, or `-` if not authenticated      |
| `status`              | HTTP response status code                                |
| `content_length`      | Response content length, or `-` if not available         |
| `duration_secs`       | Request processing duration in seconds                   |
| `timestamp`           | Request timestamp in CLF format                          |
| `header_<name>`       | Request header values, one field per header              |
| `res_header_<name>`   | Response header values, one field per header             |
| `span_id`             | Trace span ID, when W3C trace context is available       |
| `trace_id`            | Trace ID, when W3C trace context is available            |

> [!important]
> Access logs omit sensitive fields such as `header_cookie`, `header_authorization`, and `res_header_set_cookie`.

Active pipeline modules can add access log fields. A field appears only when its module handles the request.

### Cancelled requests

Each request gets one line, when its response starts. A request that ends before that has the status `499`, no `content_length`, and the time until its end in `duration_secs`. The client never sees this status. It means one of these:

- The client cancelled the request, or closed its HTTP/2 or HTTP/3 connection.
- The client broke off an upload, or sent an invalid body, over HTTP/1.1. If the connection still works, Ferric answers with `400`.

Ferric doesn't notice when an HTTP/1.1 client leaves without an upload. Such a request goes on, and is logged with the status of its response.

Metrics and request spans have the same status. [Rate limits](/docs/configuration/content/rate-limit) count these requests like others. To ban clients that cancel many requests, add `499` to the `status_codes` of an [error rate threshold](/docs/configuration/content/abuse-ban#error-rate-threshold). The circuit breaker doesn't count a cancelled request as a failure of the backend.

## Log formats

### JSON

The `json` formatter writes one JSON object per line. It requires the `logformat-json` module.

```ferric
example.com {
    log access.log {
        format json
    }
}
```

```json
{
  "method": "GET",
  "path": "/index.html",
  "status": 200,
  "duration_secs": 0.012,
  "client_ip": "127.0.0.1",
  "remote_ip": "127.0.0.1"
}
```

Use `fields` to limit the output. Without `fields`, the server emits all available fields.

### Text

The `text` formatter writes a plain text line from a pattern. It requires the `logformat-text` module. The default pattern is Enhanced Combined Log Format (ECLF): CLF with the `Host` header and trace ID fields.

```ferric
example.com {
    log access.log {
        format text
    }
}
```

```text
127.0.0.1 - frank [05/Apr/2026:14:32:01 +0200] "GET /index.html HTTP/1.1" 200 1234 "http://www.example.com/start.html" "Mozilla/5.0" "www.example.com" "abc123def456"
```

### Format strings

The `access_pattern` directive sets the text pattern. Common patterns:

**Enhanced Combined Log Format (Ferric default):**

```text
%client_ip - %auth_user [%t] "%method %path_and_query %version" %status %content_length "%{Referer}i" "%{User-Agent}i" "%{Host}i" "%trace_id"
```

**Combined Log Format (Apache and Nginx standard):**

```text
%client_ip - %auth_user [%t] "%method %path_and_query %version" %status %content_length "%{Referer}i" "%{User-Agent}i"
```

**Common Log Format (CLF):**

```text
%client_ip - %auth_user [%t] "%method %path_and_query %version" %status %content_length
```

### Pattern syntax

| Token             | Description                                        | Example                            |
| ----------------- | -------------------------------------------------- | ---------------------------------- |
| `%field_name`     | Access log field                                   | `%client_ip`, `%status`, `%method` |
| `%{Header-Name}i` | Request header                                     | `%{Referer}i`, `%{User-Agent}i`    |
| `%{Header-Name}o` | Response header                                    | `%{Content-Type}o`                 |
| `%{format}t`      | Timestamp with custom format                       | `%{%Y-%m-%d %H:%M:%S}t`            |
| `%t`              | Timestamp with `timestamp_format` or the CLF default | `%t`                             |
| `%%`              | Literal `%` character                              | `%%`                               |
| Other text        | Copied unchanged                                   | `"`, `-`                           |

`%{format}t` and `timestamp_format` use strftime syntax. An invalid format is a configuration error. So is a `%` that starts none of these tokens. Ferric writes `-` for a field or header that the request does not have.

Header names are case-insensitive. Ferric converts hyphens to underscores internally. Use `%{Header-Name}o` for response headers.

## Application log formats

The `error_format` directive sets the format of application log messages. It works in the `observability { provider file ... }` block and in the `error_log` shorthand block. Supported values are `text` (default) and `json`.

```ferric
example.com {
    error_log /var/log/ferric/error.log {
        error_format json
    }
}
```

Text example:

```text
[2026-04-05 14:32:01.123 INFO] Request processed successfully
[2026-04-05 14:32:01.124 DEBUG] Cache miss for key: user:123
[2026-04-05 14:32:01.125 ERROR] [trace=abc123def456] Upstream connection refused
```

JSON example:

```json
{"timestamp":1781327817042,"summary":"Request processed","message":"Request processed successfully","level":"INFO","target":"ferric::http","attributes":{},"trace_context":null}
{"timestamp":1781327818364,"summary":"Upstream connection refused","message":"Upstream connection refused by http://10.0.0.1:3000","level":"ERROR","target":"ferric::proxy","attributes":{"upstream":"http://10.0.0.1:3000"},"trace_context":{"trace_id":"abc123def456","span_id":"789012345678","sampled":true}}
```

| Field           | Description                                                     |
| --------------- | --------------------------------------------------------------- |
| `timestamp`     | Unix timestamp in milliseconds                                  |
| `summary`       | Short description that is the same for each event of a kind      |
| `message`       | Full message, with details such as the reason of an error       |
| `level`         | Severity level: `ERROR`, `WARN`, `INFO`, or `DEBUG`             |
| `target`        | Module target that emitted the log                              |
| `attributes`    | Typed key-value pairs attached to the event                     |
| `trace_context` | W3C trace context (`trace_id`, `span_id`, `sampled`), or `null` |

> [!note]
> `error_format` applies to the `file` provider and the `error_log` shorthand. Console logs use native formatting based on the log level.

## Admin API logs

The admin API emits structured log events for these operations:

| Event                         | Level | Condition               |
| ----------------------------- | ----- | ----------------------- |
| Admin config reload completed | INFO  | `POST /reload` succeeds |
| Admin config reload failed    | ERROR | `POST /reload` fails    |
| Admin config queried          | INFO  | `GET /config` requested |

## Reload logs

The `metrics-reload` module emits application log events during configuration reloads:

| Level  | Message                                  | Trigger                                                                          |
| ------ | ---------------------------------------- | -------------------------------------------------------------------------------- |
| `INFO` | `Reloading configuration...`             | A reload starts                                                                  |
| `WARN` | `The reload reported an error: {error}`  | The reload was refused, or a part of the new configuration could not be started |

The main log of Ferric tells the two cases apart. After `The configuration reload was refused`, the previous configuration stays in use. After `A part of the new configuration does not work`, the rest of the new configuration is in use.

These events use the `ferric-metrics-reload` target.

### Structured reload events

| Summary                    | Level  | Attributes                                         |
| -------------------------- | ------ | -------------------------------------------------- |
| Configuration reload       | `INFO` | none                                               |
| Configuration reload error | `WARN` | `error.message` (string): the reload error message |

### Error log attributes

The server attaches these attributes to structured error logs:

| Attribute        | Description                                            |
| ---------------- | ------------------------------------------------------ |
| `error.type`     | Error category                                         |
| `error.message`  | Human-readable error description                       |
| `client.address` | Client IP address, when available                      |
| `client.port`    | Client port, when available                            |
| `server.address` | Server IP or Unix socket address, when available       |
| `server.port`    | Server port, when available                            |

`error.type` values include `bad_request`, `uri_too_long`, `request_framing_error`, `timeout`, `tcp_connection_error`, `tcp_tls_handshake_error`, `tcp_stream_error`, and `quic_stream_error`.

Ferric includes `client.address` and `server.address` in:

- Bad request (400), timeout (408) and unsupported transfer coding (501) logs. These requests fail before handler execution.
- TLS handshake failure logs, when a TLS connection fails to establish or negotiate a protocol.
- TCP connection error logs, when an HTTP/1.x or HTTP/2 connection has a transport-level error.
- HTTP/2 stream error logs, with `error.type` `tcp_stream_error` or `unix_stream_error`.
- HTTP/3 stream error logs, with `error.type` `quic_stream_error`.
- Request validation error logs for invalid Host headers, malformed URLs, CONNECT path errors, and URL sanitization failures.

Connection-level errors, such as accept failures and PROXY protocol errors, do not include IP attributes. These errors occur before the server resolves the socket address.

## Log filenames

The `log` and `error_log` directives support `{{variable}}` interpolation in file paths. Use it for per-host access logs or per-target error logs.

```ferric
example.com {
    log "/var/log/ferric/{{accesslog.header_host}}/access.log"
}
```

### Access log variables

Access log fields are available as variables with the `accesslog.` prefix.

| Variable                        | Description                                                 |
| ------------------------------- | ----------------------------------------------------------- |
| `accesslog.path`                | Request URI path                                            |
| `accesslog.path_and_query`      | Request URI with path and query                             |
| `accesslog.method`              | HTTP request method                                         |
| `accesslog.version`             | HTTP version                                                |
| `accesslog.scheme`              | Request scheme: `http` or `https`                           |
| `accesslog.client_ip`           | Client IP address                                           |
| `accesslog.client_port`         | Client port number                                          |
| `accesslog.client_ip_canonical` | Client IP in canonical form                                 |
| `accesslog.server_ip`           | Server IP address                                           |
| `accesslog.server_port`         | Server port number                                          |
| `accesslog.server_ip_canonical` | Server IP in canonical form                                 |
| `accesslog.auth_user`           | Authenticated username, or `-`                              |
| `accesslog.status`              | HTTP response status code                                   |
| `accesslog.content_length`      | Response content length, or `-`                             |
| `accesslog.duration_secs`       | Request processing duration in seconds                      |
| `accesslog.timestamp`           | Request timestamp in CLF format                             |
| `accesslog.header_<name>`       | Request header values. Lowercase, hyphens replaced with underscores. |
| `accesslog.res_header_<name>`   | Response header values. Lowercase, hyphens replaced with underscores. |
| `accesslog.trace_id`            | Trace ID, when W3C trace context is available               |
| `accesslog.span_id`             | Trace span ID, when W3C trace context is available          |

> [!important]
> Filename interpolation omits sensitive fields such as `header_cookie` and `header_authorization`.

Active pipeline modules can add fields. These fields are available as `accesslog.<field_name>` when the module handles the request.

### Application log variables

Application log event fields are available as variables with the `log.` prefix.

| Variable          | Description                                                |
| ----------------- | ---------------------------------------------------------- |
| `log.level`       | Severity level: `ERROR`, `WARN`, `INFO`, or `DEBUG`        |
| `log.target`      | Module target that emitted the log                         |
| `log.message`     | Full-text log message                                      |
| `log.summary`     | Short summary, which is the body of OTLP log records       |
| `log.trace_id`    | Trace ID, when W3C trace context is available              |
| `log.span_id`     | Trace span ID, when W3C trace context is available         |
| `log.<attribute>` | Structured attribute attached to the log event             |

Common attribute keys include `error.type`, `error.message`, `client.address`, `server.address`, and `upstream.address`. The available keys depend on the log event source.

### Values in paths

A client can choose many of these values, so each one stays inside one part of the path. Ferric replaces `/`, `\`, control characters, and dots at the start or end of a value with `_`, replaces an empty value with `_`, and cuts a value after 128 bytes. It also cuts each file or directory name in the path after 240 bytes, so that several long values next to each other still give a valid name. For example, `{{accesslog.path}}` for `/blog/post` gives `_blog_post`, not nested directories. On Windows, Ferric also replaces the characters that file names cannot contain.

### Environment variables

Use environment variables in log filenames with the `env.` prefix:

```ferric
example.com {
    log "/var/log/ferric/{{env.CUSTOMER_NAME}}/access.log"
}
```

Ferric uses environment values as they are, including `/`.

> [!warning]
> High-cardinality variables such as `{{accesslog.client_ip}}` or `{{accesslog.timestamp}}` create one file per unique value, which can fill the disk. Ferric keeps at most 128 log files open and closes the least recently used one. Use variables with bounded value sets, such as `{{log.level}}`. `{{accesslog.header_host}}` is bounded only when the host block names its hostnames: with a wildcard or a catch-all host, the client chooses the value.

## Trace IDs in logs

Console and file loggers prefix each message with `[trace=<trace_id>]` when a trace context exists. You can filter logs by trace ID without an OTLP backend.

```text
[2026-04-05 14:32:01.123 INFO] [trace=abc123def456] Request processed successfully
[2026-04-05 14:32:01.124 DEBUG] [trace=abc123def456] Cache miss for key: user:123
```

> [!tip]
> Ferric always enables trace context. Trace IDs appear in console and file logs without extra configuration.

## See also

- [Tracing](/docs/configuration/observability/tracing): trace context propagation, baggage, and sampling
- [OTLP observability](/docs/configuration/observability/otlp): export logs over OTLP
- [Core directives](/docs/configuration/server/core-directives#observability): global observability settings
