---
title: "Configuration: HTTP headers and CORS"
description: "Add, replace, or remove response headers, and configure Cross-Origin Resource Sharing."
---

`header` changes response headers before Ferric sends them. `cors` adds Cross-Origin Resource Sharing headers and answers preflight requests.

## `header`

| Syntax                 | Effect                                        |
| ---------------------- | --------------------------------------------- |
| `header +Name "value"` | Add a header. Existing headers stay.          |
| `header -Name`         | Remove every instance of the header.          |
| `header Name "value"`  | Replace the header with a single value.       |

Header values support `{{...}}` interpolation.

```ferric
example.com {
    header +X-Client-IP "{{remote.ip}}"
    header X-Powered-By "Ferric"
    header -Server
}
```

Ferric applies the `header` directives of outer blocks first and those of inner blocks, such as `location`, last. An inner `header` therefore overrides an outer one with the same name.

A name or value that a header cannot have, a missing value, and more than one value are configuration errors.

### Interpolation variables

| Variable             | Value                              |
| -------------------- | ---------------------------------- |
| `{{remote.ip}}`      | Client IP address.                 |
| `{{remote.port}}`    | Client port.                       |
| `{{server.ip}}`      | Listening IP address.              |
| `{{server.port}}`    | Listening port.                    |
| `{{request.host}}`   | Host that the request names.       |
| `{{request.scheme}}` | `http` or `https`.                 |
| `{{env.NAME}}`       | Environment variable `NAME`.       |

For header interpolation, `remote.ip` and `server.ip` convert IPv4-mapped IPv6 addresses to IPv4. See [Conditionals and variables](../fundamentals/conditionals.md#ip-canonicalization) and [HTTP host directives](/docs/configuration/server/host) for details. For the full variable reference, see [Conditionals and variables](../fundamentals/conditionals.md#built-in-variables).

Ferric leaves an unresolved variable as `{{name}}` in the output.

## `cors`

```ferric
example.com {
    cors {
        origins https://example.com https://app.example.com
        methods GET POST PUT DELETE
        headers Content-Type Authorization
        credentials
        max_age 86400
        expose_headers X-Custom-Header
    }
}
```

| Nested directive | Arguments     | Description                                     | Default              |
| ---------------- | ------------- | ----------------------------------------------- | -------------------- |
| `origins`        | `<string>...` | Allowed origins. Use `"*"` for all.             | none (CORS disabled) |
| `methods`        | `<string>...` | Allowed methods for preflight.                  | none                 |
| `headers`        | `<string>...` | Allowed request headers for preflight.          | none                 |
| `credentials`    | `<bool>`      | Allow credentials such as cookies and auth headers. | `false`          |
| `max_age`        | `<duration>`  | Preflight cache duration, for example `86400` (seconds) or `"1d"`. | none |
| `expose_headers` | `<string>...` | Response headers exposed to the browser.        | none                 |

`origins` accepts interpolation, for example `{{request.header.origin}}` to reflect the `Origin` header. With no `origins` value, CORS stays disabled. Only the `cors` block of the innermost matching block applies. Blocks are not merged, so repeat the options that an inner block should keep. A second `cors` in the same block is a configuration error, unless it is `cors false`. `cors false` turns CORS off, for example in a `location`. A `max_age` that is negative or not a duration is a configuration error.

### Preflight and response headers

Ferric answers a preflight request when an `OPTIONS` request has both `Origin` and `Access-Control-Request-Method`. If `cors` allows the origin, the response is `204 No Content` with the CORS headers and the headers of `header` directives. For other origins the request goes on to the next stages, such as the reverse proxy.

With CORS enabled, Ferric adds CORS headers to all responses, including error responses: `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, `Access-Control-Max-Age`, `Access-Control-Expose-Headers`, and `Vary: Origin`.

### Origin matching

- With `"*"` in `origins`, Ferric allows any origin and sets `Access-Control-Allow-Origin` to `*`.
- Otherwise, Ferric compares the request `Origin` with the list. On a match it echoes the origin back. On a mismatch it adds no CORS headers.
- An origin in the list is written as browsers send it: a scheme, a host, and a port that is not the default one, in lowercase and without a path, such as `https://example.com:8443`. `null` is also possible. Other values are configuration errors, and so are methods and header names that HTTP does not allow.

Allow all origins:

```ferric
api.example.com {
    cors {
        origins "*"
        methods GET POST
        headers Content-Type Authorization
        credentials false
        max_age 3600
    }
}
```

Allow specific origins with credentials:

```ferric
api.example.com {
    cors {
        origins https://app.example.com https://admin.example.com
        methods GET POST PUT DELETE OPTIONS
        headers Content-Type Authorization X-Request-ID
        credentials
        max_age 86400
        expose_headers X-Total-Count X-Page
    }
}
```

If CORS headers do not appear, check that you set `origins`.

## Best practices

`ferric doctor` reports this check for directives on this page.

- `cors { credentials true }` with `origins "*"`: credentials plus wildcard origins defeat browser same-origin protection. Use explicit trusted origins when you allow credentials.

## Observability

### Trace spans

The headers stage sets these attributes on its `ferric.stage.headers` span.

| Attribute              | Type | Description                         |
| ---------------------- | ---- | ----------------------------------- |
| `ferric.headers.set`   | int  | Number of response headers set.     |
| `ferric.headers.unset` | int  | Number of response headers removed. |
