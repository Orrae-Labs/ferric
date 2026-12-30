---
title: "Configuration: SCGI support"
description: "Forward requests to SCGI backends over TCP or Unix sockets."
---

`scgi` forwards requests to an external application server with the SCGI protocol. Ferric does not start local processes for SCGI.

A named host does not inherit `scgi` from the wildcard `*` host. It still inherits from global defaults, and a `location` block inherits `scgi` from its host.

```ferric
example.com {
    scgi {
        backend tcp://127.0.0.1:4000
        environment APP_ENV "production"
    }
}
```

| Form                         | Effect                                        |
| ---------------------------- | --------------------------------------------- |
| `scgi <url: string>`         | Enables SCGI and sets the backend URL.        |
| `scgi <url: string> { ... }` | Enables SCGI, sets the URL, and adds options. |
| `scgi { ... }`               | Enables SCGI and configures nested directives. |
| `scgi false`                 | Disables SCGI for the current scope.          |

## `backend`

| Nested directive | Arguments       | Description                                                        | Default |
| ---------------- | --------------- | ------------------------------------------------------------------ | ------- |
| `backend`        | `<url: string>` | Backend URL: `tcp://host:port` or `unix:///path/to/socket`.        | none    |

```ferric
example.com {
    scgi {
        backend unix:///var/run/app.sock
    }
}
```

Give the URL here or as the argument of `scgi`, not in both places. Without a URL, or with one that isn't valid, Ferric refuses the configuration. TCP URLs must include a host and a port, and nothing else. Unix socket paths must be absolute, and are not percent-decoded.

The URL supports interpolation. Ferric checks a URL with a variable of the request, such as `{{request.host}}`, only when it has the request.

A block can have one `scgi` directive; only `scgi false` may follow it. An `scgi` in a `location` or another inner block replaces the outer one as a whole, `environment` included.

If Ferric gets no usable response, it logs the reason, and the client gets one of these statuses. The request stops there: later stages, such as `proxy`, don't run.

| Failure                                                                   | Status | `error.type`          |
| ------------------------------------------------------------------------- | ------ | --------------------- |
| Nothing listens at the address, or the host is unreachable                | `503`  | `service_unavailable` |
| The backend did not accept the connection in time                         | `504`  | `connect_timeout`     |
| The connection failed for another reason, such as missing permissions     | `502`  | `connect_failed`      |
| The backend closed the connection without a response                      | `502`  | `no_response`         |
| The headers of the response are not valid                                 | `502`  | `invalid_response`    |
| The upload of the client broke off before a response                      | `400`  | `request_body_error`  |
| The URL has a variable of the request in it, and is not valid with it     | `500`  | `invalid_url`         |

Headers of a response are not valid if they do not end with an empty line, or take more than 16 KiB. This includes a `Status` that doesn't start with a number of three digits, such as `Status: OK`, a `Content-Length` that is not a number, or several that differ.

If an upload ends early, Ferric resets a TCP connection, so that the application gets an error instead of the end of the body. This covers a client that disconnects or cancels the request, an upload that stalls or reaches the [`timeout`](/docs/configuration/server/host#timeout) of the request, and the end of Ferric itself.

A Unix socket has no reset: the application gets the normal end of the connection in all of these cases. It must compare the length of the body with `CONTENT_LENGTH` before it uses the upload.

### `environment`

| Nested directive | Arguments                        | Description                                                    | Default |
| ---------------- | -------------------------------- | -------------------------------------------------------------- | ------- |
| `environment`    | `<name: string> <value: string>` | Set an environment variable for the backend. Repeatable.        | none    |

```ferric
example.com {
    scgi {
        backend tcp://127.0.0.1:4000
        environment APP_ENV "production"
        environment APP_SECRET "{{env.APP_SECRET}}"
        environment RUBY_VERSION "3.3"
    }
}
```

Values use the same interpolation syntax as other directives, but names can't have variables. The name is always changed to uppercase; if two directives have the same name, the last one counts. Some variables [can't be changed](#environment-variables).

Ferric removes the `Proxy` request header to prevent the [httpoxy](https://httpoxy.org/) vulnerability, and the headers that are only for the connection of the client: `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and `Upgrade`. It sets `SERVER_SOFTWARE`, `SERVER_NAME`, `SERVER_ADDR`, `SERVER_PORT`, `REQUEST_URI`, `QUERY_STRING`, `PATH_INFO`, `SCRIPT_NAME`, `AUTH_TYPE`, `REMOTE_USER`, and `SERVER_ADMIN` automatically.

Ferric also drops request headers whose name contains a character other than letters, digits, and hyphens, such as `Remote_User` or `Remote.User`. Their variable would be the same as that of `Remote-User` (`HTTP_REMOTE_USER`), so a client could forge a header that your application trusts. This includes headers that the `copy` option of `auth_to` sets, so use names with hyphens there. The variable name in your application stays the same.

### `request_buffer`

| Nested directive | Arguments         | Description                                                                          | Default   |
| ---------------- | ----------------- | ------------------------------------------------------------------------------------ | --------- |
| `request_buffer` | `<bytes: number>` | Largest request body without a `Content-Length` that Ferric accepts, in bytes.       | `1048576` |

```ferric
example.com {
    scgi {
        backend tcp://127.0.0.1:4000
        request_buffer 8388608
    }
}
```

SCGI applications need the length of a request body in `CONTENT_LENGTH`. Some clients don't send it, for example with `Transfer-Encoding: chunked` or when they stream an upload over HTTP/2 or HTTP/3. Ferric then reads the whole body into memory first and sets `CONTENT_LENGTH` itself. If the body is longer than `request_buffer`, the client gets `411 Length Required`. With `0`, this applies to every body without a length.

Each such request can take this much memory, so choose the value with the number of concurrent uploads in mind. A body with a `Content-Length` has no limit here, and Ferric passes it on as it arrives.

### `pass_authorization`

| Nested directive     | Arguments             | Description                                                                              | Default |
| -------------------- | --------------------- | ---------------------------------------------------------------------------------------- | ------- |
| `pass_authorization` | `<boolean: optional>` | Pass `Authorization` on also when `basic_auth` has authenticated the request with it.     | `false` |

```ferric
example.com {
    scgi {
        backend tcp://127.0.0.1:4000
        pass_authorization
    }
}
```

When [`basic_auth`](/docs/configuration/security/basic-auth) has checked the password in the `Authorization` header, the application doesn't get this header. It gets the username in `REMOTE_USER` and the scheme in `AUTH_TYPE`. Without `basic_auth`, the application gets `Authorization` in `HTTP_AUTHORIZATION`, so that it can check the credentials itself. It never gets `Proxy-Authorization`.

Turn `pass_authorization` on only for applications that need the password as well, for example PHP code that reads `PHP_AUTH_USER` and `PHP_AUTH_PW` behind `basic_auth`. A flaw in the application, or a page that prints its variables such as `phpinfo()`, can then reveal the passwords of your users.

## Environment variables

Ferric sets these SCGI environment variables automatically.

| Variable          | Description                                                        |
| ----------------- | ------------------------------------------------------------------ |
| `SERVER_SOFTWARE` | Always `Ferric`.                                                   |
| `SERVER_NAME`     | Host that the client requested, without the port. The local server address when there is no valid `Host` header. |
| `SERVER_ADDR`     | Local server address.                                              |
| `SERVER_PORT`     | Server port.                                                       |
| `REMOTE_ADDR`     | IP address of the client. |
| `REMOTE_HOST`     | The same IP address, because Ferric doesn't look up names. |
| `REMOTE_PORT`     | Port of the client. |
| `REQUEST_METHOD`  | HTTP method.                                                       |
| `REQUEST_URI`     | Original request URI.                                              |
| `QUERY_STRING`    | Query string, empty when there is none.                            |
| `PATH_INFO`       | Decoded path of the request, without the prefix of a matched `location` and after rewrites. |
| `SCRIPT_NAME`     | Empty, because the application handles every path.                 |
| `AUTH_TYPE`       | Authentication type from the `Authorization` header, such as `Basic` or `Bearer`. |
| `REMOTE_USER`     | Authenticated username, when available.                            |
| `SERVER_ADMIN`    | Administrator email from `admin_email`.                            |
| `HTTPS`           | `on` when the connection is encrypted.                             |

If the application runs below a prefix and builds links from `SCRIPT_NAME`, set the prefix, for example with `environment SCRIPT_NAME "/app"` in `location /app`. `REQUEST_URI` always has the path that the client asked for.

An `environment` directive overrides an automatically set variable with the same name, for example `SCRIPT_NAME` or `QUERY_STRING`. These variables can't be changed, and an `environment` directive for one of them is a configuration error:

| Variable                                     | Reason                                                                                                 |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `GATEWAY_INTERFACE`                          | Programs tell from it that they run for a web server.                                                  |
| `HTTP_PROXY`                                 | Programs ignore it or take it from a request header ([httpoxy](https://httpoxy.org/)).                  |
| `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT`  | Applications trust them for access rules and logs. Behind a proxy, use `client_ip_from_header`.          |
| `CONTENT_LENGTH`                             | With another length, an application takes a part of the body for the whole, or waits for more.         |
| `SCGI`                                       | It names the protocol.                                                                                 |

`environment` also replaces the variable of a request header: with `environment HTTP_X_FOO "value"`, a client can't change `HTTP_X_FOO` with an `X-Foo` header.

SCGI applications receive `REMOTE_USER` and `AUTH_TYPE` only with a module that sets the authenticated user, such as `http-basicauth`.

## Redirects

If the application sends `Location` without `Status`, the client gets a 302 redirect, whether `Location` is a full URL or a path such as `/login`. RFC 3875 section 6.2.2 asks the server to serve a path itself, without a redirect. Ferric deliberately doesn't do this, because the application could then reach a path past its access rules. The client requests the new path, and all rules apply. To choose another status code, send `Status` as well.

## Authentication

With an authentication module such as `http-basicauth`, Ferric fills `AUTH_TYPE` and `REMOTE_USER` in the SCGI request. It takes the authentication type from the `Authorization` header, for example `Basic` or `Bearer`.

```ferric
example.com {
    root /var/www/html

    basic_auth {
        users {
            admin "$argon2id$v=19$m=19456,t=2,p=1$..."
        }
    }

    scgi tcp://127.0.0.1:4000
}
```

## Trace context injection

When a trace context exists, Ferric injects the W3C Trace Context headers into the SCGI request and maps them to CGI-style variables.

| Header        | SCGI environment variable |
| ------------- | ------------------------- |
| `traceparent` | `HTTP_TRACEPARENT`        |
| `tracestate`  | `HTTP_TRACESTATE`         |
| `baggage`     | `HTTP_BAGGAGE`            |

This gives end-to-end distributed tracing for SCGI backend applications. No per-module configuration is required. Trace context injection depends on whether a trace context exists. See [Tracing configuration](/docs/configuration/observability/tracing) for trace generation and sampling.

## Observability

### Logs

`ERROR`: a request gets no usable response. The message includes the reason. If the client broke its upload off, the level is `WARN`.

| Event                    | Level | Attributes                                      |
| ------------------------ | ----- | ----------------------------------------------- |
| For example, SCGI service unavailable | ERROR | `upstream.address` (string): backend server URL. |

### Metrics

| Metric                          | Type      | Attributes                                                        | Description                                       |
| ------------------------------- | --------- | ----------------------------------------------------------------- | ------------------------------------------------- |
| `ferric.scgi.requests`          | Counter   | none                                                              | SCGI requests processed.                          |
| `ferric.scgi.failures`          | Counter   | `error.type` (see [`backend`](#backend)), `ferric.scgi.backend_url` | Requests that failed before the backend responded. |
| `ferric.scgi.upstream.duration` | Histogram | `ferric.scgi.backend_url`                                         | Backend request processing time.                  |

### Access log fields

| Field                     | Type   | Description       |
| ------------------------- | ------ | ----------------- |
| `ferric.scgi.backend_url` | string | SCGI backend URL. |

### Trace spans

The SCGI stage sets these attributes on its `ferric.stage.scgi` span.

| Attribute                   | Type   | Description                                            |
| --------------------------- | ------ | ------------------------------------------------------ |
| `http.response.status_code` | int    | Status code returned by the SCGI backend.              |
| `ferric.scgi.backend_url`   | string | SCGI backend URL.                                      |
| `error.type`                | string | Error type on failure. Highlights the span in the trace UI. |
