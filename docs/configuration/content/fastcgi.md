---
title: "Configuration: FastCGI support"
description: "Forward requests to FastCGI backends over TCP or Unix sockets, with pooling and keepalive."
---

`fcgi` forwards requests to an external FastCGI application server. Ferric supports TCP and Unix socket backends, connection pooling, and keepalive.

A named host does not inherit `fcgi` or `fcgi_php` from the wildcard `*` host. Both still inherit from global defaults, and a `location` block inherits them from its host.

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:4000
        environment APP_ENV production
    }
}
```

You can repeat `fcgi` and `fcgi_php` directives to configure several backends.

| Form                         | Effect                                                          |
| ---------------------------- | --------------------------------------------------------------- |
| `fcgi`                       | Enables FastCGI with defaults. Set the backend with `backend`.  |
| `fcgi true`                  | Explicitly enables FastCGI.                                     |
| `fcgi false`                 | Disables FastCGI for the current scope.                         |
| `fcgi <url: string>`         | Enables FastCGI and sets the backend URL.                       |
| `fcgi <url: string> { ... }` | Enables FastCGI, sets the URL, and configures nested directives. |
| `fcgi { ... }`               | Enables FastCGI and configures nested directives.               |

## Several backends

A block can have several `fcgi` directives if each one gets requests of its own. All of them need [`pass false`](#pass) and different extensions:

```ferric
example.com {
    root /var/www/html
    fcgi tcp://127.0.0.1:9000 {
        pass false
        extension ".php"
    }
    fcgi tcp://127.0.0.1:9001 {
        pass false
        extension ".cgi" ".pl"
    }
}
```

An `fcgi` that would get no requests because of another `fcgi` or `fcgi_php` in the same block is a configuration error.

The `fcgi` directives in a `location` or another inner block replace those of the outer blocks as a whole, their `environment` included. `fcgi false` turns the outer ones off, and those before it in the same block. The same applies to `fcgi_php`, which can be there only once. `fcgi` and `fcgi_php` don't replace each other.

## `backend`

| Nested directive | Arguments       | Description                                                        | Default |
| ---------------- | --------------- | ------------------------------------------------------------------ | ------- |
| `backend`        | `<url: string>` | Backend URL: `tcp://host:port` or `unix:///path/to/socket`.        | none    |

```ferric
example.com {
    fcgi {
        backend unix:///run/php/php8.4-fpm.sock
    }
}
```

Give the URL here or as the argument of `fcgi`, not in both places. Without a URL, or with one that isn't valid, Ferric refuses the configuration. TCP URLs must include a host and a port, and nothing else. Unix socket paths must be absolute, and are not percent-decoded.

The URL supports interpolation. Ferric checks a URL with a variable of the request, such as `{{request.host}}`, only when it has the request.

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

If the application writes to stderr, Ferric logs a `WARN` message with the trimmed output at the end of the request, also when there is no response. Output on stderr doesn't change the response.

### `extension`

| Nested directive | Arguments  | Description                                                              | Default |
| ---------------- | ---------- | ------------------------------------------------------------------------ | ------- |
| `extension`      | `<string>` | Register a file extension for the backend. Repeatable, accepts several.   | none    |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        pass false
        extension ".php"
        extension ".php5" ".php7"
    }
}
```

Extensions start with a dot and match case-insensitively. The backend processes matching files anywhere in the document root. This needs [`pass false`](#pass), and `pass false` needs at least one `extension`. `fcgi_php` registers `.php` for you.

Without an `index` directive, `.php` adds `index.php` and `.cgi` adds `index.cgi` before the usual index files, for the extensions of all `fcgi` and `fcgi_php` directives of the scope together. The index files of a `cgi` directive in the same scope are added too.

### `environment`

| Nested directive | Arguments                        | Description                                                    | Default |
| ---------------- | -------------------------------- | -------------------------------------------------------------- | ------- |
| `environment`    | `<name: string> <value: string>` | Set a FastCGI environment variable for the backend. Repeatable. | none    |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        environment APP_ENV "production"
        environment APP_SECRET "{{env.APP_SECRET}}"
        environment RUBY_VERSION "3.3"
    }
}
```

Values use the same interpolation syntax as other directives, but names can't have variables. The name is always changed to uppercase; if two directives have the same name, the last one counts. Some variables [can't be changed](#environment-variables).

Ferric removes the `Proxy` request header to prevent the [httpoxy](https://httpoxy.org/) vulnerability, and the headers that are only for the connection of the client: `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and `Upgrade`. It sets `SERVER_SOFTWARE`, `SERVER_NAME`, `SERVER_ADDR`, `SERVER_PORT`, `REQUEST_URI`, `QUERY_STRING`, `PATH_INFO`, `SCRIPT_NAME`, `AUTH_TYPE`, `REMOTE_USER`, and `SERVER_ADMIN` automatically. The working directory is the directory that contains the script file.

Ferric also drops request headers whose name contains a character other than letters, digits, and hyphens, such as `Remote_User` or `Remote.User`. Their variable would be the same as that of `Remote-User` (`HTTP_REMOTE_USER`), so a client could forge a header that your application trusts. This includes headers that the `copy` option of `auth_to` sets, so use names with hyphens there. The variable name in your application stays the same.

### `pass`

| Nested directive | Arguments             | Description                                                          | Default |
| ---------------- | --------------------- | -------------------------------------------------------------------- | ------- |
| `pass`           | `<boolean: optional>` | Send all requests to the backend, or only files that match `extension`. | `true`  |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        pass false
        extension ".php"
    }
}
```

With `pass true`, Ferric forwards every request to the backend. With `pass false`, requests go through the file pipeline, and only files with a registered extension reach the backend. This is how you send one file type to FastCGI and serve the rest statically.

### `keepalive`

| Nested directive | Arguments             | Description                                              | Default |
| ---------------- | --------------------- | -------------------------------------------------------- | ------- |
| `keepalive`      | `<boolean: optional>` | Reuse backend connections across requests.               | `false` |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        keepalive
    }
}
```

Ferric keeps idle connections in a pool. Combine keepalive with `limit` to cap the pool for each upstream. Keepalive helps high-traffic sites where connection setup is expensive.

A connection is used again only after the application has ended the last request and has read all of its body. If the client disconnects before the end of the response, Ferric closes the connection, with or without `keepalive`. It also closes a connection on which the application sends something between two requests.

An application may close an idle connection at any time. PHP-FPM does it when a worker has reached `pm.max_requests`. If this happens just when Ferric uses the connection, Ferric sends the request once more, on a new connection, in these cases:

- Ferric had not sent anything of the request yet. The method doesn't matter.
- The request was sent, but its method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT` or `DELETE`), nothing of its body was sent, and no part of a response has arrived.

Otherwise, the client gets `502 Bad Gateway`. This is on purpose for methods such as `POST` and `PATCH`: the application may have processed the request before it closed the connection, and must not process it twice ([RFC 9110, section 9.2.2](https://www.rfc-editor.org/rfc/rfc9110#section-9.2.2)). An application that does something on `GET` that must not happen twice should run without `keepalive`.

The requests on a connection have the IDs 1 and 2 in turn, so that late output for one request can't become a part of the next response. PHP-FPM and applications with libfcgi support this. Your own application must answer with the ID of the request that it got. If it always answers with 1, every second request on a connection gets a `502`, and Ferric logs `the application answered with the ID of another request`. Correct the application, or turn `keepalive` off.

### `request_buffer`

| Nested directive | Arguments         | Description                                                                          | Default   |
| ---------------- | ----------------- | ------------------------------------------------------------------------------------ | --------- |
| `request_buffer` | `<bytes: number>` | Largest request body without a `Content-Length` that Ferric accepts, in bytes.       | `1048576` |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        request_buffer 8388608
    }
}
```

FastCGI applications need the length of a request body in `CONTENT_LENGTH`. Some clients don't send it, for example with `Transfer-Encoding: chunked` or when they stream an upload over HTTP/2 or HTTP/3. Ferric then reads the whole body into memory first and sets `CONTENT_LENGTH` itself. If the body is longer than `request_buffer`, the client gets `411 Length Required`. With `0`, this applies to every body without a length.

Each such request can take this much memory, so choose the value with the number of concurrent uploads in mind. A body with a `Content-Length` has no limit here, and Ferric passes it on as it arrives.

`request_buffer` also works in an `fcgi_php` block.

### `pass_authorization`

| Nested directive     | Arguments             | Description                                                                              | Default |
| -------------------- | --------------------- | ---------------------------------------------------------------------------------------- | ------- |
| `pass_authorization` | `<boolean: optional>` | Pass `Authorization` on also when `basic_auth` has authenticated the request with it.     | `false` |

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        pass_authorization
    }
}
```

When [`basic_auth`](/docs/configuration/security/basic-auth) has checked the password in the `Authorization` header, the application doesn't get this header. It gets the username in `REMOTE_USER` and the scheme in `AUTH_TYPE`. Without `basic_auth`, the application gets `Authorization` in `HTTP_AUTHORIZATION`, so that it can check the credentials itself. It never gets `Proxy-Authorization`.

Turn `pass_authorization` on only for applications that need the password as well, for example PHP code that reads `PHP_AUTH_USER` and `PHP_AUTH_PW` behind `basic_auth`. A flaw in the application, or a page that prints its variables such as `phpinfo()`, can then reveal the passwords of your users.

`pass_authorization` also works in an `fcgi_php` block.

## `fcgi_php`

`fcgi_php` is a shortcut for PHP FastCGI backends. It enables FastCGI and registers the `.php` extension. Use it for PHP-FPM applications.

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock
}
```

| Form                     | Effect                                                                                |
| ------------------------ | ------------------------------------------------------------------------------------- |
| `fcgi_php <url: string>` | Enables PHP FastCGI with the given backend URL.                                       |
| `fcgi_php false`         | Disables PHP FastCGI for the current scope.                                           |
| `fcgi_php { ... }`       | Configures PHP FastCGI, with `backend` for the URL. It has the directives of `fcgi` except `extension` and `pass`, which `fcgi_php` sets itself. |

This is roughly equivalent to the following configuration:

```ferric
example.com {
    root /var/www/html
    fcgi {
        backend tcp://php:9000/ # <-- Backend URL
        pass false
        extension ".php"
        # Other subdirectives...
    }
    index index.php index.html index.htm
}
```

```ferric
example.com {
    root /var/www/html
    fcgi_php tcp://127.0.0.1:9000
}
```

For a Unix socket, check that the Ferric process can access the socket. Check the owner, group, and mode in the PHP-FPM pool configuration.

## Request bodies

Ferric passes the request body on as fast as the backend reads it. If an upload breaks off, for example because the client disconnects, Ferric sends `FCGI_ABORT_REQUEST` and closes the connection. An application that doesn't look for this must compare the length of the body with `CONTENT_LENGTH` before it uses the upload: PHP, for example, runs the script with the part that arrived.

## Connection pooling

Ferric reuses backend connections through a pool.

### `fcgi_concurrent_conns`

| Directive               | Arguments                       | Description                                              | Default |
| ----------------------- | ------------------------------- | -------------------------------------------------------- | ------- |
| `fcgi_concurrent_conns` | `<number: positive>` or `false` | Global concurrent connection limit. `false` means no limit. | `16384` |

```ferric
{
    fcgi_concurrent_conns 8192
}
```

This is a global setting for all FastCGI backends. Setting it to `false` removes the global limit. When all connections are in use, new requests wait for one. Idle connections that `keepalive` keeps for reuse don't count. A configuration reload applies a new limit, and starts with new connections.

### Per-backend limits

Set `limit` inside an `fcgi` or `fcgi_php` block to cap concurrent connections for that backend. The number must be at least 1. Directives with the same backend URL and the same number share one limit; with different numbers, each one counts its own connections:

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        limit 64
    }
}
```

## Environment variables

Ferric sets these FastCGI environment variables automatically.

| Variable          | Description                                                     |
| ----------------- | --------------------------------------------------------------- |
| `SERVER_SOFTWARE` | Always `Ferric`.                                                |
| `SERVER_NAME`     | Host that the client requested, without the port. The local server address when there is no valid `Host` header. |
| `SERVER_ADDR`     | Local server address.                                           |
| `SERVER_PORT`     | Server port.                                                    |
| `REMOTE_ADDR`     | IP address of the client. |
| `REMOTE_HOST`     | The same IP address, because Ferric doesn't look up names. |
| `REMOTE_PORT`     | Port of the client. |
| `REQUEST_METHOD`  | HTTP method.                                                    |
| `REQUEST_URI`     | Original request URI.                                           |
| `QUERY_STRING`    | Query string, empty when there is none.                         |
| `PATH_INFO`       | With `pass false`, the part of the path after the script. With `pass true`, the whole decoded path, without the prefix of a matched `location` and after rewrites. |
| `PATH_TRANSLATED` | Path info as a path in the document root. Only with `pass false`. |
| `SCRIPT_NAME`     | Script path relative to the document root. Empty with `pass true`. |
| `AUTH_TYPE`       | Authentication type from the `Authorization` header.            |
| `REMOTE_USER`     | Authenticated username, when available.                         |
| `SERVER_ADMIN`    | Administrator email from `admin_email`.                         |
| `HTTPS`           | `on` for encrypted connections.                                 |

With `pass true`, the application handles every path, and Ferric doesn't know its script. PHP-FPM needs the script, so set it for a front controller:

```ferric
example.com {
    fcgi {
        backend tcp://127.0.0.1:9000
        environment SCRIPT_FILENAME "/var/www/html/index.php"
        environment SCRIPT_NAME "/index.php"
    }
}
```

An `environment` directive overrides an automatically set variable with the same name, for example `SCRIPT_NAME` or `QUERY_STRING`. These variables can't be changed, and an `environment` directive for one of them is a configuration error:

| Variable                                     | Reason                                                                                                 |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `GATEWAY_INTERFACE`                          | Programs tell from it that they run for a web server.                                                  |
| `HTTP_PROXY`                                 | Programs ignore it or take it from a request header ([httpoxy](https://httpoxy.org/)).                  |
| `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT`  | Applications trust them for access rules and logs. Behind a proxy, use `client_ip_from_header`.          |
| `CONTENT_LENGTH`                             | With another length, an application takes a part of the body for the whole, or waits for more.         |
| `SCGI`                                       | It names the protocol.                                                                                 |

`environment` also replaces the variable of a request header: with `environment HTTP_X_FOO "value"`, a client can't change `HTTP_X_FOO` with an `X-Foo` header.

FastCGI applications receive `REMOTE_USER` and `AUTH_TYPE` only when used with `http-basicauth`. For related configuration, see [Static file serving](/docs/configuration/content/static-files), [URL rewriting](/docs/configuration/routing/rewrite), and [HTTP headers and CORS](/docs/configuration/content/headers).

## Redirects

If the application sends `Location` without `Status`, the client gets a 302 redirect, whether `Location` is a full URL or a path such as `/login`. RFC 3875 section 6.2.2 asks the server to serve a path itself, without a redirect. Ferric deliberately doesn't do this, because the application could then reach a path past its access rules. The client requests the new path, and all rules apply. To choose another status code, send `Status` as well.

## Authentication

With an authentication module such as `http-basicauth`, Ferric fills `AUTH_TYPE` and `REMOTE_USER` in the FastCGI request. It takes the authentication type from the `Authorization` header, for example `Basic` or `Bearer`.

## Trace context injection

When a trace context exists, Ferric injects the W3C Trace Context headers into the FastCGI request and maps them to CGI-style variables.

| Header        | FastCGI environment variable |
| ------------- | ---------------------------- |
| `traceparent` | `HTTP_TRACEPARENT`           |
| `tracestate`  | `HTTP_TRACESTATE`            |
| `baggage`     | `HTTP_BAGGAGE`               |

This works with `pass true` and `pass false`. The backend application can read these headers and create child spans. For example, a PHP application with the official OpenTelemetry SDK for PHP gets end-to-end tracing.

No per-module configuration is required. Trace context injection depends on whether a trace context exists. See [Tracing configuration](/docs/configuration/observability/tracing) for trace generation and sampling.

## Observability

### Logs

- `ERROR`: a request gets no usable response. The message includes the reason. If the client broke its upload off, the level is `WARN`.
- `WARN`: the backend writes to stderr. The message includes the trimmed stderr output, up to 64 KiB.

| Event                       | Level | Attributes                                                               |
| --------------------------- | ----- | ------------------------------------------------------------------------ |
| For example, FastCGI service unavailable | ERROR | `upstream.address` (string): backend server URL.                         |
| FastCGI errors on stderr    | WARN  | `error.message` (string): trimmed stderr output from the FastCGI process. |

### Metrics

| Metric                          | Type      | Attributes                                                        | Description                                                    |
| ------------------------------- | --------- | ----------------------------------------------------------------- | -------------------------------------------------------------- |
| `ferric.fcgi.requests`          | Counter   | none                                                              | FastCGI requests processed.                                    |
| `ferric.fcgi.failures`          | Counter   | `error.type` (see [`backend`](#backend)), `ferric.fcgi.backend_url` | Requests that failed before the backend responded.             |
| `ferric.fcgi.upstream.duration` | Histogram | `ferric.fcgi.backend_url`                                         | Backend request processing time.                               |
| `ferric.fcgi.stderr_errors`     | Counter   | none                                                              | Requests with non-empty stderr output.                         |

### Access log fields

| Field                         | Type   | Description                  |
| ----------------------------- | ------ | ---------------------------- |
| `ferric.fcgi.backend_url`     | string | FastCGI backend URL.         |
| `ferric.fcgi.script_filename` | string | Script filename in file mode. |

### Trace spans

The FastCGI stage sets these attributes on its `ferric.stage.fcgi_pass` span.

| Attribute                     | Type   | Description                                                                    |
| ----------------------------- | ------ | ------------------------------------------------------------------------------ |
| `http.response.status_code`   | int    | Status code returned by the backend.                                           |
| `ferric.fcgi.backend_url`     | string | Backend URL.                                                                   |
| `ferric.fcgi.script_filename` | string | Absolute script path on the backend filesystem, when available.                |
| `error.type`                  | string | Error type on failure, such as `service_unavailable` or `invalid_response`. Highlights the span in the trace UI. |
