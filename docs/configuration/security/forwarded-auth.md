---
title: "Configuration: forwarded authentication"
description: "Send requests to an external authentication backend, with connection pooling, header copying, and multiple backends."
---

`auth_to` asks an external backend about a request before Ferric answers with any content. Ferric sends redirects to HTTPS, plain denials such as those of `block`, `abort` and rate limits, and [`status`](/docs/configuration/routing/response#status-and-authentication) rules without content before that. A `2xx` response lets the request continue through the pipeline. A `4xx` or `5xx` response goes to the client and stops the pipeline. This works with authentication proxies such as [Authelia](https://www.authelia.com/), [Keycloak](https://www.keycloak.org/), or a custom service.

## auth_to

```ferric
example.com {
    auth_to http://localhost:9091 {
        limit 50
        idle_timeout "30s"
        no_verification false

        request_header +X-Internal-Auth "shared-secret"

        copy X-Auth-User X-Auth-Roles
    }
}
```

| Nested directive   | Arguments     | Description                                                                                     | Default                 |
| ------------------ | ------------- | ----------------------------------------------------------------------------------------------- | ----------------------- |
| `url`              | `<string>`    | Backend server URL (`http://` or `https://`). Required if you do not provide it as an argument. | none                    |
| `unix`             | `<path>`      | Connect to the backend through a Unix domain socket instead of TCP.                             | TCP                     |
| `limit`            | `<number>`    | Maximum concurrent connections to this backend, at least 1.                                     | No limit (per upstream) |
| `idle_timeout`     | `<duration>`  | Keep-alive idle timeout. Connections idle longer than this expire from the pool.                | `60s`                   |
| `no_verification`  | `[bool]`      | Skip TLS certificate verification for HTTPS backends. Without it, Ferric trusts the CA certificates of the operating system, or those of Mozilla if the system has no store. | `false`                 |
| `request_header`   | see below     | Add, replace, or remove a request header sent to the auth backend. Repeat for more headers.     | none                    |
| `copy`             | `<string>...` | Headers to copy from the auth response to the original request. Supports multiple headers.      | none                    |
| `last`             | `[bool]`      | Skip the `auth_to` blocks that follow in the same scope. Those of outer scopes still apply.     | `false`                 |
| `intercept_errors` | `[bool]`      | Whether to intercept upstream error responses and replace them with built-in error pages.       | `false`                 |
| `append_uri`       | `[bool]`      | Append the path and query string of the original request to the backend URL.                     | `false`                 |
| `method`           | `<string>`    | HTTP method to use when forwarding requests to the auth backend.                                | GET                     |

Ferric sets `X-Forwarded-For` to the client IP. When the client IP is itself a `trusted_proxy` of [`client_ip_from_header`](/docs/configuration/server/host#client-ip-from-forwarded-headers), it appends the client IP to the existing chain instead. Ferric removes the `Content-*` (by default) headers and the headers for the connection of the client, such as `Connection`, `Keep-Alive`, `TE` and `Upgrade`, from auth requests. It sends every value of a repeated header, and joins several `Cookie` headers into one.

With several `auth_to` blocks, a request must pass all of them. Ferric asks the backends one after the other in the order of the configuration, and the first one that rejects the request answers it. `last` ends the list of its scope early.

A host or `location` also uses the `auth_to` backends of its outer scopes, after its own. Only `auth_to false` stops this: it turns off the backends of the outer scopes, but not those of its own or an inner scope. So an `auth_to` with a URL in the same block still counts, before or after the `false`. `auth_to false` takes no block. Use it for a path that everyone can request, such as a health check.

An `if` or `if_not` block takes precedence over the `location` blocks next to it. Of several `if` blocks next to each other, a later one takes precedence, and the same applies to `if_not` blocks. Every `if_not` block takes precedence over the `if` blocks next to it, whichever comes first. So `auth_to false` in an `if` also turns off their backends for the requests that it matches. Put it in the `location` that should be public instead.

### Backend URL

Pass the backend URL as an argument or in a nested `url` directive:

```ferric
example.com {
    # Direct argument form
    auth_to http://auth.example.com/auth

    # Nested form
    auth_to {
        url http://auth.example.com/auth
    }
}
```

The auth request goes to exactly this URL. With `append_uri`, Ferric appends the path and query string of the original request. If the backend is unreachable, Ferric blocks the request.

### Unix socket

```ferric
example.com {
    auth_to http://localhost/auth {
        unix /var/run/authelia/authelia.sock
    }
}
```

With `unix`, Ferric ignores the URL host for the connection. The URL still needs a host, which the backend gets in the `Host` header.

### Connection limit

```ferric
example.com {
    auth_to http://auth1.example.com {
        limit 100
        idle_timeout "60s"
    }
}

second.example.com {
    auth_to http://auth2.example.com {
        limit 50
    }
}
```

`auth_to` blocks with the same backend and the same `limit` share the limit, and other blocks have their own. For how many requests can wait for a connection, see [`auth_to_concurrent_conns`](#auth_to_concurrent_conns).

### Copy response headers

When authentication succeeds, Ferric can copy headers from the backend response to the original request. Use this to pass user identity, roles, or other metadata downstream:

```ferric
example.com {
    auth_to http://auth.example.com/auth {
        copy X-Auth-User X-Auth-Roles X-Auth-Email
    }

    # The copied headers are available in the request
    proxy http://backend:8080
}
```

Ferric matches headers by name. If the auth response contains a specified header, Ferric sets it on the original request and preserves multiple values.

Ferric always removes the client's own value of every header that `copy` lists, also when the auth response doesn't contain that header, so a client can't set these headers itself. This also applies where that `auth_to` doesn't run: in a `location` or `handle_error` block with `auth_to false`, and after an `auth_to` with `last` in the same scope. The auth backend still receives the client's value. Many application servers read `X_Auth_User` as `X-Auth-User`, so Ferric removes the client's headers whose names differ from a listed one only in characters other than letters and digits. This also applies to headers such as `Authorization`: if you list one in `copy` and the backend doesn't return it, the upstream doesn't get it. In a chain of backends, a header that an earlier backend set stays unless a later one sends its own value.

An invalid header name in `copy` is a configuration error.

### Use with the HTTP cache

Forwarded authentication runs before the [HTTP cache](/docs/configuration/content/cache), so a request that the backend rejects never gets a stored response. A cache hit still sends one request to the authentication backend. A `PURGE` request must pass `auth_to` too, in addition to the `PURGE` access rules, including one that a purge control plane sends.

The cache doesn't know which user the backend authenticated. A public response is shared by every user who passes authentication. When a response depends on the user, use one of these:

- Have the application send `Cache-Control: private` or `Cache-Control: no-store`. Ferric stores a `private` response only for a client it can identify, by a username from `basic_auth` or a session cookie. `auth_to` alone does not identify a client, and neither does a cookie in `vary_cookies`. See [Public and private cache behavior](/docs/configuration/content/cache#public-and-private-cache-behavior).
- Copy the identity header with `copy`, and vary on it. Either the application sends `Vary: X-Auth-User`, or `cache` lists the header in `vary`:

```ferric
example.com {
    auth_to http://auth.example.com/auth {
        copy X-Auth-User
    }

    cache {
        vary X-Auth-User
    }

    proxy http://backend:8080
}
```

The cache reads the request after `copy` has set the headers, so each value of `X-Auth-User` gets its own stored response. List every copied header that the response depends on.

### Forwarding headers

The auth backend can trust the forwarding headers, because Ferric removes the client's own values of these headers, and of names such as `X_Forwarded_Uri` that a backend can read as one of them, from the auth request:

- `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Uri` and `X-Forwarded-Method`. Ferric sets them from the request it received, also when a trusted proxy sends them. `X-Forwarded-Uri` is the path and query string before a `location` strips its prefix and before rewrites. `X-Forwarded-Host` is the value of the `Host` header, or the HTTP/2 and HTTP/3 authority.
- `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP` and `Fastly-Client-IP`, unless the client IP is itself a `trusted_proxy` of `client_ip_from_header`. Ferric sets the first three when it knows the client address.
- `X-Original-URL`, `X-Original-URI`, `X-Original-Method` and `X-Rewrite-URL`. Ferric doesn't set these. If your auth backend needs one, set it with `request_header`, for example `request_header X-Original-URI "{{request.uri}}"`.

The `Host` header of the auth request is the host of the backend URL, not the one that the client sent. Read the client's host from `X-Forwarded-Host`.

If a proxy in front of Ferric changes the host, set the original one with `request_header X-Forwarded-Host "..."`.

### Transform request headers

`request_header` changes the request that Ferric sends to the auth backend. It can set `X-Forwarded-Host` and the `X-Original-*` and `X-Rewrite-URL` headers. Ferric sets the other forwarding headers afterwards, so `request_header` can't change those, except the client address headers on a listener without client addresses, such as a Unix socket.

```ferric
example.com {
    auth_to http://auth.example.com/auth {
        request_header +X-Internal-Auth "shared-secret"
        request_header -Authorization
        request_header X-Forwarded-Host "example.com"
    }
}
```

| Form                           | Behavior                                                           |
| ------------------------------ | ------------------------------------------------------------------ |
| `request_header +Name "value"` | Add the header (appends, allows duplicates).                       |
| `request_header -Name`         | Remove all instances of the header.                                |
| `request_header Name "value"`  | Replace the header (removes existing instances, sets a new value). |

The value supports `{{variable}}` interpolation, so you can forward request or host data:

```ferric
example.com {
    auth_to http://auth.example.com/auth {
        request_header +X-Original-Host "{{request.host}}"
    }
}
```

`request_header` affects only the request to the auth backend, not the original client request. To pass data from the auth response back to the original request, use `copy`.

## auth_to_concurrent_conns

`auth_to_concurrent_conns` is global-only. It sets the maximum concurrent connections across all forwarded authentication backends. The default is `16384`.

| Argument   | Description                                        |
| ---------- | -------------------------------------------------- |
| `<number>` | Maximum concurrent connections (positive integer). |
| `false`    | No limit (unbounded).                              |

```ferric
{
    auth_to_concurrent_conns 16384
}

example.com {
    auth_to http://auth.example.com
}
```

When all connections are in use, further requests wait up to 5 seconds for a free one, and then get `503 Service Unavailable`. The same goes for the `limit` of a backend. A connection stays in use until the client has read the whole answer of the auth backend, so clients that read a refusal slowly count too. Leave room for them, or set `intercept_errors`, which doesn't send that answer to the client. If the auth backend accepts no new connection within 5 seconds, the client gets `500 Internal Server Error`. Idle connections that Ferric keeps for reuse don't count. A configuration reload applies a new limit, and starts with new connections.

To choose a limit, estimate the longest queue that is still served in time: limit ÷ time per authentication × 5 seconds. With `limit 16` and 200 ms per authentication, 16 ÷ 0.2 × 5 = 400 requests can wait. If more requests arrive at once, the rest get `503`. Raise the limit if peaks are larger than that and the auth backend can handle more connections.

## Authentication flow

1. The stage parses the `auth_to` configuration for the request.
2. It builds an HTTP request with the original headers, without the client's own [forwarding headers](#forwarding-headers), sets `Host` to the host of the backend URL, and sets `X-Forwarded-Host` to the host of the request.
3. It applies the configured `request_header` transformations.
4. It adds the other forwarding headers: `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Uri`, `X-Forwarded-Method`, `X-Real-IP`, and `Forwarded`. The address headers are left out when the listener knows no client address, such as a Unix socket.
5. It sends the request to the backend through the connection pool.
6. On a `2xx` response, it removes the client's values of the `copy` headers, copies the backend's values to the original request, and continues the pipeline.
7. On a `4xx` or `5xx` response, it returns the backend response to the client. With `intercept_errors`, it returns a custom error response instead, which keeps the `WWW-Authenticate`, `Proxy-Authenticate` and `Retry-After` headers of the backend. The pipeline stops. If a `handle_error` block then handles the request again, Ferric does not ask this backend a second time.

## Examples

### Pass user headers to the backend

```ferric
api.example.com {
    auth_to http://auth.example.com/validate {
        copy X-Auth-User X-Auth-Roles X-Auth-Email
    }

    proxy http://backend:8080 {
        request_header +X-User "{{request.header.x_auth_user}}"
        request_header +X-Roles "{{request.header.x_auth_roles}}"
    }
}
```

### Backend with a self-signed certificate

```ferric
internal.example.com {
    auth_to https://auth.internal:8443/auth {
        no_verification
    }

    proxy https://backend:8443 {
        no_verification
    }
}
```

> [!warning]
> `no_verification` disables certificate checks. Use it only for internal test environments. For production, install a certificate the backend can validate. Ferric reads the CA certificates of the operating system when it loads the configuration, so reload it after you add one.

Ferric resumes TLS sessions with the backend. For new connections, it checks the certificate again at least once an hour.

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

- `auth_to_concurrent_conns false`: Disabling the global forwarded-auth connection limit removes backpressure on authentication backends. Keep a bounded limit.
- `auth_to { no_verification }`: Disable TLS verification for the authentication backend only in tightly controlled internal test environments.

## Observability

### Access log fields

| Field                      | Type   | Description                                     |
| -------------------------- | ------ | ----------------------------------------------- |
| `ferric.fauth.result`      | string | Forwarded auth outcome: `success` or `failure`. |
| `ferric.fauth.backend_url` | string | Auth backend URL contacted.                     |

### Trace spans

The stage sets these attributes on its `ferric.stage.forwarded_auth` span:

| Attribute                   | Type   | Description                                                      |
| --------------------------- | ------ | ---------------------------------------------------------------- |
| `ferric.fauth.result`       | string | Authentication result: `success` or `failure`.                   |
| `ferric.fauth.backend_url`  | string | URL of the authentication backend.                               |
| `http.response.status_code` | int    | HTTP status code returned on authentication failure.             |
| `error.type`                | string | Set to `auth_failed` on failure, enabling trace UI highlighting. |
