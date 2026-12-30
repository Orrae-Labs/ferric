---
title: "Configuration: HTTP response control"
description: "Custom status codes, connection aborting, IP-based access control, and 103 Early Hints."
---

`status`, `abort`, `block`, `allow`, and `early_hints` control what Ferric returns and to which clients.

> [!info]
> For `location`, `if`, and `if_not` syntax, see [Routing and URL processing](/docs/configuration/routing/url-processing). For conditionals and matchers, see [Conditionals and variables](/docs/configuration/fundamentals/conditionals). For `h1_enable_early_hints`, see [HTTP host directives](/docs/configuration/server/host).

## Custom status codes

`status <code: integer>` returns an HTTP status code from 200 to 599. The block form supports nested `url`, `regex`, `body`, `location`, and `name` directives. Default: none.

| Nested directive | Arguments  | Description                                                                                                                | Default                                    |
| ---------------- | ---------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| `url`            | `<string>` | Apply this status only to requests that match this exact path.                                                             | all requests                               |
| `regex`          | `<string>` | Apply this status only to requests that match this regular expression.                                                     | all requests                               |
| `body`           | `<string>` | Response body to include.                                                                                                  | empty body                                 |
| `location`       | `<string>` | Redirect destination for 3xx responses.                                                                                    | no redirect                                |
| `name`           | `<string>` | Rule identifier for the `ferric.rule_id` metric label. Must be a plain string without interpolation.                       | derived from status code and rule position |

```ferric
example.com {
    status 503 {
        body "Service temporarily unavailable"
    }

    status 404 {
        url /old-endpoint
        body "This endpoint has been removed"
    }

    status 301 {
        url /legacy
        location /new
    }

    status 410 {
        regex r"^/api/v1/.*"
        body "API v1 has been deprecated"
    }

    status 410 {
        name "legacy-docs"
        url /docs/old
        body "Docs have moved"
    }
}
```

A `location` with a status that is not `3xx`, and a `body` with `204`, `205` or `304`, are configuration errors.

With `regex`, `$1` in `location` is the text of the first group. `$1` in the value of a variable is plain text.

You can define multiple `status` directives. Ferric evaluates them in order, and the first matching rule wins.

`url` and `regex` are compared with one spelling of the request path, whatever the client sent: `.` and `..` segments are resolved, characters that a path can hold (letters, digits and `-._~!$&'()*+,;=:@`) are decoded, and all other characters are escaped with uppercase digits. In `url` you can write the other characters either way, so `/ż` and `/%C5%BC` are the same. In `regex`, write them escaped, for example `^/%C5%BC`.

### `status` and authentication

With [`basic_auth`](/docs/configuration/security/basic-auth) or [`auth_to`](/docs/configuration/security/forwarded-auth), it depends on the rule whether a client has to log in first:

- A `2xx` status, and any status with a `body`, is content. Ferric sends it only after authentication.
- Other statuses are a denial or a redirect. Ferric sends them without authentication, like the responses of `abort`, `block` and the redirect to HTTPS, so that it asks for no password over plain HTTP and doesn't call the auth backend for a client that is refused.

For content that everyone can request, such as a health check, turn authentication off in a `location`:

```ferric
example.com {
    auth_to http://auth.example.com/auth

    location /health {
        auth_to false
        status 200 {
            body "OK"
        }
    }
}
```

Use `basic_auth false` in the same way.

To show your own page to clients without a login, use [`error_page 401`](/docs/configuration/content/static-files). It keeps the `WWW-Authenticate` header, which a browser needs to ask for a password.

> [!warning]
> Do not use `basic_auth false` or `auth_to false` in a `handle_error` block for this. Ferric handles the request again under that block, so each path that no `status` in it answers becomes public. A `status 401` there also has no `WWW-Authenticate` header. `ferric validate` and `ferric doctor` report such a block unless it has a `status` without `url` and `regex`.

### `status`, bans and rate limits

The content of a `status` also comes after [`abuse_protection`](/docs/configuration/content/abuse-ban) and [`rate_limit`](/docs/configuration/content/rate-limit). A banned client gets a `403` instead, and a client over the limit a `429`. The answer itself never counts for `error_rate_threshold`. If a monitoring system polls a health check, allow for that in `rate_limit`, and add its address to the `allowlist` of `abuse_protection`. Denials and redirects come before both.

## Abort a connection

`abort [bool: boolean]` closes the connection immediately without sending a response. When the directive is true or has no argument, Ferric terminates the connection. `abort false` in a `location` or `if` block turns off an `abort` of the host. Default: `false`.

```ferric
example.com {
    abort
}
```

Use `abort` to drop requests from unwanted clients or to mitigate denial-of-service traffic.

## IP access control

| Directive | Arguments                 | Description                                                                                                       | Default            |
| --------- | ------------------------- | ----------------------------------------------------------------------------------------------------------------- | ------------------ |
| `block`   | `<ip-or-cidr: string>...` | IP addresses or CIDR ranges to block. Blocked IPs receive 403 Forbidden.                                          | none               |
| `allow`   | `<ip-or-cidr: string>...` | IP addresses or CIDR ranges to allow. When set, Ferric permits only these IPs and CIDRs. All others receive 403.  | none (all allowed) |

```ferric
example.com {
    block "192.168.1.100" "10.0.0.50"
    block "203.0.113.0/24"

    allow "10.0.0.0/8" "172.16.0.0/12" "192.168.0.0/16"
}
```

An IPv4-mapped IPv6 address or range such as `::ffff:192.0.2.0/120` counts as the IPv4 one, here `192.0.2.0/24`.

### `block` and `allow` together

When both `allow` and `block` are set:

- Matches an `allow` entry and a `block` entry: denied. Block wins.
- Matches only an `allow` entry: allowed.
- Matches only a `block` entry: denied.
- Matches neither: allowed, unless the allow list is not empty. In that case Ferric denies IPs that are not listed.

```ferric
example.com {
    allow "192.168.1.0/24"
    block "192.168.1.100"
}
```

Here, `192.168.1.50` is allowed. `192.168.1.100` and `10.0.0.1` are denied.

Clients of a `unix` listener have no IP address, also when a proxy sends `X-Forwarded-For`. An `allow` list denies all of them, and a `block` list denies none. Check IP addresses in the proxy in front of the socket instead.

## 103 Early Hints

`early_hints` sends a 103 Early Hints response before the final response is ready. The 103 response includes `Link` headers that tell the browser to preload resources such as stylesheets, scripts, and fonts. Default: none.

| Subdirective | Arguments  | Description                                                                                                    | Default |
| ------------ | ---------- | -------------------------------------------------------------------------------------------------------------- | ------- |
| `link`       | `<string>` | A `Link` header value for the 103 response, without variables. Multiple `link` entries produce multiple `Link` headers.            | none    |

```ferric
example.com {
    early_hints {
        link "</assets/main.css>; rel=preload; as=style"
        link "</assets/main.js>; rel=preload; as=script"
        link "</fonts/inter.woff2>; rel=preload; as=font; crossorigin"
    }
}
```

With `basic_auth` or `auth_to`, Ferric sends the early hints only after authentication.

You can define multiple `link` entries in one `early_hints` block. You can also define multiple `early_hints` blocks at different scopes: host, `location`, and `if` or `if_not`. Ferric sends the links of all of them, those of the outer scopes first. `early_hints false` turns off the links of the outer scopes:

```ferric
example.com {
    early_hints {
        link "</assets/main.css>; rel=preload; as=style"
    }

    location /api {
        early_hints false
    }
}
```

### HTTP/1.1 support

HTTP/2 and HTTP/3 connections support 103 Early Hints natively. For HTTP/1.1, enable support with [`h1_enable_early_hints`](/docs/configuration/server/host) in your `http` block:

```ferric
{
    http {
        h1_enable_early_hints
    }
}
```

Without this option, Ferric skips the 103 Early Hints of this directive on HTTP/1.1 connections and logs a warning. It still [passes on those of a backend](/docs/configuration/proxy/reverse-proxy#request-headers). If sending early hints fails, Ferric also logs a warning and continues with the request normally.

## Observability

### Metrics

| Metric                                | Type    | Attributes                                    | Description                                                                                                                                                                                                                             |
| ------------------------------------- | ------- | --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ferric.response.aborted`             | Counter | None                                          | Connections aborted through `abort`                                                                                                                                                                                                     |
| `ferric.response.ip_blocked`          | Counter | None                                          | Connections blocked through `block` or `allow`. Does not include raw IP addresses                                                                                                                                                        |
| `ferric.response.status_rule_matched` | Counter | `http.response.status_code`, `ferric.rule_id` | Custom status codes returned through `status`. `ferric.rule_id` is the rule `name` when set. Otherwise it is `status-<code>-rule-<n>`, where `<n>` is the 1-based position among the evaluated `status` directives.                      |

### Access log fields

The response control module adds one field to the HTTP access log line:

| Field                    | Type   | Description                                     |
| ------------------------ | ------ | ----------------------------------------------- |
| `ferric.response.action` | string | Response action: `abort`, `block`, or `status`. |

### Trace spans

The response control stages set these attributes on the `ferric.stage.http_response` span, or for a `status` rule that gives content, on the `ferric.stage.status_content` span:

| Attribute                   | Type   | Description                                                              |
| --------------------------- | ------ | ------------------------------------------------------------------------ |
| `ferric.response.action`    | string | Action taken: `abort`, `block`, or `status`.                             |
| `http.response.status_code` | int    | HTTP status code returned to the client.                                 |
