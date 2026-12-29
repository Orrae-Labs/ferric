---
title: "Configuration: conditionals and variables"
description: "Named matchers, conditional operators, built-in variables, and interpolated string syntax."
---

A named matcher applies configuration selectively, based on request properties. Declare one with `match`, then apply it with `if` or `if_not`. Matchers run in the request resolution pipeline of the `http-server` module.

> [!info]
> For URL rewriting with regex, see [URL rewriting](/docs/configuration/routing/rewrite). For HTTP response control with regex matching, see [HTTP response control](/docs/configuration/routing/response).

## Named matchers

Declare a named matcher with `match <name> { ... }`. Inside a host block, reference it with `if <name> { ... }` or `if_not <name> { ... }`.

```ferric
match curl_client {
    request.header.user_agent ~ r"curl"
}

example.com {
    if curl_client {
        root /var/www/curl
    }
}
```

Match a language:

```ferric
match english_language {
    "en" in "{{request.header.accept_language}}"
}

example.com {
    if english_language {
        root /var/www/english
    }
}
```

## Operators

Operators available inside `match` blocks:

| Operator | Meaning                                                                                                                       |
| -------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `==`     | String equality                                                                                                               |
| `!=`     | String inequality                                                                                                             |
| `~`      | Regex match                                                                                                                   |
| `!~`     | Negated regex match                                                                                                           |
| `in`     | Left value must equal one of the comma-separated items in the right value, or match a language in `"{{request.header.accept_language}}"` |

> [!note]
> `in` splits the right-hand string on commas and trims each item.
>
> With `"{{request.header.accept_language}}"` on the right, `in` matches languages instead. `en` matches `en` as well as a regional variant such as `en-US`. A language with `q=0` is not accepted, and `en;q=0` also excludes the variants of `en`.
>
> The headers `Accept`, `Accept-Encoding`, `Accept-Charset` and `TE` can have parameters after each item. `in` ignores them, except that an item with `q=0` counts as not listed: `br` is in `gzip;q=0.8, br;q=1.0`, but not in `gzip, br;q=0`. Wildcards such as `*` or `text/*` only match themselves.
>
> Any other value on the right is an ordinary list, whatever it looks like: `api` is not in `api-v2,web`.

> [!note]
> All expressions inside one `match` block must pass (AND semantics).

> [!note]
> Ferric compiles regex patterns when it loads the configuration. If the matcher of an `if` or `if_not` block contains a pattern that does not compile, validation, startup and reload fail with an error that names the matcher.
>
> A pattern taken from a variable compiles during the request. If the variable is unset or its value does not compile, the condition can't be evaluated and is not met, for `!~` as well as for `~`. See [Guard content with a matcher](#guard-content-with-a-matcher).

### Variables in conditions

On the left of an operator, write a variable by its name: `request.host`. On the right, write it as a quoted placeholder that is the whole value:

```ferric
match same_origin {
    request.header.x_requested_host == "{{request.host}}"
}
```

Without the braces, the right side is always text, quoted or not: `request.method == GET` compares with the text `GET`, and `request.header.x_requested_host == request.host` with the text `request.host`. Ferric logs a warning when a condition compares with text that is the name of a variable. A placeholder inside a longer text, such as `"www.{{request.host}}"`, is text as well. A raw string works like a normal one here. To compare with a text that looks like a placeholder, put a backslash before it in a normal string: `"\{{request.host}}"`.

`"{{env.NAME}}"` reads an environment variable. On the right side, it must be set and not empty, because the condition can never work otherwise. Validation, startup and reload fail if it isn't. Run `ferric validate` with the same environment as the server.

### Missing values

A value can be missing, for example a header that the client didn't send. A missing value is equal to nothing, also not to another missing value:

| Operator | Left value is missing | Right value is missing |
| -------- | --------------------- | ---------------------- |
| `==`     | not met               | not met                |
| `!=`     | met                   | met                    |
| `in`     | not met               | not met                |
| `~`      | not met               | not met                |
| `!~`     | met                   | not met                |

A variable on the right side that is empty counts as missing, for example `"{{auth.user}}"` without a user. An empty value on the left is no item of any list, so it doesn't match `in "a,,b"`. To ask for an empty value, compare with empty text: `mtls.cn == ""` is met when the client has no certificate name.

### Guard content with a matcher

To protect content, describe what is allowed with `==`, `in` or `~`, and refuse everything else with `if_not`. These operators are not met when a value is missing, so the request is then denied:

```ferric
match allowed_network {
    remote.ip ~ r"^10\."
}

example.com {
    if_not allowed_network {
        status 403
    }
}
```

The same works for a secret in a header:

```ferric
match authorized {
    request.header.x_api_key == "{{env.API_KEY}}"
}

example.com {
    if_not authorized {
        status 403
    }
}
```

Don't describe what is allowed with `!=` or `!~`: they are met when the client leaves the value out. With `if` and a matcher for what is denied, a missing value can let the request through as well. Don't take a pattern from a value that the client chooses, such as a request header. Ferric logs a warning for each `!~` with a pattern from a variable.

## Built-in variables

The HTTP resolver exposes these variables in `match` blocks and interpolation (`{{...}}`):

| Variable                    | Value                                                                                     |
| --------------------------- | ----------------------------------------------------------------------------------------- |
| `request.method`            | HTTP method (for example `GET`, `POST`)                                                   |
| `request.uri.path`          | URL-decoded request path as `location` blocks see it, with `.` and `..` segments resolved |
| `request.uri.query`         | Query string (not URL-decoded), or empty string                                           |
| `request.uri.query.<param>` | URL-decoded query parameter value, if present                                             |
| `request.uri`               | Full request URI (not URL-decoded)                                                        |
| `request.version`           | HTTP version string (for example `HTTP/1.1`)                                              |
| `request.header.<name>`     | Request header value                                                                      |
| `request.cookie.<name>`     | URL-decoded HTTP cookie value, if present                                                 |
| `request.host`              | Resolved request hostname                                                                 |
| `request.scheme`            | `http` or `https`                                                                         |
| `request.path_info`         | Extra path info after a script match (for example `/test` in `/index.php/test`), or empty |
| `server.ip`                 | Local listener IP address                                                                 |
| `server.port`               | Local listener port                                                                       |
| `remote.ip`                 | Client IP address                                                                         |
| `remote.port`               | Client port                                                                               |
| `auth.user`                 | Authenticated user, if any                                                                |
| `trace.id`                  | Trace ID, if available                                                                    |
| `trace.spanid`              | Span ID, if available                                                                     |
| `mtls.cn`                   | [Common name of the client certificate](#client-certificate-name), or empty string        |

Ferric normalizes header names by lowercasing them and converting `_` to `-`. For example, `request.header.x_forwarded_for` reads the `x-forwarded-for` header.

### Client certificate name

`mtls.cn` is the common name (CN) in the subject of the certificate that the client presented on this connection. It is only set for hosts with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls), and only after Ferric verified the certificate. If the subject has several common names, `mtls.cn` is the last one, which is the most specific.

`mtls.cn` is an empty string when the client has no certificate, for example with `client_auth_required false`, when the subject has no common name, and when the name has control characters such as line breaks. Clients can't set it with a header.

```ferric
match operator {
    mtls.cn == "operator"
}
```

To pass the name to a backend, see [Pass the client's identity to a backend](/docs/use-cases/https/mtls#pass-the-clients-identity-to-a-backend).

### Client IP behind a proxy

With [`client_ip_from_header`](/docs/configuration/server/host#client-ip-from-forwarded-headers), `remote.ip` is the address that the trusted proxy reports, in conditions as well as in interpolated strings. Ferric finds it before it evaluates `if` and `if_not`. The directive is therefore not allowed in `if`, `if_not` and `handle_error` blocks, or in a block nested in them.

### IP canonicalization

`server.ip` and `remote.ip` canonicalize IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`) to their IPv4 form. For example, if the client connects via `::ffff:192.0.2.1`, `remote.ip` returns `192.0.2.1`.

## Interpolated strings

Interpolated strings use the `{{name}}` syntax:

- `{{env.NAME}}` reads the `NAME` environment variable.
- Other interpolation variables depend on the consumer of that directive.
- If Ferric cannot resolve a variable, it keeps the placeholder as `{{name}}`.

For startup-only TLS settings such as `cert` and `key`, the bundled `manual` TLS provider relies on plain strings or `env.*` interpolation.

## Related directives

- [`if`](/docs/configuration/routing/url-processing#if): applies a block when a named matcher evaluates to true
- [`if_not`](/docs/configuration/routing/url-processing#if_not): applies a block when a named matcher evaluates to false
- [`location`](/docs/configuration/routing/url-processing#path-matching): path-based matching
