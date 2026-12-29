---
title: "Configuration: routing and URL processing"
description: "Request matching, conditional configuration, error handling, and URL redirects."
---

These directives control host, `location`, and conditional matching inside host blocks. The `http-server` module's radix tree resolver processes them.

> [!info]
> For the full request order, see [Request pipeline order](/docs/configuration/fundamentals/request-pipeline). Ferric resolves host, `location`, and `if` blocks once per request, before any pipeline stage runs.

## Path matching

`location <path: string>` matches a path prefix. `/api` matches `/api` and `/api/...`. Longer matches are more specific, and the settings of shorter ones still apply where the longer ones do not set them. When the block matches, Ferric automatically rewrites the URL to remove the base URL, so `/api/users` becomes `/users` for a `/api` location. Default: not configured.

```ferric
example.com {
    location /api {
        # Configuration for /api paths
    }
}
```

- The path is one plain string. Quote it if it looks like a number: `location "123"`. Interpolation is not supported.
- Ferric resolves `.` and `..` segments in request paths before it compares them, so it refuses a location path that has one.
- Matching is prefix-based and the most specific location wins.
- `/admin`, `/admin/` and `//admin` are the same location. Ferric merges blocks for the same location in one enclosing block.
- Ferric compares decoded paths. `location "/a+b"` and `location "/a%2Bb"` are the same and match `/a+b` and `/a%2Bb`. `%2F` separates path segments like `/`.
- Matching a location also strips its prefix from the URL.
- Ferric supports prefixes only. There is no regex form such as `location ~`. Use a `match` block with `if` or `if_not` for pattern routing. See [Conditionals and variables](/docs/configuration/fundamentals/conditionals).
- Ferric selects the `location` block once, on the original URL, before pipeline stages run. A later `rewrite` does not move the request to a different `location` block. See [Request pipeline order](/docs/configuration/fundamentals/request-pipeline).

### Nested locations

A `location` inside another `location` is relative to its parent. This also applies when an `if`, `if_not` or `handle_error` block sits between them.

```ferric
example.com {
    location /api {
        # Applies to /api and everything below it

        location /admin {
            # Applies to /api/admin and everything below it
            basic_auth {
                users {
                    admin "$argon2id$v=19$m=19456,t=2,p=1$..."
                }
            }
        }
    }
}
```

- Write only the part below the parent. `location /api/admin` inside `location /api` matches `/api/api/admin`.
- Ferric strips the prefixes of both locations, so `/api/admin/users` becomes `/users` in the inner block.
- The longest whole path wins, however the blocks are nested. `location /b/c` inside `location /a` counts as `/a/b/c`, so it takes precedence over a separate `location /a/b`.
- An `if` or `if_not` block takes precedence over the locations next to it in the same block. Locations with a longer path elsewhere still win over it.
- Of several matching `if` blocks next to each other, a later one takes precedence, and the same applies to `if_not` blocks. Every `if_not` block takes precedence over the `if` blocks next to it, whichever comes first.
- `location /` inside another `location` matches everything below the parent.
- The leading slash is optional: `location admin` and `location /admin` are the same.

## Inheritance

A `location` block inherits directives from the enclosing host block and from global defaults. When the same directive appears at both levels, the `location` value wins for requests in that block. The same rule applies to `if` and `if_not` blocks nested in a host or `location` block.

These handler and backend selectors are host-isolated: `proxy`, `fcgi`, `cgi`, `scgi`, `forward_proxy`, `root`, `index`, `basic_auth`, and related static-file tunables. They inherit from global defaults and from the enclosing named host into its `location` blocks. A named host does not inherit them from the wildcard `*` host.

## Conditional matching

### `if`

`if <matcher-name: string>` applies the nested block when the named matcher evaluates to true. Default: not configured.

### `if_not`

`if_not <matcher-name: string>` applies the nested block when the named matcher evaluates to false. Default: not configured.

```ferric
example.com {
    match api_request {
        request.uri.path ~ r"^/api(?:$|/)"
    }

    if api_request {
        # Applied when api_request matcher passes
    }

    if_not api_request {
        # Applied when api_request matcher fails
    }
}
```

> [!info]
> For named matcher syntax and available variables, see [Conditionals and variables](/docs/configuration/fundamentals/conditionals).

## Error handling

`handle_error [status: integer]...` associates a nested block with one or more error codes. With no code, it associates the block with the default error case. Default: not configured.

```ferric
example.com {
    handle_error 404 {
        # Custom handling for 404 errors
    }

    handle_error 502 503 504 {
        # Shared handling for backend errors
    }
}
```

When the error handler runs, the request path is again the original path without the matched `location` prefix. Rewrites from before the error do not carry over.

## URL redirects

`trailing_slash_redirect [bool: boolean]` enables automatic 301 redirects from a directory path without a trailing slash to the same path with one. When omitted, the value is `true`.

> [!note]
> Host isolation: a named host does not inherit `trailing_slash_redirect` from the wildcard `*` host. It inherits from global defaults. A `location` block inherits it from its own host.

```ferric
example.com {
    root /srv/www/example
    trailing_slash_redirect
}
```

- The redirect applies only when the resolved request path maps to a directory on the filesystem.
- The redirect keeps the escapes in the path and the prefix of a matched `location`.
- Ferric preserves query strings. For example, `/blog?foo=bar` becomes `/blog/?foo=bar`.
- The redirect keeps relative links in directory-served pages correct and helps SEO consistency.
