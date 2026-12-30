---
title: "Configuration: HTTP map"
description: "The `map` directive for creating variables whose values depend on values of other variables."
---

`map` creates variables by matching a source value against patterns. Other directives read the result with `{{variable}}` interpolation.

> [!important]
> `map` belongs in HTTP scope: an `http *` block, a host block, or a `location` block. It has no effect at the bare top level, outside any block. When you migrate from NGINX, `http *` is the counterpart of the NGINX `http` context.

## `map`

`map <source: string> <destination: string>` matches a source variable (a plain string) or an interpolated string, and creates the destination variable. The nested block defines the mapping rules. Default: none.

The destination name starts with a letter and has letters, digits, `_`, `-`, and single dots. Names of built-in variables, and other names that start with `request.`, `server.`, `remote.`, `auth.`, `trace.`, `mtls.`, or `env.`, are configuration errors. Ferric stores it in the request variable map, and you read it with `{{name}}`.

| Sub-directive | Arguments                            | Description                                                                                        | Default      |
| ------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------- | ------------ |
| `default`     | `<value: string>`                    | Fallback value when no entry matches the source.                                                   | Empty string |
| `exact`       | `<pattern: string> <result: string>` | Exact string match, or wildcard match when the pattern contains `*`.                               | None         |
| `regex`       | `<pattern: string> <result: string>` | Regular expression match. Capture groups are available in the result as `$1`, `$2`, and so on. | None         |

If the source variable has no value, for example because the request does not have the header, the source is an empty string, as in NGINX. `exact "" <result>` matches it. A source such as `request.path`, which looks like a built-in variable but is none, is a configuration error.

The results and `default` can contain variable interpolations (`{{name}}`), which Ferric resolves for each request. `$1` in the value of a variable is plain text. Patterns are constant: a pattern with a variable, or a regular expression that is not valid, is a configuration error. Ferric compiles the regular expressions when it loads the configuration. Write a regular expression that contains `{{` as a raw string, such as `r"a{{2}}"`.

### `regex` options

| Option             | Arguments | Description                                            | Default |
| ------------------ | --------- | ------------------------------------------------------ | ------- |
| `case_insensitive` | `<bool>`  | Match the regular expression case-insensitively.       | `false` |

```ferric
http * {
    map request.uri.path category {
        default uncategorized
        exact /api/* api
        exact /blog/* blog
    }
}
```

## Matching priority

Ferric checks entries in this order:

1. Exact match: the source value equals the pattern string.
2. Wildcard match: the pattern contains `*`, which matches any characters, also none. The longest matching pattern wins, without counting `*`. Of patterns with the same length, the first one wins.
3. Regex match: the first regular expression in declaration order that matches the source value.
4. Default: the `default` value, or an empty string if it is not set.

## Examples

### Route requests by path

```ferric
http * {
    map request.uri.path category {
        default uncategorized
        exact /api/* api
        exact /blog/* blog
        exact /docs docs
    }
}

example.com {
    location / {
        proxy http://backend {
            request_header X-Category "{{category}}"
        }
    }
}
```

Requests to `/api/users` set `category` to `api`, requests to `/blog/post` set it to `blog`, and `/docs` sets it to `docs`. Everything else falls back to `uncategorized`. Ferric passes the mapped value to the backend as a header.

### Capture a regex group

```ferric
http * {
    map request.uri.path user_id {
        default ""
        regex r"^/users/([0-9]+)" "$1"
    }
}
```

A request to `/users/42` sets `user_id` to `42`. `$0` is the whole match, and `$name` or `${name}` is the group `(?P<name>...)`. If a letter, a digit, or `_` follows the number, write it in braces, because `$1a` is a group with the name `1a`: `${1}a`. A group that takes no part in the match is empty. A reference to a group that the pattern does not have is a configuration error. For the character `$` in front of a letter or digit, write `$$`: the result `$$1` is the text `$1`.

### Match case-insensitively

```ferric
http * {
    map request.header.user_agent is_mobile {
        default "0"
        regex r"mobile" "1" {
            case_insensitive
        }
        regex r"android" "1" {
            case_insensitive
        }
    }
}
```

The `case_insensitive` option applies to one `regex` entry. You can also use the inline `(?i)` flag in the pattern: `regex "(?i)mobile" "1"`.

## Scope and inheritance

You can define `map` blocks in `http *` blocks, host blocks, and `location` blocks. They inherit from parent scopes through standard Ferric inheritance. Do not place `map` in the bare global `{ ... }` block.

When maps at several levels use the same destination variable, the innermost scope wins. Ferric evaluates all maps that use different destination variables.

```ferric
http * {
    map request.uri.path site_section {
        default default
        exact /public/* public
    }
}

example.com {
    # Overrides the global map for this host
    map request.uri.path site_section {
        default example-default
        exact /special/* special
    }

    location /admin {
        # Overrides at location level
        map request.uri.path site_section {
            default admin
        }
    }
}
```

### Match a multi-variable source

```ferric
http * {
    map "{{request.method}} {{request.uri.path}}" type {
        default uncategorized
        exact "GET /*" homepage
        exact "GET /docs/*" docs
    }
}

example.com {
    location / {
        proxy http://backend {
            request_header X-Request-Type "{{type}}"
        }
    }
}
```

## Pipeline position

Map evaluation runs after client IP resolution and before URL rewriting. Mapped variables are available in `rewrite` replacements, proxy configuration, and other downstream directives.

> [!info]
> For `map` interaction with rewriting, see [URL rewriting](./rewrite.md).

## Observability

### Trace spans

The map stage sets these attributes on its `ferric.stage.map` span:

| Attribute             | Type   | Description                                     |
| --------------------- | ------ | ----------------------------------------------- |
| `ferric.map.variables` | string | The variables that the maps set, separated by a comma and a space. |
| `ferric.map.edited`   | bool   | Whether the mapping changed the variable value. |
