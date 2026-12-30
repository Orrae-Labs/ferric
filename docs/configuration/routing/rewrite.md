---
title: "Configuration: URL rewriting"
description: "The `rewrite` directive for transforming request URLs with regular expression patterns."
---

`rewrite` transforms the request URL with a regular expression before proxying or static file serving. Later stages use the rewritten URL.

> [!important]
> A rewrite does not trigger a new round of `location` matching. Ferric selects the `location` block once, on the original URL, and strips the matched prefix before rewrite rules run. Rules therefore see the location-stripped path. Use `match` blocks with `if` or `if_not` for regex routing. See [Request pipeline order](/docs/configuration/fundamentals/request-pipeline).

> [!warning]
> Do not use `rewrite` to block access to a path. Rules match the path as the client wrote it, apart from the dot segments and repeated slashes that `url_sanitize` resolves. Escapes stay encoded, so a rule for `^/private/` does not match `/priv%61te/`, although both name the same file. To protect a path, use a `location` block with, for example, [`status 403`](/docs/configuration/routing/response) or [`basic_auth`](/docs/configuration/security/basic-auth). `location` blocks compare decoded paths.

> [!info]
> For `url_sanitize` interaction, see [HTTP protocol settings](/docs/configuration/server/host#http-protocol-settings). For static file serving, see [Static file serving](/docs/configuration/content/static-files).

## `rewrite`

`rewrite <regex: string> <replacement: string>` matches a regular expression and replaces the URL. Capture groups are available in the replacement as `$1`, `$2`, and so on. The replacement can also have variables, such as `{{request.host}}`. `$1` in the value of a variable is plain text. The regular expression cannot have variables. Write one that contains `{{` as a raw string, such as `r"a{{2}}"`. Default: none.

Ferric does not rewrite requests without a path, such as `OPTIONS *`. If the result of a rule is not a valid path, Ferric answers `400 Bad Request`.

| Option                 | Arguments  | Description                                                                                                           | Default                    |
| ---------------------- | ---------- | --------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `last`                 | `<bool>`   | Stop processing further rewrite rules after this rule matches.                                                        | `false`                    |
| `directory`            | `<bool>`   | `false` skips this rule if the URL maps to a directory.                                                               | `true`                     |
| `file`                 | `<bool>`   | `false` skips this rule if the URL maps to a file.                                                                    | `true`                     |
| `allow_double_slashes` | `<bool>`   | Preserve double slashes (`//`) in the path instead of collapsing them. The query stays as it is.                                | `false`                    |
| `name`                 | `<string>` | Rule identifier for rewrite observability output. Must be a plain string without interpolation.                       | derived from rule position |

```ferric
example.com {
    rewrite r"^/old-path/(.*)" "/new-path/$1"
}
```

Ferric rewrites `/old-path/anything` to `/new-path/anything` internally. The client sees no redirect.

> [!tip]
> If routing behaves unexpectedly, check rule order. A rule with `last` stops further processing.

### Stop processing with `last`

```ferric
example.com {
    rewrite r"^/api/v1/(.*)" "/api/v2/$1" {
        last
    }
    rewrite r"^/api/v2/(.*)" "/api/v3/$1"
}
```

Ferric rewrites `/api/v1/users` to `/api/v2/users` and stops. The second rule never sees the `/api/v2/` path.

`last` also stops if the rule matches and leaves the URL as it is. Rules of a longer `location` run before those of a shorter one and of the host, so `rewrite r"^/" "/" { last }` in a `location` keeps the rules outside of it away from its requests.

### Chain rules

Without `last`, the next rule can rewrite the result again:

```ferric
example.com {
    rewrite r"^/legacy/(.*)" "/modern/$1" {
        name "legacy-to-modern"
    }
    rewrite r"^/modern/(.*)" "/current/$1" {
        name "modern-to-current"
    }
}
```

Ferric rewrites `/legacy/foo` to `/modern/foo`, then the second rule rewrites it to `/current/foo`. Give rules `name` values when several share a host, so observability output distinguishes them.

### Guard file and directory requests

`file false` and `directory false` skip the rule when the URL maps to a real file or directory under `root`. Ferric looks for the decoded path, as it does to serve the file. A path that it cannot read counts as missing, as in NGINX. Use both guards for fallback patterns such as single-page apps and front controllers. Without the guards, a broad pattern also rewrites static asset requests, which breaks scripts, styles, and images.

```ferric
example.com {
    root /var/www

    rewrite r"^/static/(.*)" "/assets/$1" {
        file
        directory false
    }
}
```

> [!tip]
> Start every catch-all fallback rule with `file false` and `directory false`. Add `last` to stop rule processing after the fallback matches. Enable `rewrite_log true` while you test the guards.

## `rewrite_log`

`rewrite_log <bool>` logs each URL rewrite operation to the error log. Default: `false`.

```ferric
example.com {
    rewrite_log
}
```

Example log output:

```text
URL rewritten from "/old-path/users" to "/new-path/users"
```

## Regex syntax

The engine is [`regex`](https://crates.io/crates/regex), which runs regular expressions in linear time without backtracking. This mitigates ReDoS and catastrophic backtracking attacks.

These constructs are not available:

- Lookahead: `(?= ...)`, `(?! ...)`
- Lookbehind: `(?<= ...)`, `(?<! ...)`
- Backreferences to capture groups: `\1`

To negate a condition, use a negated variant such as `if_not` instead of `if`, or `!~` in matchers instead of `~`.

Matching is case-insensitive on Windows and case-sensitive on other platforms.

## Observability

Rule positions are 1-based. The first `rewrite` directive in a block is rule 1. Give rules `name` values when you need readable identifiers instead of positions.

### Metrics

| Metric                            | Type    | Attributes                                                           | Description                                                                                    |
| --------------------------------- | ------- | -------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `ferric.rewrite.rewrites_applied` | Counter | `ferric.rewrite.rule_index`, `ferric.rewrite.rule_name` (when named) | Rewrite rule firings. One increment per matched rule, so chained rewrites count once per step. |
| `ferric.rewrite.invalid`          | Counter | `ferric.rewrite.rule_index`, `ferric.rewrite.rule_name` (when named) | Rewrite rules that produced an invalid path, which results in a 400 response.                  |

### Logs

When `rewrite_log` is on, Ferric logs each rewrite operation, and each result that is not a valid path, to the error log at `DEBUG` level.

### Structured logs

| Description (summary) | Level | Attributes                                                                                                                                                                                                                                                                                                                                                                     |
| --------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| URL rewritten         | DEBUG | `ferric.rewrite.from` (string): path and query string before the step. `ferric.rewrite.to` (string): path and query string after the step. `ferric.rewrite.rule_index` (int): the fired rule. `ferric.rewrite.rule_name` (string): present when the rule is named. Ferric emits one line per fired rule, so chained rewrites produce one line per step.                       |
| URL rewrite is invalid | DEBUG | `ferric.rewrite.to` (string): the result that is not a valid path. `ferric.rewrite.rule_index` and `ferric.rewrite.rule_name`: as above. |

### Access log fields

The rewrite module adds these fields to the HTTP access log line:

| Field                          | Type   | Description                                          |
| ------------------------------ | ------ | ---------------------------------------------------- |
| `ferric.rewrite.applied`       | bool   | Whether Ferric applied a URL rewrite to the request. |
| `ferric.rewrite.matched_rules` | int    | Number of rewrite rules that fired for the request.  |
| `ferric.rewrite.rule_index`    | int    | 1-based position of the first fired rule.            |
| `ferric.rewrite.rule_name`     | string | Name of the first fired rule, when it sets `name`.   |

### Trace spans

The rewrite stage sets these attributes on its `ferric.stage.rewrite` span:

| Attribute                           | Type   | Description                                                      |
| ----------------------------------- | ------ | ---------------------------------------------------------------- |
| `ferric.rewrite.applied`            | bool   | Whether Ferric applied a rewrite rule to the request.            |
| `ferric.rewrite.pattern_count`      | int    | Number of rewrite rules evaluated, not the number that matched.  |
| `ferric.rewrite.matched_rule_count` | int    | Number of rewrite rules that fired for the request.              |
| `ferric.rewrite.rule_index`         | int    | 1-based position of the first fired rule, or of the rule with an invalid result. |
| `ferric.rewrite.rule_name`          | string | Name of that rule, when it sets `name`.                          |
