---
title: "Configuration: syntax and file structure"
description: "Ferric configuration file format, blocks, value types, includes, and the configuration resolution model."
---

Ferric configuration files use the `.conf` or `.ferric` extension. The `config-ferricconf` adapter parses them. A file contains top-level statements that define global blocks, host blocks, matchers, and snippets.

```ferric
# Uncomment to include additional configuration files
#include "/etc/ferric/conf.d/**/*.ferric"

{
    runtime {
        io_uring
    }

    tcp {
        listen "::"
    }
}

match api_request {
    request.uri.path ~ "/api"
    request.method in "GET,POST"
}

snippet common_http {
    http {
        protocols h1 h2
    }
}

example.com {
    use common_http

    tls {
        provider manual
        cert "{{env.TLS_CERT}}"
        key "{{env.TLS_KEY}}"
    }
}
```

## Top-level statements

A configuration file can contain these statements at the top level:

- Global blocks: `{ ... }` for server-wide settings.
- Host blocks: `<host-pattern> { ... }` for virtual host configuration.
- Match blocks: `match <name> { ... }` for reusable conditional matchers.
- Snippet blocks: `snippet <name> { ... }` for reusable directive groups.
- Includes: `include "path.conf"` loads another configuration file.

## Value types

Ferric configuration supports these value types:

- Strings: bare (`example.com`) or quoted (`"example.com"`).
- Integers: `80`, `443`, `1000`.
- Floats: `3.14`.
- Booleans: `true`, `false`.
- Interpolated strings: `{{env.TLS_CERT}}` reads an environment variable.
- Duration strings: `30m`, `1h`, `90s`, `1d`.

### Boolean flags

A boolean directive with no argument means `true`:

```ferric
example.com {
    directory_listing
}
```

To disable a boolean directive, pass `false`:

```ferric
example.com {
    directory_listing false
}
```

### Duration strings

Duration values accept these suffixes:

| Suffix     | Unit              | Example      | Result     |
| ---------- | ----------------- | ------------ | ---------- |
| `h` or `H` | Hours             | `12h`, `1H`  | 12 hours   |
| `m` or `M` | Minutes           | `30m`, `30M` | 30 minutes |
| `s` or `S` | Seconds           | `90s`, `90S` | 90 seconds |
| `d` or `D` | Days              | `1d`, `1D`   | 1 day      |
| (none)     | Seconds (default) | `12`         | 12 seconds |

A number without a suffix counts as seconds. Decimals such as `1.5h` are accepted, but no other units and no combinations such as `1h30m`. The longest accepted duration is 100 years (`36500d`).

### Raw strings

A raw string (`r"..."`) does not process escape sequences. Use one for regex patterns and other values that contain backslashes:

```ferric
match api_request {
    request.uri.path ~ r"^/files/.+\.(?:png|jpg)$"
}
```

In a normal string, each backslash must be doubled:

```ferric
match api_request {
    request.uri.path ~ "^/files/.+\\.(?:png|jpg)$"
}
```

> [!warning]
> An invalid escape sequence in a string, for example `\z` or `\$`, causes a parse error. Use a raw string when the value contains literal backslashes.

> [!note]
> A raw string does not support interpolation (`{{...}}`). Use a normal string when you need variable substitution.

### Braces as text

In a normal string, `{{` starts a variable. To write it as text, put a backslash before it, or use a raw string. A raw string cannot have quotes in it:

```ferric
example.com {
    header X-Template "\{{name}} is \"text\""
    header X-Pattern r"{{name}}"
}
```

`"{{}}"` and a `{{` without `}}` cause a parse error. A single brace needs no backslash.

The parts of the name of a variable are separated by one dot, so `request..host` and `request.` cause a parse error. The first part starts with a letter and has only letters, digits, `_` and `-`, so `{{*}}` and `{{1}}` are errors too.

The name of a directive starts with a letter and has only letters, digits, `_` and `-`. A name such as `_admin` or `john.doe`, and a string without a closing quote, cause a parse error.

## Line continuations

End a line with `\` to continue a directive on the next line. Indent the continuation:

```ferric
example.com {
    index index.html \
      index.htm
}
```

A continuation line can carry a trailing comment:

```ferric
example.com {
    index index.html \ # first choice
      index.htm
}
```

## Comments

Comments start with `#` and run to the end of the line. Multiline comments are not supported, so start every line with `#`. A comment can also follow a statement, a `{` or a `}` on the same line.

## Blocks of a directive

The `{` that starts the block of a directive is on the line of the directive. On the next line, Ferric refuses it, because it can also be a block of its own. A block of its own needs a semicolon at the end of the line before it:

```ferric
example.com {
    root /var/www/html;
    {
        block 192.0.2.1
    }
}
```

## Host blocks

Host blocks appear only at the top level. These selectors are supported:

- `example.org`: hostname
- `*.example.org`: wildcard hostname
- `127.0.0.1`: IP-based host. Its numbers have no zeros before them, so `127.0.0.01` is an error
- `[2001:db8::1]`: IPv6 address
- `http example.org`: explicit protocol
- `http example.org:8080`: explicit protocol and port
- `tcp *:5432`: host of another protocol, for a server with a module that serves `tcp`
- `*:8080`: explicit port for the entire server
- `*`: wildcard for the entire server at the default ports

A block can be for several hosts, with commas between them. A line that starts with a comma is an error. If the list goes on in the next line, the line before it ends with the comma, or with a comment after the comma:

```ferric
example.com, # main site
www.example.com {
    root /var/www/html
}
```

Ferric refuses a name that stands alone on a line before a host block, because it looks like a host without its comma. If it is a directive without a value, write a semicolon after it. A name at the top level that is neither a directive of a module nor followed by a block, such as `localhost www` before `example.com { ... }` or `localhost` at the end of an included file, is an error too.

The protocol defaults to `http`, which also covers HTTPS. Ferric refuses a host block with a protocol that no module serves. A `*` can only be a whole label of a name, so `www*.example.org` is refused as well. An HTTP host block without a port uses port `80`.

A wildcard hostname matches every name below it, so `*.example.org` matches `www.example.org` and `a.b.example.org`, but not `example.org`. The `*` must be the whole first label. Ferric refuses to load other patterns, such as `www.*.org` or `*.*.example.org`.

Write a name that is not ASCII in its `xn--` form, because that is what clients send: `xn--mnchen-3ya.example` for `münchen.example`. Ferric refuses the other form, which no request would match.

Hostnames are case-insensitive. A dot at the end of a hostname, as in `example.org.`, is ignored, and two dots in a row are an error. A hostname without an explicit port starts two listeners. One listens on port `80` for HTTP. The other listens on port `443` for HTTPS with automatic ACME TLS.

## Includes and snippets

`include "path.conf"` at the top level loads another configuration file. The path is relative to the file that contains the directive. It can be a pattern, such as `conf.d/*.conf`. If a file has exactly this name, Ferric loads it instead, also with a `[` in the name. Ferric refuses to load the configuration when a file that is included by name does not exist. A pattern that matches no file is not an error.

An `include` or `use` ends at the end of its line. So a global block can follow on the next line, and applies whether or not a file matches. A `{` on the line of the `include` or `use` is an error.

`snippet <name> { ... }` defines a reusable group of directives. `use <snippet-name>` expands the snippet in place. A name without a snippet is an error. So `use` and `include` cannot be names in a block, for example of a user in `users`.

> [!note]
> Includes and snippet expansion work differently.
>
> A parse error rejects include cycles and snippet cycles. Blocks, including those of the snippets used in them, can be nested up to 100 levels deep, and up to 100 files can include each other in a chain. One `use` can add up to 100,000 statements, counting those of the snippets used in the snippet. Files that are already included can be included again up to 10,000 times in total.
>
> A snippet can apply to several hosts.
>
> Ferric merges host blocks for the same host, including blocks from different included files. To reject a host that appears in more than one file, enable [`strict_hosts`](/docs/configuration/server/core-directives#host-definitions).

### Repeated directives

If a directive that takes one value, such as `root`, is in a block several times, the last one counts. So a directive after `use <snippet-name>` overrides the one of the snippet. Other directives, such as `header`, `rewrite` or `index`, add to the earlier ones. The page of a directive says so if it works in another way.

These directives have their settings in a block, and Ferric never merges two such blocks. Because the settings of one of them would be lost, a second one in the same block is a configuration error. This also applies if it comes from a snippet, an included file or another block for the same host and port. Several [`fcgi`](/docs/configuration/content/fastcgi#several-backends) directives are possible if each one has other files.

- `admin`, `tcp`, `http` and `abuse_protection`
- `trace` in `http`
- `purge_propagation` in `cache`, also if each is in a `cache` block of its own
- `forward_proxy`, `cors`, `cgi`, `scgi` and `fcgi_php`, except that the same directive with `false`, such as `cors false`, may follow to turn it off

If one block for a host names a port and another one does not, as in `*` and `*:80`, both apply on that port, and the one with the port [is more specific](/docs/configuration/server/core-directives#host-definitions). This is not an error. For `forward_proxy`, `cors` and `abuse_protection`, the block with the port replaces the settings of the other one as a whole, and Ferric logs a security warning.

## Configuration model

Ferric resolves configuration in layers, once per request, before the pipeline stages run:

1. Global configuration from `{ ... }` provides startup and runtime settings.
2. Ferric selects matching host blocks by local IP and hostname. A block for the hostname takes precedence over a block for the IP address, also for TLS and connection settings.
3. Ferric merges matching `location` blocks. Matching is prefix only. The settings of all matching blocks apply, and those of a longer path win over those of a shorter one.
4. Ferric merges matching `if` and `if_not` blocks.

`location` uses prefix matching, so `/api` matches both `/api` and `/api/users`. All expressions in a `match` block use AND semantics.

A rewrite in a later pipeline stage does not trigger a new round of `location` matching. See [Request pipeline order](/docs/configuration/fundamentals/request-pipeline).

## Inheritance

A request for `/api/users` gets the settings of `location /api` and also those of `location /` that `/api` does not set itself. Directives that add up, such as `header` and `rewrite`, apply from both. To stop this, set the directive in the longer location, for example `cache false`. For `rewrite`, use a rule with `last`, as in the [example for single-page applications](/docs/use-cases/traffic/reverse-proxy#serve-a-single-page-application-and-proxy-an-api).

Directives inherit from outer blocks to inner blocks. A `location` block starts with the host block values. An `if` block starts with the enclosing host or `location` values.

- A directive in both a parent and a child block takes the child value in that block.
- A directive only in the parent block is inherited by the child block.
- Some directives accumulate across layers instead of overriding, for example `rewrite` rules and `map` entries. Their reference pages state the behavior.
- Handler and backend selectors are host-isolated. Directives such as `proxy`, `fcgi`, `cgi`, `scgi`, `forward_proxy`, `root`, `index`, `basic_auth`, and the static file tunables do not inherit from the wildcard `*` host into a named host. They still inherit from global defaults, and a `location` block still inherits them from its host. Each directive page states its exact behavior.

> [!note]
> When validation and runtime behavior differ, the directive page explains the difference.

## Hot reload

`--config-params` takes settings for how Ferric loads the configuration, in the form `name=value;name2=value2`. `file` is another way to name the configuration file, so it cannot be combined with `-c`.

Ferric detects a change to a `.conf` file and reloads the configuration gracefully:

```bash
ferric run -c ferric.conf --config-params 'watch=1'
```

Included files count too, and so does a new or removed file that matches the pattern of an `include`, such as `conf.d/*.conf`. To turn `watch` on, use `1` or `true`. To turn it off, use `0` or `false`. Any other value is an error.

On Unix, a `SIGHUP` signal also reloads it. For other signals, see [Stopping the server](/docs/configuration/server/core-directives#stopping-the-server).

Ferric accepts connections without a break during a reload. The ports and sockets that the new configuration still has stay open. Existing connections go on with the previous configuration, but only for a short time:

- A request that is in progress runs to its end. Then Ferric closes the connection. With HTTP/1.1, the response says so with `Connection: close`, unless Ferric had already started to send it when the reload came.
- An open WebSocket connection or a stream, such as server-sent events, is a request in progress too. It keeps the previous configuration until it ends, however long that takes. A client that you block in the new configuration therefore stays connected through one that is already open.
- A connection without a request yet gets until 5 seconds after the reload, so that a client that has just connected gets a response. The previous configuration serves this request too, including its access rules. Ferric closes a connection whose TLS handshake ends later than that without a response.
- The previous configuration answers only the first request of such a connection. With HTTP/2 and HTTP/3, it also answers the requests that the client has sent together with the first one.
- An idle HTTP/1 connection can still have one request within 5 seconds after the reload. The response has `Connection: close`. After that time, Ferric closes the connection. With HTTP/2 and HTTP/3, Ferric tells the client at once that it has to open a new connection.

If you change the [`tcp`](/docs/configuration/server/core-directives#network-and-listeners) block, Ferric opens listeners for new addresses and closes those of removed ones. It replaces a listener whose other settings change, or whose address is in the way of a new one, such as `0.0.0.0` when you change it to `127.0.0.1`. For a moment, clients can't connect to these.

If Ferric cannot use the new configuration, for example because a certificate file is missing, it refuses the whole reload and keeps the previous configuration for every host. It logs an error that starts with `The configuration reload was refused`.

This includes a new HTTP, HTTPS or HTTP/3 port or address, a new `unix` socket, or a new address of the admin API or a Prometheus endpoint that Ferric cannot listen on, for example because another program uses the port. In these cases, a problem with a listener does not refuse the reload:

- If the port still belongs to another listener of Ferric, such as the admin API that moves to a new address in the same reload, Ferric waits up to 5 seconds for that listener to end. If it cannot use the port after that, it logs an error that starts with `A part of the new configuration does not work`. The rest of the new configuration is in use, and the next reload tries the port again.
- If a new address for HTTP/3 overlaps with one that the reload removes, Ferric waits up to 5 seconds for the requests in progress over HTTP/3 there. If they take longer, it logs the same error and serves the new address without HTTP/3. The next reload tries again.
- If Ferric has the UDP port for HTTP/3 but cannot set up HTTP/3 on it, it logs an error that starts with `A part of the new configuration does not work`. The port then serves HTTPS and does not advertise HTTP/3. The next reload tries again.
- If the admin API or a Prometheus endpoint cannot use the port of another listener of Ferric after 5 seconds, Ferric logs that and runs without it.

When Ferric starts, an HTTP, HTTPS or HTTP/3 port, a `unix` socket or an address of the admin API or a Prometheus endpoint that it cannot listen on is an error that ends the process.

`ferric validate` does not report a missing certificate or dictionary file, so that you can check a configuration on another machine. On the server itself, use `ferric doctor`, which reports the files that `cert`, `key` and `ca` of a reverse proxy and `compression_dictionary` name.

## Configuration drift hints

With hot reload off (the default), Ferric still detects a changed configuration file that has not been loaded. This state is configuration drift: the running configuration may not match the file on disk.

Ferric compares file modification times on a timer and does not re-parse the files. A loaded file that is gone counts as changed. A new file that matches an `include` pattern does not count. It emits a WARN log and sets the `ferric.admin.config_drift` gauge to `1`. When a reload resolves the drift, Ferric emits an INFO log and resets the gauge to `0`.

Drift hints are on by default. To disable them:

```bash
ferric run -c ferric.conf --config-params 'drift_hints=false'
```

The `GET /status` endpoint of the admin API reports the state in the `config_drift` and `config_drift_hints_enabled` fields.

## See also

- [Conditionals and variables](/docs/configuration/fundamentals/conditionals)
- [Formatting a configuration](/docs/configuration/fundamentals/formatting): `ferric-fmt` for formatting
- [Routing and URL processing](/docs/configuration/routing/url-processing) (`location`, `if`, `if_not`)
- [Directives](/docs/configuration/server/core-directives)
