---
title: "Configuration: CGI support"
description: "Run CGI scripts with per-extension interpreters, environment variables, and shebang detection."
---

`cgi` runs external interpreter processes for scripts. Ferric matches scripts by a `cgi-bin` directory, by registered file extension, or by an interpreter mapping.

A named host does not inherit `cgi` from the wildcard `*` host. It still inherits from global defaults, and a `location` block inherits `cgi` from its host.

```ferric
example.com {
    cgi {
        extension ".php"
        interpreter ".php" php-cgi -c /etc/php/cgi.ini
        environment APP_ENV "production"
    }
}
```

| Form          | Effect                                        |
| ------------- | --------------------------------------------- |
| `cgi`         | Enables CGI with all defaults.                |
| `cgi true`    | Explicitly enables CGI.                       |
| `cgi false`   | Disables CGI for the current scope.           |
| `cgi { ... }` | Enables CGI and configures nested directives. |

A block can have one `cgi` directive; only `cgi false` may follow it. A `cgi` in a `location` or another inner block replaces the outer one as a whole, `environment` included.

## `extension`

| Nested directive | Arguments  | Description                                                        | Default |
| ---------------- | ---------- | ------------------------------------------------------------------ | ------- |
| `extension`      | `<string>` | Treat this file extension as a CGI script. Repeatable.             | none    |

```ferric
example.com {
    cgi {
        extension ".php"
        extension ".rb"
    }
}
```

Files with these extensions are CGI scripts anywhere in the file tree. Unlike `cgi-bin` matching, the file does not need to be executable. Extension matching is case-insensitive. Files inside `cgi-bin` are always CGI scripts, with or without an `extension` directive.

### `interpreter`

| Nested directive | Arguments                              | Description                                                    | Default           |
| ---------------- | -------------------------------------- | -------------------------------------------------------------- | ----------------- |
| `interpreter`    | `<extension: string> <arg: string>...` | Map an extension to an interpreter command line. Repeatable.   | built-in defaults |

```ferric
example.com {
    cgi {
        interpreter ".php" php-cgi -c /etc/php/cgi.ini
        interpreter ".pl" perl
        interpreter ".py" python3
        interpreter ".rb" false
    }
}
```

The first argument is the extension, with a leading dot. It matches case-insensitively. The other arguments form the command line. Ferric appends the file path as the final argument.

Pass `false` as the second argument to clear the interpreter list for that extension. The file must then run as a shebang script or as a native executable directly.

On Unix, a file without a matching interpreter must have the executable permission bit set. Ferric also reads a shebang line such as `#!/usr/bin/env python3` and derives the interpreter from it.

On Windows, Ferric runs `.exe` files directly and uses `cmd /c` for `.bat` and `.cmd` files. Shebang parsing works the same as on Unix.

### `environment`

| Nested directive | Arguments                        | Description                                              | Default |
| ---------------- | -------------------------------- | -------------------------------------------------------- | ------- |
| `environment`    | `<name: string> <value: string>` | Set an environment variable for the interpreter. Repeatable. | none |

```ferric
example.com {
    cgi {
        environment APP_ENV "production"
        environment APP_SECRET "{{env.APP_SECRET}}"
        environment RUBY_VERSION "3.3"
    }
}
```

Values use the same interpolation syntax as other directives, but names can't have variables. The name is always changed to uppercase; if two directives have the same name, the last one counts. Some variables [can't be changed](#environment-variables).

A script does not get the environment of the Ferric process, because that can hold secrets for the configuration. It gets only:

- `PATH`, `TZ` and the library path of the system, such as `LD_LIBRARY_PATH` or, on macOS, `DYLD_LIBRARY_PATH`. These are the same variables that Apache httpd passes on.
- On Windows, also `SystemRoot`, `COMSPEC`, `PATHEXT` and `WINDIR`.
- The [CGI variables](#environment-variables) and what you set with `environment`.

To pass another variable of the Ferric process on, name it, as with `APP_SECRET` above. Scripts often need `HOME` or `LANG`.

Ferric removes the `Proxy` request header to prevent the [httpoxy](https://httpoxy.org/) vulnerability, and the headers that are only for the connection of the client: `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and `Upgrade`. Ferric sets `SERVER_SOFTWARE`, `SERVER_NAME`, and `SERVER_PORT` automatically, and also sets `REQUEST_URI`, `QUERY_STRING`, `PATH_INFO`, `SCRIPT_NAME`, `AUTH_TYPE`, `REMOTE_USER`, and `SERVER_ADMIN`.

Ferric also drops request headers whose name contains a character other than letters, digits, and hyphens, such as `Remote_User` or `Remote.User`. Their variable would be the same as that of `Remote-User` (`HTTP_REMOTE_USER`), so a client could forge a header that your application trusts. This includes headers that the `copy` option of `auth_to` sets, so use names with hyphens there. The variable name in your application stays the same.

Ferric sets the working directory to the directory that contains the script file. If a script writes to stderr, Ferric logs a `WARN` message with the trimmed output.

The exit status doesn't change the response, because Ferric passes the response on while the script still runs. If a script exits with a non-zero status after a complete response, Ferric logs a `WARN` message and counts it in `ferric.cgi.failures`. To tell the client about an error, send a `Status` header, such as `Status: 500 Internal Server Error`.

If the upload of the client breaks off before the response, Ferric stops the script and answers with `400 Bad Request`.

Ferric returns `500 Internal Server Error` for a response whose headers are not valid, do not end with an empty line, or take more than 16 KiB. This includes a `Status` that doesn't start with a number of three digits, such as `Status: OK`, a `Content-Length` that is not a number, or several that differ.

### `output_timeout`

| Nested directive | Arguments                 | Description                                                      | Default                               |
| ---------------- | ------------------------- | ---------------------------------------------------------------- | ------------------------------------- |
| `output_timeout` | `<duration>` or `false`   | How long a script can go without output before Ferric stops it.  | The `timeout` of the request (`5m`)   |

```ferric
example.com {
    cgi {
        output_timeout "30m"
    }
}
```

The time starts again with each part of the response that the script sends, and with each part of the request body that it receives. A script can thus run for as long as it likes while it sends something from time to time. Output on stderr doesn't count.

If the script has not sent its headers in time, the client gets `504 Gateway Timeout`. If it has, Ferric cuts the response off, so that the client can tell that it is incomplete. In both cases, Ferric logs a warning and stops the script in the same way as for [disconnected clients](#disconnected-clients).

Until the headers arrive, the [`timeout`](/docs/configuration/server/host#timeout) of the request applies as well. Without `output_timeout`, it also sets the limit after the headers: with `timeout "30m"`, a script can go 30 minutes without output, and with `timeout false`, there is no limit. For a script that needs longer to answer, raise `timeout`. If you keep `timeout` short, set a longer `output_timeout` for scripts that pause for longer once they have started to answer.

`false` turns the limit off. Scripts that hang then keep running until their client is gone, and over HTTP/1.1 even longer.

### `request_buffer`

| Nested directive | Arguments         | Description                                                                          | Default   |
| ---------------- | ----------------- | ------------------------------------------------------------------------------------ | --------- |
| `request_buffer` | `<bytes: number>` | Largest request body without a `Content-Length` that Ferric accepts, in bytes.       | `1048576` |

```ferric
example.com {
    cgi {
        request_buffer 8388608
    }
}
```

CGI scripts need the length of a request body in `CONTENT_LENGTH`. Some clients don't send it, for example with `Transfer-Encoding: chunked` or when they stream an upload over HTTP/2 or HTTP/3. Ferric then reads the whole body into memory first and sets `CONTENT_LENGTH` itself. If the body is longer than `request_buffer`, the client gets `411 Length Required`. With `0`, this applies to every body without a length.

Each such request can take this much memory, so choose the value with the number of concurrent uploads in mind. A body with a `Content-Length` has no limit here, and Ferric passes it on as it arrives.

### `pass_authorization`

| Nested directive     | Arguments             | Description                                                                              | Default |
| -------------------- | --------------------- | ---------------------------------------------------------------------------------------- | ------- |
| `pass_authorization` | `<boolean: optional>` | Pass `Authorization` on also when `basic_auth` has authenticated the request with it.     | `false` |

```ferric
example.com {
    cgi {
        pass_authorization
    }
}
```

When [`basic_auth`](/docs/configuration/security/basic-auth) has checked the password in the `Authorization` header, the script doesn't get this header. It gets the username in `REMOTE_USER` and the scheme in `AUTH_TYPE`. Without `basic_auth`, the script gets `Authorization` in `HTTP_AUTHORIZATION`, so that it can check the credentials itself. It never gets `Proxy-Authorization`.

Turn `pass_authorization` on only for scripts that need the password as well, for example PHP code that reads `PHP_AUTH_USER` and `PHP_AUTH_PW` behind `basic_auth`. A flaw in a script, or a page that prints its variables such as `phpinfo()`, can then reveal the passwords of your users.

## Default interpreters

Ferric uses these interpreters when no `interpreter` directive matches.

| Extension        | Default interpreter |
| ---------------- | ------------------- |
| `.pl`            | `perl`              |
| `.py`            | `python`            |
| `.sh`            | `bash`              |
| `.ksh`           | `ksh`               |
| `.csh`           | `csh`               |
| `.rb`            | `ruby`              |
| `.php`           | `php-cgi`           |
| `.exe` (Windows) | direct execution    |
| `.bat` (Windows) | `cmd /c`            |
| `.vbs` (Windows) | `cscript`           |

## Default index files

With CGI enabled and no explicit `index` directive, Ferric checks `index.html`, `index.htm`, and `index.xhtml`, in that order.

Registering an extension also prepends an index file:

| Registered extension | Prepended to the index list |
| -------------------- | --------------------------- |
| `.cgi`               | `index.cgi`                 |
| `.php`               | `index.php`                 |

For example, with `extension ".php"`, the order becomes `index.php`, `index.html`, `index.htm`, `index.xhtml`. The injection applies only when you do not set an explicit `index` directive. With your own `index`, Ferric uses your list. The index files of `fcgi` and `fcgi_php` in the same scope are added too.

> [!important]
> A CGI script must sit inside a `cgi-bin` directory or have an extension registered with `extension`. On Unix, a script with no matching `interpreter` must have the executable permission bit set (`chmod +x`). On Windows, shebang lines work for `.bat`, `.cmd`, and other script files. Ferric runs native `.exe` files directly.

## Script matching

Ferric treats a request as a CGI script when either condition holds:

1. The resolved path is inside a `cgi-bin` directory. Ferric matches the first path component after the document root, case-insensitively.
2. The file extension is registered with `extension`.

When Ferric finds a matching file, it looks for an interpreter in this order:

1. A custom `interpreter` directive for the extension.
2. The built-in default interpreter for the extension.
3. Direct execution, when the file is executable on Unix or is a native `.exe` on Windows.
4. The shebang line, when the file has one.

Scripts receive `REMOTE_USER` and `AUTH_TYPE` only when used with `http-basicauth`. For related configuration, see [Static file serving](/docs/configuration/content/static-files), [URL rewriting](/docs/configuration/routing/rewrite), and [HTTP headers and CORS](/docs/configuration/content/headers).

## Environment variables

Ferric sets these CGI environment variables automatically.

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
| `PATH_INFO`       | Path info extracted from the request.                              |
| `PATH_TRANSLATED` | Path info as a path in the document root. |
| `SCRIPT_NAME`     | Script path relative to the document root.                         |
| `AUTH_TYPE`       | Authentication type from the `Authorization` header, such as `Basic` or `Bearer`. |
| `REMOTE_USER`     | Authenticated username, when available.                            |
| `SERVER_ADMIN`    | Administrator email from `admin_email`.                            |
| `HTTPS`           | `on` when the connection is encrypted.                             |

An `environment` directive overrides an automatically set variable with the same name, for example `SCRIPT_NAME` or `QUERY_STRING`. These variables can't be changed, and an `environment` directive for one of them is a configuration error:

| Variable                                     | Reason                                                                                                 |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `GATEWAY_INTERFACE`                          | Programs tell from it that they run for a web server.                                                  |
| `HTTP_PROXY`                                 | Programs ignore it or take it from a request header ([httpoxy](https://httpoxy.org/)).                  |
| `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT`  | Applications trust them for access rules and logs. Behind a proxy, use `client_ip_from_header`.          |
| `CONTENT_LENGTH`                             | With another length, an application takes a part of the body for the whole, or waits for more.         |
| `SCGI`                                       | It names the protocol.                                                                                 |

`environment` also replaces the variable of a request header: with `environment HTTP_X_FOO "value"`, a client can't change `HTTP_X_FOO` with an `X-Foo` header.

## Redirects

If the script sends `Location` without `Status`, the client gets a 302 redirect, whether `Location` is a full URL or a path such as `/login`. RFC 3875 section 6.2.2 asks the server to serve a path itself, without a redirect. Ferric deliberately doesn't do this, because the script could then reach a path past its access rules. The client requests the new path, and all rules apply. To choose another status code, send `Status` as well.

## Disconnected clients

When the client goes away before the response is complete, Ferric stops the script: it sends `SIGTERM`, and `SIGKILL` if the script still runs after 3 seconds. Each script runs in its own process group, and the signals go to the whole group, so they also stop the processes that the script has started. On Windows, Ferric ends the process of the script at once, but not other processes that it has started. A script whose response is complete can go on running.

The same happens when an upload breaks off, also for a script that has already sent its response but still reads its input. The processes of the script are stopped before their standard input ends, so they don't take a part of an upload for the whole.
When Ferric itself is stopped, scripts can complete their response within [`shutdown_timeout`](/docs/configuration/server/core-directives#stopping-the-server). After that, Ferric stops the scripts whose response or upload is not complete, as if the client had gone away. A second signal to stop ends them with `SIGKILL` at once. systemd and Docker also end the processes of scripts that go on after their response.

In these cases, a process can still get the end of its standard input after a part of an upload:

- It has left the process group, for example with `setsid`.
- It runs on Windows and is not the script itself, or Ferric is stopped on Windows.
- Ferric crashes or is ended with `SIGKILL`.

A script for which this matters must compare the number of bytes that it got with `CONTENT_LENGTH`.

How soon Ferric notices depends on the protocol:

- With HTTP/2, within about a second.
- With HTTP/1.1, only after the script has sent about 16 KB more, or closes its output. A script that sends nothing more runs until its [`output_timeout`](#output_timeout), so choose a short one if clients can start scripts that take long.

To finish work regardless of the client, read the whole upload and complete the response first, or start a separate process for the work in its own session, for example with `setsid`. A process that is only in the background, as with `&` or `nohup`, is stopped with the script.

## Trace context injection

When the request has a trace context, Ferric injects W3C Trace Context headers into the CGI request and maps them to CGI variables.

| Header        | CGI environment variable |
| ------------- | ------------------------ |
| `traceparent` | `HTTP_TRACEPARENT`       |
| `tracestate`  | `HTTP_TRACESTATE`        |
| `baggage`     | `HTTP_BAGGAGE`           |

This gives end-to-end distributed tracing for CGI scripts. For example, a PHP script with the official OpenTelemetry SDK for PHP reads these headers and creates child spans automatically.

No per-module configuration is required. Trace context injection depends only on whether a trace context exists. See [Tracing configuration](/docs/configuration/observability/tracing) for trace generation and sampling.

## Observability

### Logs

Ferric logs a `WARN` message when a CGI script writes to stderr, whatever its response and exit status are. The message includes the trimmed stderr content, up to 64 KiB. It appears once the script and all processes that share its stderr have closed it.

| Event                | Level | Attributes                                                         |
| -------------------- | ----- | ------------------------------------------------------------------ |
| CGI errors on stderr | WARN  | `error.message` (string): trimmed stderr output from the CGI process. |
| CGI program timed out | WARN | `ferric.cgi.script_path` (string), before the headers                 |
| CGI response invalid | ERROR | `ferric.cgi.script_path` (string)                                  |
| CGI request broken off by the client | WARN | `ferric.cgi.script_path` (string)                   |
| CGI program failed   | WARN  | `ferric.cgi.exit_code` (string): `unknown` if a signal ended it.     |

### Metrics

| Metric                        | Type      | Attributes                                                    | Description                                             |
| ----------------------------- | --------- | ------------------------------------------------------------- | ------------------------------------------------------- |
| `ferric.cgi.requests`         | Counter   | none                                                          | CGI requests processed.                                 |
| `ferric.cgi.failures`         | Counter   | `error.type` (`non_zero_exit_code`, `timeout`, `invalid_response`, `request_body_error`), `ferric.cgi.exit_code` (only for `non_zero_exit_code`) | CGI requests without a usable response, and programs that failed after a complete one. |
| `ferric.cgi.process.duration` | Histogram | none                                                          | CGI process run time.                                   |
| `ferric.cgi.stderr_errors`    | Counter   | none                                                          | CGI requests that wrote to stderr.                      |

### Access log fields

| Field                    | Type   | Description                  |
| ------------------------ | ------ | ---------------------------- |
| `ferric.cgi.script_path` | string | Path to the CGI script run.  |
| `ferric.cgi.exit_code`   | string | CGI process exit code, if the script has ended before Ferric sends the response. |

### Trace spans

The CGI stage sets these attributes on its `ferric.stage.cgi` span.

| Attribute                   | Type   | Description                                            |
| --------------------------- | ------ | ------------------------------------------------------ |
| `http.response.status_code` | int    | Status code returned by the CGI script.                |
| `ferric.cgi.script_path`    | string | Path to the CGI script.                                |
| `ferric.cgi.exit_code`      | string | Exit code of the CGI process, if it has ended before Ferric sends the response. |
| `error.type`                | string | Error type on failure. Highlights the span in the trace UI. |
