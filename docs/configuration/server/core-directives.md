---
title: "Configuration: core directives"
description: "Top-level directives for runtime, networking, admin API, observability, and reverse proxy connection limits."
---

These directives belong in top-level global blocks:

```ferric
{
    # global directives here, for example:
    console_log
}
```

> [!note]
> These directives affect startup and listener construction, not per-request routing.
>
> The `config-ferricconf` module parses `.conf` files and the `config-json` module parses `.json` files.

> [!info]
> For observability settings, see [Observability and logging](/docs/configuration/observability/logging). For per-host HTTP settings, see [HTTP host directives](/docs/configuration/server/host). For admin API hardening, see [Admin API security](#admin-api-security).

## Default ports

`default_http_port <port: integer | false>` sets the HTTP port for a host block without an explicit port. The value must be a positive integer no larger than `65535`, or `false` to disable the default HTTP listener. Default: `80`.

`default_https_port <port: integer | false>` sets the HTTPS port for HTTP-to-HTTPS redirects and URL generation. The value must be a positive integer no larger than `65535`, or `false` to disable the default HTTPS listener. Default: `443`.

```ferric
{
    default_http_port 8080
    default_https_port 8443
}
```

> [!note]
> A host without an explicit port starts an HTTP listener on `default_http_port` and an HTTPS listener on `default_https_port`.
>
> The redirect stage builds `https://` URLs with this port. It omits the port when the value is `443`.
>
> `default_http_port false` disables the automatic HTTP listener. `default_https_port false` disables the automatic HTTPS listener and the HTTP-to-HTTPS redirects.
>
> With both directives set to `false`, host blocks without explicit ports create no listeners, and Ferric logs a warning.

HTTPS only:

```ferric
{
    default_http_port false
}
```

Explicit ports only:

```ferric
{
    default_http_port false
    default_https_port false
}
```

## Host definitions

`strict_hosts <bool>` rejects a host that host blocks define in more than one configuration file.

By default, Ferric merges all host blocks for the same host, meaning the same protocol, port, IP address, and hostname, even across files. With `strict_hosts` on, a second file that defines an existing host makes validation, startup, and reload fail. The error names both files. Blocks for the same host within one file still merge.

Default: disabled.

```ferric
{
    strict_hosts
}

include "sites/*.ferric"
```

> [!note]
> Use `strict_hosts` when each site has its own file, for example on a server that hosts sites for several teams.
>
> Without it, a second file for an existing domain merges into the first. Directives with one value, such as `root`, use the value from the file loaded last. Directives such as `header` add to the existing value. `basic_auth` accepts users from both files.
>
> Ferric loads files matched by an `include` glob in alphabetical order.
>
> `example.com` and `example.com:80` are the same host on port `80` and merge as well. There, the block with the port is the more specific one:
>
> - Where only one value counts, as for `root`, `proxy`, `tls` or `basic_auth { realm }`, the block with the port wins. A `location` or `if` block still wins over directives directly in either host block.
> - `forward_proxy`, `cors` and `abuse_protection` of the block with the port replace those of the other one as a whole. For example, `deny_ips` that only the block without a port has does not apply. If both blocks have such a directive, Ferric logs a security warning, also in `ferric validate` and `ferric doctor`, unless the one in the block with the port is `false`.
> - The settings in `http { ... }` are taken one by one, so a setting that only the block without a port has still applies.
> - Directives that add up, such as `header` and the `users` of `basic_auth`, come from both blocks.
> - If both blocks have a `tls` directive, their [`client_auth`](/docs/configuration/security/tls#which-client_auth-applies-to-a-host) settings must be the same. Otherwise Ferric refuses the configuration.
>
> With `unix` listeners, all blocks for a hostname merge this way, whatever their ports. A higher port wins over a lower one.

## Runtime

`io_uring <bool>` sets whether Ferric uses `io_uring` when the system supports it. That takes Linux 6.1 or later. Compared with `epoll`, the main gain is less CPU time for reverse proxying. In our measurements on Linux 6.18, static files and HTTP/3 cost about the same with both.

Without `io_uring`, Ferric uses `epoll`. This is also so where the system forbids `io_uring`, as the default seccomp profile of Docker does. `GET /runtime` of the [admin API](#admin-api) shows what is in use. If the system supports `io_uring`, but it fails to start, Ferric logs a warning.

If Ferric is killed with `SIGKILL` while it uses `io_uring`, Linux can keep its ports open for some milliseconds after the end of the process, and resets connections that arrive in that time. A normal stop closes the ports first.

Default: enabled.

`cpu_affinity <core_id> [<core_id> ...]` pins Ferric's primary (data plane) threads to the listed CPU cores, using 0-based IDs. This helps with asymmetric CPU cores (ASMP) and NUMA, where some cores are symmetric with each other or share a NUMA node. The thread count becomes the number of listed cores.

Default: all available CPU cores.

```ferric
{
    runtime {
        io_uring false # use epoll
        cpu_affinity 0 1 2 3 # first 4 CPU cores
    }
}
```

## Stopping the server

`shutdown_timeout <duration>` specifies how long a stop of the server waits for clients. Default: `"5s"`.

```ferric
{
    shutdown_timeout "30s"
}
```

On Unix, `SIGTERM`, `SIGINT` (Ctrl+C) and `SIGQUIT` stop Ferric:

1. The HTTP listeners close at once, so another process can use the TCP ports. The UDP port of HTTP/3 stays in use until the open connections have ended.
2. Idle connections close. A client that is connected but has not sent a request yet has one more second for it.
3. Requests, response bodies, WebSockets and `CONNECT` tunnels that are in progress go on. Clients learn that their connection ends: HTTP/1.1 responses have `Connection: close`, and HTTP/2 and HTTP/3 clients get a `GOAWAY` frame.
4. After `shutdown_timeout`, Ferric aborts what is left. Clients, backends and the targets of tunnels get a reset, so that nobody takes a part of the data for all of it. A Unix socket has no such reset, so there the other side only sees the end of the connection.
5. Ferric writes the last logs and metrics, which takes at most about 4 seconds, and exits with the status `0`.

A second signal skips the rest of the waiting, and kills CGI scripts that do not exit.

One signal is enough, even if a part of Ferric is stuck. If a reload does not end, or if nobody reads the console log any more, Ferric still does all of the steps above. The process then exits with the status `1` if it does not end in the usual way: within about 5 seconds after `shutdown_timeout` (9 seconds after the signal if that is short), or 3 seconds after a second signal. If nobody reads the console log, its last messages are lost.

With `shutdown_timeout 0`, Ferric aborts everything at once. There is no value for an unlimited time.

> [!note]
> The default leaves enough time before Docker kills a container after 10 seconds. If you set a longer time, raise the limit of what stops Ferric too, for example with `docker stop --time` or `terminationGracePeriodSeconds` in Kubernetes. It needs at least 5 seconds more than `shutdown_timeout`. systemd waits long enough by itself if the service has [`Type=notify`](/docs/installation/manual-installation#run-as-a-systemd-service), as in the packages of Ferric.

The admin API and the Prometheus endpoint stay available until step 5. `/health` answers `503 Service Unavailable` from step 1 on. A load balancer that looks at it only from time to time still sends requests in between, and gets no connection. If it does not try another server then, take the server out of the load balancer first, for example with a `preStop` hook in Kubernetes that waits for a few seconds.

`SIGUSR1` makes Ferric open its log files again, see [Rotate log files with logrotate](/docs/use-cases/operations/logging-observability#rotate-log-files-with-logrotate).

`SIGHUP` reloads the configuration. Several of them in a short time count as one, and Ferric always ends up with the last version of the configuration. While Ferric stops, it does not reload.

On Windows, these events stop Ferric in the same way:

- Ctrl+C and Ctrl+Break in the console. A second one skips the rest of the waiting.
- The stop of the Windows service.
- The end of the console window, a logoff and the shutdown of the system. Windows ends the process about 5 seconds later, so clients get at most one second, whatever `shutdown_timeout` says.

## Network and listeners

The global `tcp` block holds these directives. There can be only one, so put all of them in it.

`listen <address: string>...` sets the bind addresses for TCP listeners. It accepts one or more IP addresses or full socket addresses. If `listen` is there several times, Ferric listens on the addresses of all of them. A socket address must use the same port as the host blocks, so leave out the port if there are several. To change the default HTTP ports, use `default_http_port` and `default_https_port` instead.

Default: all IPv4 and IPv6 addresses, which is `[::]:<http-port>` on most systems. If IPv6 is turned off, Ferric listens on `0.0.0.0:<http-port>`.

The HTTP ports, the admin API and the endpoints for Prometheus cannot share a port of an address. On Linux, a listener for all addresses, such as `[::]:8081`, uses the port of every address, and `[::]` includes the IPv4 addresses. Ferric refuses a configuration in which two of them need the same port.

`send_buf <size: integer>` sets the TCP send buffer size in bytes, from `0` to `2147483647`. Default: OS default.

`recv_buf <size: integer>` sets the TCP receive buffer size in bytes, from `0` to `2147483647`. Default: OS default.

`backlog <size: integer>` sets the maximum number of pending connections on the listener socket, and `-1` sets no limit. Default: `-1` unlimited on Windows, BSD, and macOS, and `4096` elsewhere.

Ferric turns on TCP keepalive for accepted connections, and for those to backends, so that a client or backend that vanished without closing its connection does not hold it forever. The first probe follows after 60 seconds of silence, then one every 15 seconds, and the system closes the connection after 5 probes without an answer. While sent data is not acknowledged, the system sends no probes, and its retransmission timeout applies instead, which can take longer. OpenBSD uses its system-wide times instead.

`multipath <bool>` enables Multipath TCP (MPTCP) on the listener. MPTCP lets one TCP connection use several network interfaces at once, which improves throughput and resilience. If the kernel does not support MPTCP or has it disabled, Ferric logs a warning and falls back to standard TCP.

Default: disabled.

`kernel_tls <bool>` has the Linux kernel encrypt what HTTP/1.1 connections over TLS send. Static files then go from the page cache to the connection without a copy into Ferric. Ferric still does the handshake and decrypts what clients send. The TLS settings and the behavior towards clients stay the same.

Default: enabled, if the system supports it.

This needs:

- Linux 6.14 or later. Older kernels cannot replace the keys of a connection, which TLS 1.3 lets a client ask for at any time.
- The `tls` module of the kernel. The systemd service of the Ferric packages loads it. Otherwise, load it with `modprobe tls`, and at every start of the system with a file such as `/etc/modules-load.d/tls.conf` that has the line `tls`. For a container, do this on the host.
- No `multipath` in the same block.

If something is missing, Ferric encrypts itself. To find out what is missing, set `kernel_tls`: Ferric then logs a warning that says it. `TlsTxSw` in `/proc/net/tls_stat` counts the connections that the kernel has encrypted for since the start of the system. Ferric tries the kernel once for each listener at its start, which adds one. `TlsCurrTxSw` is the number of current ones.

Browsers mostly use HTTP/2 or HTTP/3, for which `kernel_tls` changes nothing. It is for clients that use HTTP/1.1, such as many CDNs, load balancers and download tools. HTTP/2 puts a header before every few kilobytes of a file, so the kernel would need several system calls for each part. HTTP/3 does not use TCP.

```ferric
{
    tcp {
        listen "127.0.0.1"
        send_buf 65536
        recv_buf 131072
        multipath
    }
}
```

To always have Ferric encrypt:

```ferric
{
    tcp {
        kernel_tls false
    }
}
```

## Unix domain sockets (Unix only)

`unix <path: string> { ... }` creates a Unix domain socket listener. Repeat the directive to listen on several sockets. Each directive takes a filesystem path and an optional block with `backlog`, `mode`, `owner`, and `group`.

The path can be absolute (`/run/ferric.sock`) or relative (`ferric.sock`, `tmp/ferric.sock`). A relative path resolves against the server working directory. Two `unix` directives cannot name the same socket file, also not through a symbolic link.

Default: none.

| Directive | Arguments                  | Description                     | Default                       |
| --------- | -------------------------- | ------------------------------- | ----------------------------- |
| `backlog` | `<size: integer>`          | Maximum pending connections, or `-1` for no limit | `-1` (unlimited)              |
| `mode`    | `<mode: string\|integer>`  | File permissions for the socket | OS default respecting `umask` |
| `owner`   | `<user: string\|integer>`  | Owner of the socket             | Process user                  |
| `group`   | `<group: string\|integer>` | Group of the socket             | Process group                 |

```ferric
{
    unix /run/ferric.sock {
        backlog 128
        mode "0660"
        # Numeric IDs, or the names of a user and group that exist.
        owner 1000
        group 1000
    }

    # Relative path, resolved against the server working directory.
    # The default Docker image uses /var/log/ferric.
    unix "ferric.sock" {
        mode "0660"
    }

    unix /run/ferric-api.sock {
        mode "0660"
    }
}
```

`owner` and `group` take a name or a numeric ID. If Ferric can't apply `mode`, `owner` or `group`, for example because a user doesn't exist or Ferric may not change the owner, it doesn't start. `ferric validate` reports values that are invalid and names that don't exist.

> [!note]
> With at least one `unix` directive, Ferric disables all TCP and QUIC (HTTP/3) listeners and serves HTTP only over Unix sockets. Host blocks then use the Unix sockets regardless of their port assignments, except for IP blocks because Unix sockets have no IP address. The `Host` header and TLS SNI still select the virtual host.
>
> Ferric doesn't redirect requests on a Unix socket to HTTPS, and doesn't turn on automatic TLS for it. Only a host block with its own `tls` directive makes the sockets use TLS.
>
> To serve TCP and Unix at the same time, do not use `unix`. Run a separate TCP terminator or reverse proxy in front of the Unix socket instead.

> [!important]
> `unix` works only on Unix-like systems. The validator rejects it on Windows.
>
> The absolute path of a socket must not be longer than the system allows (107 bytes on Linux, 103 on macOS and BSD), must not contain `NUL`, and must not already exist as a non-socket file.
>
> Ferric creates parent directories automatically. It removes the socket file of a previous run that no program listens on. If a program still listens on the socket, or the file is not a socket, Ferric doesn't start, or refuses the reload. The same happens if Ferric may not connect to an existing socket file, for example one that `root` left behind, because it then cannot tell whether the socket is in use. If no program uses it, remove the file.

## Reverse proxy connection limits

`proxy_concurrent_conns <limit: integer>` sets the global maximum number of concurrent TCP connections in the reverse proxy keep-alive pool. The limit must be at least 1. Every host that uses `proxy` shares the limit. Unix socket connections have no limit.

Default: `16384`.

```ferric
{
    proxy_concurrent_conns 10000
}
```

## Admin API

The `admin` block configures the built-in administration endpoints. Use only one `admin` block, because a second one is a configuration error. Without an `admin` block, or with `admin false`, Ferric disables the admin API. A bare `admin` or `admin true` enables it with the defaults below.

| Directive     | Arguments            | Default            | Description                                                             |
| ------------- | -------------------- | ------------------ | ----------------------------------------------------------------------- |
| `listen`      | `<address: string>`  | `127.0.0.1:8081`   | Socket address for the admin HTTP listener. Only one is allowed.        |
| `auth_token`  | `<token: string>`    | none               | Bearer token. Clients send `Authorization: Bearer <token>`. Without it, they get a 401. |
| `health`      | `[bool]`             | `true`             | Enables `GET /health`.                                                  |
| `status`      | `[bool]`             | `true`             | Enables `GET /status`.                                                  |
| `config`      | `[bool]`             | `true`             | Enables `GET /config`.                                                  |
| `reload`      | `[bool]`             | `true`             | Enables `POST /reload`.                                                 |
| `reload_get`  | `[bool]`             | `true`             | Enables `GET /reload`.                                                  |
| `runtime`     | `[bool]`             | `true`             | Enables `GET /runtime`.                                                 |

`listen` takes an IP address with a port, for example `127.0.0.1:8081` or `[::1]:8081`. Anything else, such as a host name or a port without an address, is a configuration error.

`auth_token` accepts `{{env.NAME}}`, for example `auth_token "{{env.ADMIN_TOKEN}}"`. A token that is missing, blank, or names an unset variable is a configuration error. Set the variable for `ferric validate` and `ferric doctor` too.

If Ferric cannot listen on the address, for example because another program uses the port, it does not start, and it refuses a reload.

`/health` returns `200 OK`, or `503 Service Unavailable` during shutdown. It is always exempt from authentication, because load balancers and orchestrators require it.

`/status` returns JSON with uptime, active connections, request count, and reload count.

`/config` returns the current effective configuration as JSON with sensitive values redacted.

`POST /reload` triggers a configuration reload, equivalent to `SIGHUP`. While the server stops, it answers `503 Service Unavailable`. `GET /reload` returns the current reload status.

`/runtime` returns runtime information such as thread count and `io_uring` status.

```ferric
{
    admin {
        listen "127.0.0.1:8081"
        auth_token "my-secret-token"

        health true
        status true
        config true
        reload true
        reload_get true
        runtime true
    }
}
```

> [!note]
> `/config` redacts sensitive directive names, including `key`, `cert`, `private_key`, `password`, `secret`, `token`, `ticket_keys`, `bearer`, `passwd`, `htpasswd`, `authorization`, `on_demand_ask_auth`, `eab`, and `service_account_json`. For `request_header` and `environment`, it shows the name and redacts the value. In URLs, it redacts the username and password. Other values are shown, so do not put a secret into, for example, the query string of a URL.

## Admin API security

The admin API is a privileged control plane with full access to the server configuration and the reload capability. It has no encryption and no authentication by default. `auth_token` enables bearer token authentication. Treat the admin API with the same care as a root shell on the server.

### Risks of binding to `0.0.0.0`

`listen "0.0.0.0:<port>"` opens the admin API to any client that can reach the host. This can happen by accident in a containerized environment, for example Docker with bridge networking, or on a misconfigured network.

Consequences of an open admin API:

- Denial of service: anyone can send `POST /reload` in a loop, which degrades performance.
- Configuration leak: `GET /config` reveals hostnames, upstream addresses, and routing rules. Sensitive values stay redacted.
- Service disruption: anyone can reload a modified configuration to disable an endpoint or inject a misconfigured directive.

### Hardening

1. Bind to localhost unless you have a specific, secure reason not to:

   ```ferric
   {
       admin {
           listen "127.0.0.1:8081"
           health true
           status true
           config true
           reload true
       }
   }
   ```

2. Disable endpoints that you do not need:

   ```ferric
   {
       admin {
           listen "127.0.0.1:8081"
           health true
           status false
           config false
           reload true
       }
   }
   ```

3. For remote access, front the admin API with an authenticating reverse proxy. Do not bind to `0.0.0.0`:

   ```text
   Remote user -> reverse proxy (auth required) -> 127.0.0.1:8081 (admin API)
   ```

4. Restrict network access at the infrastructure level. Use firewall rules, security groups, or VPC networking so that only trusted hosts reach the admin port.

5. Monitor admin API access with your observability sinks and watch for anomalies.

6. Never expose the admin API to the public internet. For remote administration, use an SSH tunnel:

   ```bash
   ssh -L 8081:127.0.0.1:8081 admin@your-server
   # Then access http://127.0.0.1:8081 locally
   ```

## Admin API endpoints

### `GET /health`

Returns `200 OK` while the server runs, and `503 Service Unavailable` while it [stops](#stopping-the-server). Use it for load balancer and orchestration health checks.

### `GET /status`

Returns server metrics as JSON:

```json
{
  "uptime_sec": 12345,
  "connections_active": 42,
  "requests_total": 100000,
  "reloads": 3,
  "observability_events_dropped": 0,
  "observability_event_queue_len": 0
}
```

| Field                           | Description                                                       |
| ------------------------------- | ----------------------------------------------------------------- |
| `uptime_sec`                    | Seconds since the server started.                                 |
| `connections_active`            | Currently open TCP connections across all HTTP listeners.         |
| `requests_total`                | Total HTTP requests served across all listeners.                  |
| `reloads`                       | Number of configuration reloads.                                  |
| `observability_events_dropped`  | Total number of observability events dropped due to backpressure. |
| `observability_event_queue_len` | Approximate current length of the observability event queue.      |

### `GET /config`

Returns the full effective configuration as JSON with sensitive directives redacted. Ferric replaces TLS keys, passwords, and tokens with `"[redacted]"`. Use it for debugging and auditing.

### `GET /reload`

Returns the current reload status as JSON:

```json
{
  "last_reload_time": "2026-05-29T12:00:00Z",
  "last_reload_error": null,
  "active_generation": 42
}
```

| Field               | Description                                                  |
| ------------------- | ------------------------------------------------------------ |
| `last_reload_time`  | ISO 8601 timestamp of the last reload attempt.               |
| `last_reload_error` | Error message from the last reload, or `null` if successful. Also set if the new configuration is in use but a part of it could not start. |
| `active_generation` | The configuration generation number currently in effect.     |

### `POST /reload`

Triggers a configuration reload, equivalent to sending `SIGHUP` to the daemon.

```json
{
  "status": "reload_initiated",
  "error": null
}
```

| Field    | Description                                                                           |
| -------- | ------------------------------------------------------------------------------------- |
| `status` | `"reload_initiated"` if the reload is in progress, or `"reload_failed"` if it failed. |
| `error`  | Error message from the last reload attempt, or `null` if successful.                  |

### `GET /runtime`

Returns the runtime status as JSON:

```json
{
  "primary_threads": 8,
  "io_uring_supported": true,
  "io_uring_runtime_enabled": true
}
```

| Field                      | Description                                               |
| -------------------------- | --------------------------------------------------------- |
| `primary_threads`          | Number of primary threads (typically equal to CPU count). |
| `io_uring_supported`       | Whether the current system supports `io_uring`.           |
| `io_uring_runtime_enabled` | Whether `io_uring` was successfully enabled at runtime.   |

## Observability

The `observability` block configures per-host event sinks for logging and metrics. Several `observability` directives for one host accumulate sinks.

`provider <name: string>` sets the observability provider. It is required when observability is enabled through the block form.

| Value     | Module                     |
| --------- | -------------------------- |
| `console` | `observability-consolelog` |
| `file`    | `observability-logfile`    |

Default: none.

### provider console

```ferric
example.com {
    observability {
        provider console
    }
}
```

The `console` provider takes no subdirectives. It writes supported observability events to Ferric logs.

### provider file

The `file` provider writes observability events to log files:

| Subdirective             | Arguments  | Description                                            | Default         |
| ------------------------ | ---------- | ------------------------------------------------------ | --------------- |
| `access_log`             | `<string>` | File path for access log output.                       | none            |
| `error_log`              | `<string>` | File path for error log output.                        | none            |
| `format`                 | `<string>` | Access log formatter name (`text` or `json`).          | `text`          |
| `error_format`           | `<string>` | Application log formatter name (`text` or `json`).     | `text`          |
| `access_log_rotate_size` | `<number>` | Maximum access log file size in bytes before rotation. | disabled        |
| `access_log_rotate_keep` | `<number>` | Number of rotated access log files to keep.            | none (no limit) |
| `error_log_rotate_size`  | `<number>` | Maximum error log file size in bytes before rotation.  | disabled        |
| `error_log_rotate_keep`  | `<number>` | Number of rotated error log files to keep.             | none (no limit) |

```ferric
example.com {
    observability {
        provider file

        access_log /var/log/ferric/access.log
        error_log /var/log/ferric/error.log
        format text
        error_format json
    }
}
```

> [!note]
> Ferric creates log files in append mode when they do not exist.
>
> Ferric buffers writes and flushes them every 100 milliseconds and on shutdown. If a line cannot be formatted or written, for example because the disk is full, Ferric reports the reason in its own log, at most once a minute for each reason.
>
> Without `access_log`, Ferric ignores access events. Without `error_log`, it ignores error events. A block with neither of them is an error.
>
> With rotation on, Ferric renames the current log file to `<filename>.1`, shifts the rotated files up, and creates a new log file. If a file cannot be rotated, Ferric reports it, writes on to the same file and tries again a minute later.
>
> The rotation size must be at least 1. A rotation size without its log, and a number of files to keep without a rotation size, are errors.
>
> If another program moves the log files, send `SIGUSR1` to Ferric after that. See [Rotate log files with logrotate](/docs/use-cases/operations/logging-observability#rotate-log-files-with-logrotate).
>
> With `access_log_rotate_keep` or `error_log_rotate_keep` set to `0`, Ferric deletes the log file on rotation instead of renaming it.

## Observability aliases

Ferric has shorthand directives for common observability configurations. It converts them into equivalent `observability` blocks.

### `log`

`log` configures access logging with the `file` provider.

```ferric
example.com {
    # These are equivalent:

    log /var/log/access.log {
        format text
    }

    observability {
        provider file
        access_log /var/log/access.log
        format text
    }
}
```

```ferric
example.com {
    # Access logging with the default format
    log /var/log/access.log

    # Access logging with JSON output
    log /var/log/access.log {
        format json
    }

    # Rotation: 100 MB maximum, keep 5 rotated files
    log /var/log/access.log {
        access_log_rotate_size 104857600
        access_log_rotate_keep 5
    }

    # Disable access logging
    log false
}
```

### `error_log`

`error_log` configures error logging with the `file` provider.

```ferric
example.com {
    # These are equivalent:

    error_log /var/log/error.log

    observability {
        provider file
        error_log /var/log/error.log
    }
}
```

```ferric
example.com {
    error_log /var/log/error.log

    # Rotation: 50 MB maximum, keep 3 rotated files
    error_log /var/log/error.log {
        error_log_rotate_size 52428800
        error_log_rotate_keep 3
    }

    # JSON application log formatting
    error_log /var/log/error.log {
        error_format json
    }

    # Disable error logging
    error_log false
}
```

### `console_log`

`console_log` configures console-based observability.

```ferric
example.com {
    # These are equivalent:

    console_log {
        format json
    }

    observability {
        provider console
        format json
    }
}
```

## Best practices

`ferric doctor` reports these checks for directives on this page.

### Log rotation

- `log` without rotation: file-based access logging should set `access_log_rotate_size` or use an external rotation policy, so log files do not grow without bound.
- `error_log` without rotation: file-based error logging should set `error_log_rotate_size` or use an external rotation policy.

### Default ports

- Both default ports disabled: with `default_http_port false` and `default_https_port false`, host blocks without explicit ports create no listeners. Set explicit ports on every host block, or keep at least one default listener enabled.

### PROXY protocol

- `protocol_proxy` enabled: the PROXY protocol trusts addresses from clients. Enable it only on listeners that only trusted load balancers can reach.

### Admin API

- `admin.listen` on a non-loopback address: the admin API has no encryption and no authentication by default. Enable `auth_token`, bind to a loopback address, or restrict access with network controls.
- `admin` without `auth_token`: add `auth_token` to require a bearer token on every endpoint except `/health` when the listener is reachable from untrusted networks.

### Location blocks

- Duplicate `location` pathnames: a duplicate pathname makes the server response ambiguous. Give each `location` a distinct path.
