---
title: "'ferric-serve' command"
description: "Using the `ferric-serve` command to serve files on the local filesystem without needing to write a configuration file."
---

`ferric-serve` serves files from the local filesystem without a configuration file. It works like the [serve NPM package](https://www.npmjs.com/package/serve). Run `ferric-serve --help` for all options.

By default, it listens on `127.0.0.1:3000` and serves the current directory (`.`).

> [!tip]
> For production deployments, use a Ferric configuration file. A file gives you repeatable settings and full control. See [Configuration syntax](/docs/configuration/fundamentals/syntax).

## Quick start

Serve the current directory on the default address:

```bash
ferric-serve
```

Serve a specific directory:

```bash
ferric-serve --root /var/www/html
```

Bind to all interfaces on a custom port:

```bash
ferric-serve --listen-ip 0.0.0.0 --port 8080
```

## Common options

- `-l, --listen-ip <LISTEN_IP>`: listening IP address (default: `127.0.0.1`).
- `-p, --port <PORT>`: listening port (default: `3000`).
- `-r, --root <ROOT>`: filesystem directory to serve (default: `.`).
- `--disable-console-log`: disable console logs. Console logs are on by default.

## Basic authentication

Protect the served files with HTTP Basic Authentication. Pass one or more `-c, --credential` options in `username:hashed_password` format:

```text
username:hashed_password
```

The user name must start with a letter and contain only letters, digits, `_` and `-`. It can't be `match`, `snippet`, `true`, `false` or `in`. `ferric-serve` exits with an error for a credential without a `:` or with an invalid user name; the message names the credential by position and doesn't print it.

Generate the hash with `ferric-passwd` or another tool that produces `password-auth` compatible hashes.

Example with two users:

```bash
ferric-serve \
  --root /srv/private-files \
  --credential "alice:$ALICE_HASH" \
  --credential "bob:$BOB_HASH"
```

If needed, disable brute-force protection with `--disable-brute-protection`.

## Forward proxy mode

`ferric-serve` can also run as a forward proxy:

```bash
ferric-serve --forward-proxy --listen-ip 127.0.0.1 --port 3128
```

When you use `--forward-proxy`, treat it as a network proxy setup, not static file hosting.

## Additional options

### Directory listings

Enable directory listings for directories without an index file:

```bash
ferric-serve --directory-listing
```

### Index files

Customize the index filenames to try when a request path resolves to a directory:

```bash
ferric-serve --index index.html index.htm
```

### Compression

Enable or disable on-the-fly response body compression:

```bash
ferric-serve --compress
```

Compression is on by default.

## How it works

`ferric-serve` does the following:

1. Builds a temporary Ferric configuration from the command-line options.
2. Writes the configuration to a temporary file.
3. Runs Ferric with that configuration. On Unix, Ferric replaces the `ferric-serve` process, so signals such as `SIGTERM` reach it. On Windows, Ctrl+C stops Ferric, and `ferric-serve` ends after it.
4. Removes the temporary file when Ferric has ended.
