---
title: "Configuration: static file serving"
description: "Serve files from disk with directory listings, cache headers, MIME types, error pages, and symlink rules."
---

Static file serving answers requests that resolve to a file under `root`. The `http-static` module provides these directives.

> [!info]
> For related features, see [Routing and URL processing](/docs/configuration/routing/url-processing), [HTTP cache](/docs/configuration/content/cache), [HTTP response control](/docs/configuration/routing/response), [URL rewriting](/docs/configuration/routing/rewrite), [HTTP compression](/docs/configuration/content/compression), and [Canary deployments](/docs/configuration/routing/canary).

The `root`, `index`, `directory_listing`, `etag`, `file_cache_control`, `mime_type`, and `disable_symlinks` directives do not inherit from the wildcard `*` host. They inherit from global defaults, and a `location` block inherits them from its host.

## Web root

`root <path: string>` sets the directory that the file handler uses after the HTTP stages leave a request without a response. Ferric canonicalizes the resolved path before the file stages run and rejects requests that try to escape the webroot. Default: not configured.

```ferric
example.com {
    root /srv/www/example
}
```

If a request continues below a matched file path, Ferric carries the unmatched suffix into the file-stage context as `path_info` for PHP, CGI, and FastCGI.

## Index files and directory listings

| Directive           | Arguments                | Description                                                     | Default                             |
| ------------------- | ------------------------ | --------------------------------------------------------------- | ----------------------------------- |
| `index`             | `<filename: string>...`  | Filenames to try when a request path is a directory.            | `index.html index.htm index.xhtml`  |
| `directory_listing` | `[bool]`                 | Generate an HTML listing when a directory has no index file.    | `false`                             |

Ferric tries `index` names in order. A name can have variables, such as `"{{env.INDEX_FILE}}"`. The first existing file replaces the directory path in the file context. This applies only when the resolved path is a directory and there is no `path_info`.

Each name is relative to the requested directory and can include a subdirectory, such as `app/index.html`. An absolute path, such as `/index.php`, or a name with `..` is a configuration error.

```ferric
example.com {
    root /srv/www/example
    index index.html index.htm
    directory_listing
}
```

A listing never includes dotfiles. Request paths are UTF-8, so Ferric cannot serve a file whose name is not valid UTF-8. The listing has the name of such a file without a link. If Ferric cannot read an entry of the directory, the listing has the other entries and the log has a warning. Ferric reads `.maindesc` in the directory and shows it as a `<pre>` block below the file table.

## Cache headers

| Directive            | Arguments       | Description                                            | Default |
| -------------------- | --------------- | ------------------------------------------------------ | ------- |
| `etag`               | `[bool]`        | Generate ETags for static responses.                   | `true`  |
| `file_cache_control` | `<value: string>` | `Cache-Control` value for every static response.     | not set |

```ferric
example.com {
    root /srv/www/example
    etag
    file_cache_control "public, max-age=3600"
}
```

ETags are weak (`W/"..."`) and derive from an xxHash3 hash of the file path, size, and modification time. A request with `If-None-Match` that matches the current ETag gets `304 Not Modified`.

With compression active, Ferric appends a suffix such as `-br` for Brotli, or `-precompress-br` for a pre-compressed sidecar file. `If-None-Match` has to name the ETag of the coding that the request would get now. See [ETag handling](/docs/v3/configuration/content/compression#etag-handling).

`file_cache_control` can contain variables such as `{{env.NAME}}`, and passes the rest of the value through unchanged. A value that cannot be sent as a header is a configuration error, and `ferric validate` reports it. If a variable of the request makes the value invalid, the response has no `Cache-Control`, and the log has a warning.

## MIME types

`mime_type <extension: string> <mime-type: string>` maps a file extension to a MIME type. The extension may have a leading dot. Custom mappings override the built-in database, and you can define several. If an extension has several mappings, the last one counts. Default: built-in MIME database.

```ferric
example.com {
    root /srv/www/example
    mime_type ".wasm" "application/wasm"
    mime_type ".webmanifest" "application/manifest+json"
}
```

An extension missing from the custom mappings falls back to the built-in database. If neither matches, Ferric sends the response without a `Content-Type` header.

The value is sent as `Content-Type` and written into `multipart/byteranges` part headers for multi-range requests. A value that cannot be sent as a header is a configuration error, and `ferric validate` reports it.

## Error pages

| Directive                 | Arguments                          | Description                                        | Default           |
| ------------------------- | ---------------------------------- | -------------------------------------------------- | ----------------- |
| `error_page`              | `<status-code: integer>... <file-path: string>` | Map status codes to an error page file. | built-in pages    |
| `error_page_placeholders` | `[bool]`                           | Replace trace placeholders in the error page file. | `false`           |

```ferric
example.com {
    root /srv/www/example
    error_page 404 /srv/www/custom/404.html
    error_page 500 502 503 504 /srv/www/custom/50x.html
    error_page_placeholders
}
```

The last `error_page` argument is always the file path. All arguments before it are status codes, so one directive can map several codes to one page. If a status code is in several `error_page` directives, the last one counts. Ferric uses an earlier one if it cannot read the file.

The path is absolute, or relative to the current working directory. It is not relative to the webroot. It can have environment variables and the variables that `map` and `set_var` set. Built-in variables such as `{{request.host}}` have no value here and are a configuration error. If the file does not exist, Ferric skips the directive and uses the built-in page.

A status code is a number from 100 to 599. An `error_page` without a status code or without a path is a configuration error. If Ferric cannot read the file, the log has an error with the reason, and the `error_page` before it for the same status code or the built-in page answers.

Ferric uses `error_page` only when it generates an error response and no custom response exists.

With `error_page_placeholders`, Ferric replaces `{{trace.id}}` and `{{trace.spanid}}` with the trace ID and span ID of the request. Substitution works in a page of any encoding that contains ASCII. It reads the file into memory and disables the zerocopy/sendfile optimization while active.

## Symlink handling

`disable_symlinks [bool | "if_not_owner"]` controls symbolic links during path resolution.

| Value          | Behavior                                                                                     |
| -------------- | -------------------------------------------------------------------------------------------- |
| `false`        | Allow all symlinks.                                                                          |
| `true`         | Reject symlinks with `403 Forbidden`. This is the default.                                   |
| `if_not_owner` | Allow a symlink when the same user owns the link and the target. Non-Unix treats it as `true`. |

```ferric
example.com {
    root /srv/www/example
    disable_symlinks
}

# Allow symlinks only in a specific virtual host
uploads.example.com {
    root /srv/uploads
    disable_symlinks if_not_owner
}

# Allow all symlinks
legacy.example.com {
    root /srv/www/legacy
    disable_symlinks false
}
```

Ferric detects symlinks at each path component during traversal, not only at the final target. Detection uses `symlink_metadata()`, which does not follow the link and does no I/O on the target. `if_not_owner` is Unix-specific and requires the symlink and target to have the same owner UID.

> [!warning]
> Symlink-based attacks can bypass directory boundaries. Keep `disable_symlinks true` when `root` contains untrusted symlinks, and in shared hosting environments.

> [!important]
> `disable_symlinks true` is the default. A request path that crosses a symlink gets `403 Forbidden`, and the error page does not name the link. If static files return 403 after you add symlinks, check every path component with `ls -la`. Then set `disable_symlinks false` for trusted content, or `disable_symlinks if_not_owner` when the link and target share an owner.

## Compression

Static file compression uses `compressed`, which is enabled by default for files larger than 256 bytes with a compressible extension. `precompressed` serves `.zst`, `.br`, `.gz`, and `.deflate` sidecar files. `precompressed_dictionaries` serves RFC 9842 `dcz` and `dcb` deltas over HTTPS. See [HTTP compression](/docs/configuration/content/compression) for the algorithm order, ETag suffixes, and `Vary` behavior.

## Request methods

Static files and directory listings answer `GET`, `HEAD`, `POST` and `OPTIONS`. Other methods from the IANA method registry, and `PURGE`, get `405 Method Not Allowed` with an `Allow` header. A method that Ferric does not know gets `501 Not Implemented`.

## File handle reuse

Ferric reuses file handles and I/O errors for static responses for at most 200 milliseconds after the first request. This reduces file I/O overhead.

## Observability

### Metrics

| Metric                   | Type    | Attributes                                                                                                | Description                                                                   |
| ------------------------ | ------- | --------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `ferric.static.responses` | Counter | `http.response.status_code`, `ferric.static.outcome`                                                      | Static responses across normal, conditional, range, and error paths.          |

### Logs

If Ferric cannot build a response, for example because of an invalid header value, the client gets `500 Internal Server Error`. The application log then has an error with the path of the file and the reason. A pre-compressed file that exists but cannot be opened, for example because of its permissions or a refused symbolic link, gives a warning, and Ferric serves another variant.

### Access log fields

| Field                                     | Type   | Description                                                                    |
| ----------------------------------------- | ------ | ------------------------------------------------------------------------------ |
| `ferric.static.file_path`                 | string | Absolute file path served.                                                     |
| `ferric.static.file_path_precompressed`   | string | Precompressed file path, when applicable.                                      |
| `ferric.static.dictionary_hash`           | string | `Available-Dictionary` hash in hex, when the request offered a valid one.       |
| `ferric.static.dictionary_encoding`       | string | `dcz` or `dcb`, when Ferric served a dictionary delta.                          |
| `ferric.static.dictionary_skip`           | string | Why a request with `Available-Dictionary` got no delta. See below.             |
| `ferric.static.dir_path`                  | string | Directory path when Ferric serves a listing.                                   |
| `ferric.file_resolve.request_path`        | string | Decoded request path. Error paths only.                                        |
| `ferric.file_resolve.root_path`           | string | Configured document root. Error paths only.                                    |
| `ferric.file_resolve.outcome`             | string | Resolution outcome: `forbidden`, `bad_request`, or `error`. Error paths only.  |
| `ferric.file_resolve.last_candidate_path` | string | Last filesystem path attempted before failure. Error paths only.               |

### Trace spans

The file resolution span, `ferric.pipeline.file_resolve`, records resolution before any file-serving stage runs.

| Attribute                                 | Type   | Description                                                      |
| ----------------------------------------- | ------ | ---------------------------------------------------------------- |
| `ferric.file_resolve.request_path`        | string | Decoded request URI path.                                        |
| `ferric.file_resolve.root_path`           | string | Configured document root.                                        |
| `ferric.file_resolve.outcome`             | string | `resolved`, `not_found`, `forbidden`, `bad_request`, or `error`.  |
| `ferric.file_resolve.resolved_path`       | string | Resolved filesystem path. Success only.                          |
| `ferric.file_resolve.last_candidate_path` | string | Last path attempted before failure. Error only.                  |

The static file stage sets these attributes on its `ferric.stage.static_file` span.

| Attribute                               | Type   | Description                                                |
| --------------------------------------- | ------ | ---------------------------------------------------------- |
| `http.response.status_code`             | int    | Status code of the file response.                          |
| `ferric.static.file_path`               | string | Absolute static file path.                                 |
| `ferric.static.file_path_precompressed` | string | Precompressed file path, when applicable.                  |
| `ferric.static.precompressed`           | bool   | Whether Ferric served a precompressed variant.             |
| `ferric.static.dictionary_hash`         | string | Offered dictionary hash in hex.                            |
| `ferric.static.dictionary_encoding`     | string | `dcz` or `dcb`, when Ferric served a dictionary delta.     |
| `ferric.static.dictionary_skip`         | string | Why a request with `Available-Dictionary` got no delta.    |

`ferric.static.dictionary_skip` takes one of these values:

| Value                   | Meaning                                                                         |
| ----------------------- | ------------------------------------------------------------------------------- |
| `insecure`              | The request did not arrive over HTTPS.                                          |
| `malformed`             | `Available-Dictionary` is repeated or is not a SHA-256 hash.                    |
| `cross_origin`          | The RFC 9842 section 9.3.3 fetch metadata check refused the request.            |
| `encoding_not_accepted` | `Accept-Encoding` does not list `dcz` or `dcb` with a weight above 0.           |
| `no_sidecar`            | No delta exists for the offered hash.                                           |
| `sidecar_not_a_file` | Something other than a file has the delta's name. |
| `unreadable_sidecar` | The delta exists but could not be opened or read, for example because of its permissions or a refused symbolic link. |
| `stale_sidecar`         | The delta is older than the file.                                               |
| `unknown_modification_time` | The file's or the delta's modification time could not be read, so Ferric cannot tell whether the delta is stale. |
| `asset_name_not_utf8` | The file name is not valid UTF-8, so Ferric cannot build the delta's name. |
| `header_mismatch`       | The delta's header does not name the offered hash.                              |

The directory listing stage sets these attributes on its `ferric.stage.directory_listing` span.

| Attribute                   | Type   | Description                           |
| --------------------------- | ------ | ------------------------------------- |
| `http.response.status_code` | int    | Status code of the response.          |
| `ferric.static.dir_path`    | string | Directory path that Ferric lists.     |

## Best practices

`ferric doctor` reports this check for directives on this page.

- `directory_listing` enabled: auto-generated directory indexes expose the file structure. Enable listings only for intentionally public directories.
