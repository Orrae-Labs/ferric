---
title: "Configuration: HTTP response body replacement"
description: "Replace strings in HTTP response bodies before the response reaches the client."
---

`replace` rewrites strings in HTTP response bodies. Ferric applies replacements to content from static files, a proxy or the cache. Clients receive the modified body. The cache stores the original one.

## `replace`

`replace <search: string> <replacement: string>` replaces every occurrence of `search` with `replacement`. You can use several `replace` directives. Ferric applies those of outer blocks first and those of inner blocks, such as `location`, last, each in the order of the configuration. Each one sees the output of the previous ones. An empty search string is a configuration error. Default: none.

```ferric
example.com {
    # Replace all occurrences
    replace "old-company-name" "new-company-name"

    # Replace only the first occurrence
    replace http://old-domain.com https://new-domain.com {
        once
    }
}
```

The `once` block option replaces only the first match. Default: `false`.

| Option | Arguments | Description                                      | Default |
| ------ | --------- | ------------------------------------------------ | ------- |
| `once` | `<bool>`  | Replace only the first occurrence of the string. | `false` |

Replacement works on the body as it streams. A match that spans two body chunks is still found, and the body bytes and any trailers reach the client in their original order.

A chained pair such as `replace "foo" "bar"` followed by `replace "bar" "baz"` turns `foo and foo` into `baz and baz`. The second rule also changes the output of the first.

## `replace_filter_types`

`replace_filter_types <mime-type: string>...` limits replacement to the listed response MIME types. A value can be a specific type such as `text/html`, or `*` to process every response. Upper and lower case do not matter. Patterns such as `text/*` and parameters such as `;charset=utf-8` are configuration errors. Default: `replace_filter_types "text/html"`.

```ferric
example.com {
    replace_filter_types "text/html" "text/css" "application/javascript"

    replace "old" "new"
}
```

With no `replace_filter_types`, Ferric modifies only `text/html` responses. To process every type, use `*`:

```ferric
example.com {
    replace_filter_types "*"

    replace "footer-old" "footer-new"
}
```

If replacements do not appear, check that the backend does not send compressed responses. For JSON, add `application/json` to `replace_filter_types`.

## `replace_last_modified`

`replace_last_modified <preserve: bool>` controls the `Last-Modified` header on responses that Ferric modifies. When `false`, Ferric removes the header from modified responses. Default: `replace_last_modified false`.

```ferric
example.com {
    replace_last_modified

    replace "old" "new"
}
```

A bare `replace_last_modified` sets it to `true` and keeps the header.

## ETags and digests

A strong `ETag` promises identical bytes, so Ferric makes the `ETag` of a replaced response weak: `"v1"` becomes `W/"v1"`. A `304 Not Modified` gets the same weak `ETag`. Ferric removes `Content-Digest` and `Repr-Digest`, because they describe the original content.

The `ETag` does not change when you change the `replace` rules. Clients that already have a page can keep the earlier version until its content changes.

## Range requests

Where `replace` applies, Ferric does not serve ranges. It removes `Range` and `If-Range` from the request and `Accept-Ranges` from the response, so the client gets the whole replaced content. A range counts the bytes of the original content, and a range that cuts through a search string would return parts of the original text.

This covers every response in the scope of `replace`, also those that `replace_filter_types` leaves unchanged, because Ferric knows the type only after the range is served. To keep ranges for large files such as videos, set `replace` in a `location` that does not contain them.

If a backend sends `206 Partial Content` although no range was requested, Ferric answers `502 Bad Gateway`.

## HTTP compression interaction

Replacement needs uncompressed data. Where `replace` applies, no `Accept-Encoding` of a client can get it content that is compressed before the replacement:

- Ferric serves static files without `compressed`, pre-compressed sidecar files and dictionary deltas.
- A proxied, FastCGI, SCGI or CGI backend gets `Accept-Encoding: identity` instead of the client's value, and no `Available-Dictionary` or `A-IM` header.
- The cache keeps one uncompressed response for all clients, also when the backend sends `Vary: Accept-Encoding`.

This covers every response in the scope of `replace`, also those that `replace_filter_types` leaves unchanged. Clients therefore get these responses uncompressed, unless you compress them after the replacement:

```ferric
example.com {
    replace "old" "new"

    # Compresses the replaced content
    dynamic_compressed
}
```

`dynamic_compressed` uses the `Accept-Encoding` and `Available-Dictionary` that the client sent, and works for static files, backends and cached responses.

If a backend compresses a response although Ferric asked for `identity`, Ferric passes it on without replacement. It logs a warning, at most once a minute for each port, and increments `ferric.replace.skipped_compressed`. The same applies to a compressed response that was in the cache before you added `replace`. Turn off compression in the backend, or purge the cache.

A sidecar file such as `page.html.gz` in the document root has a URL of its own, and `replace` does not change what it contains. If `replace` has to hide text, remove such files.

## Pipeline position

Ferric replaces strings after it gets the response from static files, the proxy or the HTTP cache, and before dynamic compression. The cache stores the original body, and Ferric replaces the strings each time it serves the response. Changed `replace` rules therefore also apply to responses that are already in the cache.

## Observability

### Metrics

| Metric                                | Type    | Attributes | Description                                                          |
| ------------------------------------- | ------- | ---------- | -------------------------------------------------------------------- |
| `ferric.replace.replacements_applied` | Counter | none       | Responses modified by replacement rules.                            |
| `ferric.replace.skipped_compressed`   | Counter | none       | Responses skipped because of a `Content-Encoding` header.           |
| `ferric.replace.skipped_mime`         | Counter | none       | Responses skipped because the MIME type did not match.              |
| `ferric.replace.refused_partial`      | Counter | none       | `206` responses refused because no range was requested.             |

### Trace spans

The replacement stage sets these attributes on its `ferric.stage.http_replace` span.

| Attribute                    | Type   | Description                                                                                                  |
| ---------------------------- | ------ | ------------------------------------------------------------------------------------------------------------ |
| `ferric.replace.applied`     | bool   | Whether Ferric applied the replacement.                                                                      |
| `ferric.replace.skip_reason` | string | Why Ferric skipped the replacement, `compressed`, `mime_type` or `partial_content`. |
