---
title: Static file serving
description: "Serve a static site with root, compression, directory listings, SPA fallback, cache headers, and precompressed assets."
---

Set `root` to the directory that contains the site:

```ferric
example.com {
    root /var/www/html
}
```

Ferric serves files from that directory. A path that does not match a file returns `404 Not Found`.

> [!tip]
> If a file exists but Ferric returns `404 Not Found`, check the `root` path and the read permissions of the user that runs Ferric.

## Compression

Ferric compresses static files on the fly by default. It compresses files larger than 256 bytes with a compressible extension. To disable compression:

```ferric
example.com {
    root /var/www/html
    compressed false
}
```

## Directory listings

Directory listings are off by default. To enable them:

```ferric
example.com {
    root /var/www/html
    directory_listing
}
```

## Single-page applications

A single-page application needs a fallback rewrite. Without it, client-side routes such as `/dashboard/settings` return `404 Not Found`.

```ferric
example.com {
    root /var/www/html
    rewrite r"^/.*" "/" {
        last
        directory false
        file false
    }
}
```

The `file false` and `directory false` guards keep real files and directories on the normal file path. Only unmatched paths fall back to `/`.

## Cache headers

`etag` adds an ETag validator to file responses. `file_cache_control` sets the `Cache-Control` header:

```ferric
example.com {
    root /var/www/html
    etag
    file_cache_control "public, max-age=3600"
}
```

> [!tip]
> If clients keep stale content after you deploy, lower the `max-age` value or add a content hash to the file names.

## Precompressed files

Precompressed serving uses sidecar files next to the original file. For example, `app.js.br` serves the Brotli variant of `app.js`.

```ferric
example.com {
    root /var/www/html
    precompressed
}
```

Ferric checks for these sidecar extensions:

| Encoding  | Extension |
| --------- | --------- |
| gzip      | `.gz`     |
| Brotli    | `.br`     |
| Deflate   | `.deflate` |
| Zstandard | `.zst`    |

> [!tip]
> If Ferric does not serve a precompressed variant, check that the sidecar file exists next to the source file. Regenerate the sidecars after you change the source assets.

> [!important]
> A `.deflate` file must hold data in the zlib format. Ferric sends it as it is, and `ferric-precompress` from Ferric 3.0.0-rc.11 and earlier wrote raw DEFLATE data, which browsers may not be able to read. Regenerate these files.

`ferric-precompress` writes all four sidecars for every compressible file under a directory:

```sh
ferric-precompress /var/www/html
```

### Dictionary deltas (RFC 9842)

With `--dictionaries`, `ferric-precompress` also writes [RFC 9842](https://www.rfc-editor.org/rfc/rfc9842) deltas for versioned assets. A versioned asset has a content hash in its name, such as `app.3f9a1c2b.js` or `index-BqR4n2Jd.js`. For each earlier version of the same asset, the tool writes a `dcz` (Zstandard) and a `dcb` (Brotli) delta against it:

```text
app.3f9a1c2b.js.<SHA-256 of app.0c1d2e3f.js in hex>.dcz
app.3f9a1c2b.js.<SHA-256 of app.0c1d2e3f.js in hex>.dcb
```

A browser that kept `app.0c1d2e3f.js` as a dictionary can then download the delta instead of the whole new file. `ferric-precompress` keeps a delta only if it is smaller than the plain `.zst` or `.br` file.

```sh
ferric-precompress --dictionaries /var/www/html
```

The tool looks for earlier versions in the same directory. If each deploy replaces the directory, keep a copy of the previous build and pass it with `--previous`. That option implies `--dictionaries`:

```sh
ferric-precompress --previous /var/www/html.previous /var/www/html
```

| Option                   | Description                                                                                                   | Default |
| ------------------------ | ------------------------------------------------------------------------------------------------------------- | ------- |
| `--dictionaries`         | Build `dcz` and `dcb` deltas of versioned assets against their earlier versions.                              | off     |
| `--previous <dir>`       | Also look for earlier versions at the same relative path in `<dir>`, which must exist. Implies `--dictionaries`. | none    |
| `--max-dictionaries <n>` | Build deltas against at most `<n>` earlier versions, newest first.                                            | `3`     |
| `--check`                | Write nothing. Report deltas that are stale or have a wrong header, and note versioned assets without deltas. | off     |

Next to the asset, an earlier version counts only if its modification time is not later than the asset's. Every version in the `--previous` directory counts, because restoring a build from a cache can give it a later time. The tool skips a delta that is not smaller than the plain `.zst` or `.br` sidecar.

To serve the deltas, enable `precompressed_dictionaries`. Browsers use deltas only over HTTPS:

```ferric
example.com {
    root /var/www/html
    precompressed
    precompressed_dictionaries
}
```

Ferric also marks each versioned file as a dictionary for its later versions with a `Use-As-Dictionary` header. See [HTTP compression](/docs/configuration/content/compression#dictionary-deltas-rfc-9842) for the conditions and headers.

> [!tip]
> Run `ferric-precompress --check` in CI after `ferric-precompress` has run. It exits with status 1 if a delta is older than its asset or its header names another dictionary. An asset without deltas is only a note, because the tool skips deltas that would not save space.

> [!info]
> For all static file options, see [Configuration: static files](/docs/configuration/content/static-files). For rewrite syntax, see [URL rewriting](/docs/use-cases/traffic/url-rewriting).
