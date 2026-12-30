---
title: "Configuration formatting"
description: "Using ferric-fmt to format, check, and style Ferric configuration files."
---

`ferric-fmt` formats Ferric configuration files. Indentation, quote style, blank lines, and directive order are configurable.

> [!tip]
> The idiomatic Ferric 3 style uses bare strings without quotes when possible, 4-space indentation, and bare boolean flags. `ferric-fmt` defaults to this style and also preserves raw string literals for regex patterns.

## What it does

`ferric-fmt` parses a configuration file and rewrites it with consistent formatting. It handles:

- Indentation: configurable width and style (spaces or tabs).
- Quote style: bare when possible, or always double-quoted.
- Blank lines: normalization with a configurable maximum.
- Trailing newline: optional.
- Directive sorting: optional alphabetical order within blocks.
- Comments: inline and trailing comments are preserved. A comment behind a `{` stays there. One between hosts or inside a `match` block moves before the block.
- Quoting: bare strings when possible, double-quoted when necessary. Text in a `match` block is always in quotes, because a name without them can be a variable. A top-level directive with a block keeps the quotes of its values, because `log access { ... }` is a block for the host `access`.
- Raw strings: `r"..."` syntax is preserved for strings that were originally raw.
- Line continuations: a `\` at the end of a line in a directive stays at the same position, with the comment behind it. The next line is indented one level deeper than the directive.

Use the formatter to keep style consistent across configuration files.

> [!tip]
> The formatter is idempotent. Running it again on its own output produces identical output.

Before it writes anything, `ferric-fmt` reads its output back and compares it with the input. If they mean different things, it exits with code 1 and an error, and leaves the file as it is.

## Installation

All Ferric distributions include `ferric-fmt` alongside the main server binary. See [Getting started](/docs/getting-started) for installation options.

## Usage

### Format a file to stdout

```bash
ferric-fmt ferric.conf
```

### Format a file in place

```bash
ferric-fmt -i ferric.conf
```

### Write to a specific file

```bash
ferric-fmt -o formatted.conf ferric.conf
```

### Read from stdin

```bash
cat ferric.conf | ferric-fmt
```

### Check if a file is already formatted

```bash
ferric-fmt --check ferric.conf
```

Exits with code 0 if the file is already formatted, and 1 if not. This suits CI:

```bash
ferric-fmt --check ferric.conf && echo "Formatted" || echo "Needs formatting"
```

## Options

| Option                   | Default  | Description                                            |
| ------------------------ | -------- | ------------------------------------------------------ |
| `--indent-width <n>`     | `4`      | Number of spaces per indentation level                 |
| `--indent-style <style>` | `spaces` | Indentation style: `spaces` or `tabs`                  |
| `--quote-style <style>`  | `auto`   | Quote style: `auto` or `always-double`                 |
| `--no-normalize-quotes`  | none     | Preserve original quoting style instead of normalizing |
| `--max-blank-lines <n>`  | `2`      | Maximum number of consecutive blank lines to preserve  |
| `--no-trailing-newline`  | none     | Do not add a trailing newline at the end of the file   |
| `--sort-directives`      | none     | Sort directives alphabetically within blocks           |
| `--check`                | none     | Check if input is already formatted (exit 1 if not). Not with `-i` or `-o` |
| `-i, --in-place`         | none     | Edit file in place. Needs a file, not with `-o`        |
| `-o, --output <file>`    | none     | Write output to file instead of stdout                 |

## Indentation

### Spaces (default)

```bash
ferric-fmt --indent-style spaces --indent-width 4 ferric.conf
```

```ferric
example.com {
    root /var/www/html
    tls {
        provider manual
        cert /etc/ssl/cert.pem
        key /etc/ssl/key.pem
    }
}
```

### Tabs

```bash
ferric-fmt --indent-style tabs ferric.conf
```

The output indents each level with one tab character instead of spaces.

## Quote style

### Auto (default)

Bare strings where possible, double-quoted where necessary. This produces idiomatic Ferric 3 style:

```bash
ferric-fmt --quote-style auto ferric.conf
```

```ferric
example.com {
    root /var/www/html
    tls {
        provider manual
        cert /etc/ssl/cert.pem
        key /etc/ssl/key.pem
    }
}
```

`auto` keeps double quotes when a value cannot be a bare string. A value with spaces is one example:

```ferric
example.com {
    header X-Example "value with spaces"
}
```

### Always double-quoted

```bash
ferric-fmt --quote-style always-double ferric.conf
```

```ferric
example.com {
    root "/var/www/html"
    tls {
        provider "manual"
        cert "/etc/ssl/cert.pem"
        key "/etc/ssl/key.pem"
    }
}
```

## Preserving original quoting

By default, `ferric-fmt` normalizes quoting to the configured quote style. `--no-normalize-quotes` keeps the quotes as they are, so it cannot be combined with `--quote-style`:

```bash
ferric-fmt --no-normalize-quotes ferric.conf
```

Use it when you want consistent indentation but no change to quoting.

## Trailing newline

`ferric-fmt` adds a trailing newline by default. To omit it:

```bash
ferric-fmt --no-trailing-newline ferric.conf
```

## Sorting directives

By default, directives keep their order from the source. `--sort-directives` sorts the ones in blocks alphabetically:

```bash
ferric-fmt --sort-directives ferric.conf
```

```ferric
example.com {
    compressed false
    directory_listing false
    root /var/www/html

    tls {
        cert /etc/ssl/cert.pem
        key /etc/ssl/key.pem
        provider manual
    }
}
```

Repeated directives keep their order, because the last one counts for many of them. For the same reason, nothing moves across a `use` or `include`: the directives before it and those after it are sorted on their own. A comment behind the `{` of a block stays there. A comment on its own line moves with the directive below it, and one at the end of a block stays there. Top-level statements are not sorted.

## Blank lines

`ferric-fmt` keeps blank lines between directives up to the configured maximum (default: 2):

```bash
ferric-fmt --max-blank-lines 1 ferric.conf
```

Runs of blank lines longer than the limit collapse to the limit.

## Raw strings

The formatter keeps raw string syntax (`r"..."`) for strings that were raw in the input. A raw string is written without escape processing, which suits regex patterns:

```ferric
match api_request {
    request.uri.path ~ r"^/api/v1(?:/|$)"
}
```

The formatter leaves the `r"..."` syntax intact. It does not convert quoted strings (`"..."`) to raw strings.

> [!note]
> Raw strings do not support interpolation. The formatter does not convert interpolated strings to raw strings.

## Line continuations

The formatter keeps the line continuations (`\` at end of line) of directives that were in the input. It joins the lines of a host list, a condition or a `snippet` name, and moves the comments behind their continuations before the block. This helps with long directives:

```ferric
example.com {
    index index.html \
        index.htm
}
```

The continuation stays at the same position. A continuation with a trailing comment is preserved too:

```ferric
example.com {
    index index.html \ # first choice
        index.htm
}
```

> [!note]
> Line continuations are only preserved when the formatter reads from a file or stdin. When formatting a pre-parsed AST directly (programmatic API), continuations are not available and the output uses single-line values.

## See also

- [Configuration validation](/docs/configuration/fundamentals/validation)
- [Syntax and file structure](/docs/configuration/fundamentals/syntax)
- [Configuration doctor](/docs/configuration/fundamentals/doctor)
