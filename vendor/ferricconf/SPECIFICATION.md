# `ferric.conf` file format specification (v1.3)

## 1. Overview

The `ferric.conf` format is a domain-specific configuration language designed for custom web server configurations. It supports directives, host-based blocks, match conditions, and reusable snippets.

This specification defines the formal syntax of the format based on its EBNF grammar and the reference Rust implementation.

## 2. Lexical structure

### 2.1 Character set

The configuration file is encoded in UTF-8 and contains:
- **Alphabetic characters** - `A-Z`, `a-z`, and the other letters of Unicode, except in host names
- **Numeric digits** - `0-9`
- **Special symbols** - `{ } [ ] : . * , - = ! ~ / + _ " \ # % & ? @ ;`

### 2.2 Whitespace and comments

- **Whitespace** (spaces, tabs, newlines) is discarded by the lexer except where syntactically significant.
- **Lines** end with a line feed, a carriage return, or both in this order. Each of the three is one line end, also for the line numbers of errors.
- **Comments** begin with `#` and extend to the end of the line.
- **Line continuation** — a backslash (`\`) at the end of a line (optionally followed by a comment) causes the newline to be treated as whitespace, joining the current line with the next. This is useful for splitting long directives across multiple lines.

### 2.3 Tokens

| Token Type | Description | Examples |
|------------|-------------|----------|
| `Identifier` | Alphanumeric sequence starting with a letter | `server_name`, `max_connections` |
| `Number` | Integer or decimal value (sign absorbed from `-`/`+` before digit) | `80`, `443`, `1.5`, `-10` |
| `StringQuoted` | Double-quoted string (supports escapes) | `"example.com"`, `"path/to/file"` |
| `StringRaw` | Raw double-quoted string (no escape processing, for regex) | `r"^/api/v1$"`, `r"\n"` |
| `StringBare` | Unquoted string of non-whitespace, non-structural characters | `localhost`, `index.html`, `*` |
| `Boolean` | Literal values `true` or `false` | `true`, `false` |
| `Interpolation` | Variable interpolation syntax | `${variable}`, `{{path.to.value}}` |
| `Semicolon` | Optional statement delimiter | `;` |

## 3. Syntax grammar

### 3.1 Top-level structure

```ebnf
config          ::= ( ';' | statement )* EOF

statement       ::= directive
                  | host-block
                  | match-block
                  | global-block
                  | snippet-block
```

A configuration file consists of zero or more statements at the top level. Semicolons (`;`) may appear between statements as optional delimiters.

## 4. Statement types

### 4.1 Directives

Directives define configuration parameters with optional values and blocks:

```ebnf
directive       ::= identifier value* block?
value           ::= string | number | boolean | interpolation
block           ::= '{' statement* '}'
interpolation   ::= '{{' identifier-path '}}'
identifier-path ::= identifier ( '.' path-char+ )*
path-char       ::= bare-char - '.'
```

**Examples:**
```ferric
server_name example.com
max_connections 1000
enabled true
cert "{{env.TLS_CERT}}"

# Line continuation — the backslash joins lines
proxy http://localhost:3000 \
    http://localhost:3001
```

### 4.2 Host blocks

Host blocks apply configuration rules to specific hosts:

```ebnf
host-block      ::= host-pattern ( ',' host-pattern )* block
host-pattern    ::= protocol? host ( ':' port )?
protocol        ::= identifier | bare-string
host            ::= ( '*' | hostname | ipv4 ) '.'? | '[' ipv6 ']'
hostname        ::= ( '*' '.' )? host-label ( '.' host-label )*
host-label      ::= ( ALPHA | DIGIT | '_' | '-' )+
ipv4            ::= dec-octet '.' dec-octet '.' dec-octet '.' dec-octet
dec-octet       ::= DIGIT+  /* 0 to 255 without leading zeros */
ipv6            ::= ipv6-hex ( ':' ipv6-hex )*
ipv6-hex         ::= ( DIGIT | [A-Fa-f] )*
port            ::= DIGIT+
```

**Examples:**
```ferric
example.com {
    root /var/www/example
}

*.example.com:80, example.org:443 {
    tls {
        provider "acme"
        challenge http-01
    }
}

http api.example.com {
    proxy http://localhost:3000
}

[2001:db8::1]:8080 {
    root /ipv6-only
}
```

**Notes:**
- Host blocks are only allowed at the top level.
- `*` alone matches any host. As the first label, as in `*.example.com`, it matches every name below the rest. Anywhere else, as in `www.*.com` or `www*.example.com`, it is an error.
- A host name is ASCII, because clients send other names in their `xn--` form. A name such as `münchen.example` is an error; write `xn--mnchen-3ya.example`.
- Each label has at least one character, so two dots in a row are an error. One dot at the end of a host name, as in `example.com.`, is ignored.
- IPv6 addresses must be enclosed in square brackets. Nothing else can be in them.
- Commas between host patterns are not tokens. The token after one is marked, because a comma ends a host pattern: `a, b` are two hosts, and `a b` is the host `b` with the protocol `a`. In `a b c`, `c` is another host.
- Without a comma, the end of a line ends the statement. A directive without a block, such as `include /etc/ferric/a.conf`, can stand on the line before a host block.
- An `include` or `use` with a value ends at the end of its line. A `{` on the next line starts a global block, and one on the same line is an error.
- The `{` of any other directive is on the line where the directive ends. A `{` on a later line is an error, unless a semicolon or a comment ends the directive.
- A directive with only a name before a host block is an error, also with comments between them, because it could be a host whose comma is missing. A semicolon after the name makes it a directive. A comma after the name of a directive is an error too.
- A line can't start with a comma. In a list on several lines, each line but the last ends with one.
- A comment may stand after a comma of the list. It becomes a comment before the host block.

### 4.3 Global blocks

Global blocks apply configuration globally:

```ebnf
global-block    ::= block
```

**Example:**
```ferric
{
    runtime {
        io_uring true
    }

    tcp {
        listen "::"
    }

    default_http_port 8080
    default_https_port 8443
}
```

**Notes:**
- Global blocks are only allowed at the top level.
- They contain statements that apply to all hosts unless overridden.

### 4.4 Snippet blocks

Snippet blocks define reusable configuration fragments:

```ebnf
snippet-block   ::= 'snippet' identifier block
```

**Example:**
```ferric
snippet tls_acme {
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }
}
```

Snippets can be referenced elsewhere in the configuration (implementation-dependent).

### 4.5 Match blocks

Match blocks define conditional logic based on request attributes:

```ebnf
match-block     ::= 'match' identifier matcher-block
matcher-block   ::= '{' matcher-expression* '}'
matcher-expression
                ::= operand operator operand
operator        ::= '==' | '!=' | '~' | '!~' | 'in'
operand         ::= identifier-path | string | number
```

**Examples:**
```ferric
match curl_client {
    request.header.user_agent ~ "curl"
}

match api_request {
    request.uri.path ~ "/api"
    request.method in "GET,POST"
}

match english_language {
    "en" in request.header.accept_language
}
```

A quoted or raw string that is a dotted name in double braces as a whole, such as `"{{request.host}}"`, is the variable with this name. Any other string is text, also with braces in it, such as `"^a{{2}}$"` or `"\{{request.host}}"`.

**Operators:**
| Operator | Meaning | Example |
|----------|---------|---------|
| `==` | String equality | `request.method == "GET"` |
| `!=` | String inequality | `request.scheme != "https"` |
| `~` | Regex match | `request.header.user-agent ~ "Chrome.*"` |
| `!~` | Negated regex | `request.header.host !~ "^test\\."` |
| `in` | Membership / language match | `request.method in "GET,POST"` |

## 5. Data types

### 5.1 Strings

Strings can be specified as:
- **Quoted strings** - enclosed in double quotes, support escape sequences (`\n`, `\r`, `\t`, `\\`, `\"`, `\{`). Invalid escape sequences (e.g., `\z`, `\$`) are a parse error.
- **Raw strings** - prefixed with `r`, enclosed in double quotes. No escape processing — all characters are literal. Useful for regex patterns (e.g., `r"^/api/v1(?:/|$)"`).
- **Bare strings** - unquoted sequences of any characters except whitespace, `{`, `}`, `"`, `#`, `,`, and `;`. Including characters like `.`, `:`, `*`, `/`, `[`, and `]` directly. Note that `[`/`]` brackets are structural at line start for IPv6 host patterns, but part of bare strings in directive arguments.

**Escape sequences (quoted strings only):**
| Escape | Character |
|--------|-----------|
| `\n` | newline |
| `\r` | carriage return |
| `\t` | tab |
| `\\` | backslash |
| `\"` | double quote |
| `\{` | opening brace that is not a part of `{{` |

`\{` is for text with braces that is not a variable: `"\{{name}} is \"text\""`. A single brace needs no escape.

Other escape sequences (e.g., `\z`, `\$`, `\x41`) are **invalid** and produce a parse error. Use a raw string (`r"..."`) if you need literal backslashes.

### 5.2 Numbers

Numbers support integers and decimals:
```ebnf
number ::= ( '-' | '+' )? DIGIT+ ( '.' DIGIT+ )?
```

An integer has 64 bits with a sign. A decimal is rounded to the nearest 64-bit floating point number. A number that doesn't fit is an error.

**Examples:** `80`, `443`, `1.5`, `-10`

### 5.3 Booleans

Boolean literals are case-sensitive:
- `true` — enabled/positive value
- `false` — disabled/negative value

## 6. Interpolation

Interpolation allows referencing variables, environment variables, or configuration values:

```ebnf
interpolation ::= '{{' identifier-path '}}'
identifier-path ::= identifier ( '.' path-char+ )*
```

**Examples:**
```ferric
cert "{{env.TLS_CERT}}"
key "{{env.TLS_KEY}}"
header +X-Client-IP "{{remote_address}}"
timeout {{config.defaults.timeout}}
```

Common interpolation variables:

| Variable | Description |
|----------|-------------|
| `{{env.NAME}}` | Environment variable `NAME` |
| `{{remote_address}}` | Client IP address |
| `{{local_address}}` | Server listening address |
| `{{hostname}}` | Matched hostname |
| `{{scheme}}` | Request scheme (`http` or `https`) |

Unresolved variables are left as `{{name}}` in the output.

The rules for names are the same with and without quotes: `{{}}`, an empty segment, as in `"{{env..NAME}}"`, and a first segment that is not an identifier, as in `{{*}}` or `{{1}}`, are errors. In a quoted string, the segments after the first one can also have characters that end text without quotes, such as `}` or whitespace. Whitespace around the name doesn't count.

## 7. Syntax examples

### Complete configuration example

```ferric
# Global defaults
{
    runtime {
        io_uring true
    }

    tcp {
        listen "::"
    }

    default_http_port 80
    default_https_port 443

    admin {
        listen "127.0.0.1:8081"
        health true
        status true
    }
}

# Snippet definition
snippet tls_acme {
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }
}

# Host-specific configuration
example.com:443 {
    use tls_acme

    root /var/www/example
    index index.html index.htm
    directory_listing
    compressed

    log "access" {
        format "combined"
    }
}

# Wildcard with DNS-01 challenge
*.example.com {
    tls {
        provider "acme"
        challenge dns-01
        contact "admin@example.com"
        dns "cloudflare" {
            api_key "EXAMPLE_API_KEY"
        }
    }

    root /var/www/multi-tenant
}

# Reverse proxy with load balancing
api.example.com {
    proxy http://localhost:3000 http://localhost:3001 {
        lb_algorithm two_random
        keepalive true
        http2 true

        request_header +X-Real-IP "{{remote_address}}"
    }

    rate_limit {
        rate 100
        burst 50
        key remote_address
    }

    cors {
        origins "https://app.example.com"
        methods GET POST PUT DELETE
        headers "Content-Type" "Authorization"
        credentials true
    }
}

# Match-based routing
match api_request {
    request.uri.path ~ "/api"
    request.method in "GET,POST"
}

match curl_client {
    request.header.user_agent ~ "curl"
}

# Location and conditional blocks
example.com {
    root /var/www/example

    location /static {
        file_cache_control "public, max-age=31536000"
    }

    location /admin {
        if curl_client {
            status 403 {
                body "Forbidden"
            }
        }
    }
}
```

## 8. Error handling

### 8.1 Parse errors

The reference parser reports errors with:
- **Kind** - what is wrong; its text names tokens as they are written
- **Span** - line and column position where the error occurred

### 8.2 Validation rules

- IPv4 octets must be in range 0–255 and have no leading zeros, because other programs read `010` as an octal number (validated by parser)
- Host patterns require proper formatting. A port has only digits and is at most 65535, so `example.com:+80` is an error
- Match expressions require valid operands and operators

## 9. Implementation notes

### 9.1 Lexer behavior

- Bare strings are only allowed after certain token types (identifiers, numbers, quoted strings, raw strings, operators, `[`, `]` and `}}`) to avoid ambiguity.
- The lexer is case-sensitive for keywords (`match`, `snippet`) and boolean values.
- Characters `.`, `:`, `*`, `-`, `+`, `/`, `%`, `&`, `?`, `@` are absorbed into bare strings or numbers; they no longer have dedicated tokens.
- The `*` wildcard in host patterns produces a `StringBare("*")` token.
- Commas (`,`) between tokens are discarded by the lexer. The token after one is marked.
- Any other character that no token can start with is a lexer error, and so is a string without a closing quote. A byte order mark at the start of a file is skipped.
- IPv6 addresses use `[`/`]` as bracket tokens. `:8080` after `]` is a `StringBare` token.
- `[` and `]` are structural at line start (for IPv6 host patterns) but part of bare strings in directive arguments.
- Each token records the gap before it: none, whitespace on the same line, or a line end with a number of blank lines. This is used by the parser for adjacency validation.
- Invalid escape sequences in quoted strings (e.g., `\z`, `\$`) are a lexer error.
- Raw strings (`r"..."`) are tokenized as `StringRaw` tokens with the content between the quotes taken literally — no escape processing.
- A backslash (`\`) at the end of a line (optionally followed by a comment) is treated as whitespace — the newline is discarded and the next line is joined. This does NOT count as a newline for bare-string parsing purposes.

### 9.2 Parser behavior

- Blocks can be nested up to 100 levels deep. Deeper nesting is an error.
- Host patterns can be comma-separated in host blocks.
- `;` is an optional delimiter that can appear between statements (at top level or inside blocks). It ends a directive without a block, so in `a; b { }`, `b` is a host.
- Interpolation syntax uses double braces `{{ }}`. In a quoted string, a brace written as `\{` doesn't start an interpolation. Raw strings (`r"..."`) do **not** support interpolation — `{{...}}` inside a raw string is literal text. The operands of a match expression have their own rule (section 4.5).
- Match expressions are evaluated sequentially within a match block. Text without quotes must be on the line of its operator. Comments between them become comments before the block.
- A single label becomes the protocol if whitespace and another host follow it. Text without whitespace is one host, so `1and1.example` is a host name. A label has ASCII letters, digits, `-` and `_`. The first one can be `*` instead.
- Dotted paths in identifiers and interpolation split on `.` to produce path segments. An empty segment, as in `request..path` or `request.`, is an error.
- Number literals that include a `.` are split into a `Number` token and a `StringBare` continuation (e.g., `3.14` → `Number("3")` + `StringBare(".14")`).
- A `Number` token immediately followed by `[` without whitespace is rejected as an error (e.g., `34[::1]34`), preventing silent token jamming.
- Brackets in a value hold text without whitespace, and the text beside them is part of the value: `http://[::1]:8080/path` is one value. Whitespace always starts a new value. A bracket without an end is an error.
- Two value tokens adjacent without whitespace are rejected as an error (e.g., `"a""a"`, `80-443`).

## 10. Backward compatibility

This specification defines version 1.3 of the Ferric configuration format. Future versions may extend the grammar with additional features while maintaining backward compatibility where possible.
