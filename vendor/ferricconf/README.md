# `ferricconf`

A Rust library for parsing `ferric.conf` configuration files — a domain-specific language for [Ferric web server](https://github.com/Orrae-Labs/ferron) configurations.

## Overview

This crate provides a reference implementation of the `ferric.conf` format, including:

- **Lexer** — Tokenizes configuration files with support for comments, strings, numbers, booleans, and interpolation
- **Parser** — Builds an AST from tokens with full error reporting
- **AST** — Type-safe representation of configuration structures

For the complete format specification, see [SPECIFICATION.md](./SPECIFICATION.md).

## Quick start

```rust
use ferricconf::Config;
use std::str::FromStr;

let input = r#"
example.com {
    root /var/www/example
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }
}

api.example.com:8080 {
    proxy http://localhost:3000
}
"#;

let config = Config::from_str(input)?;
```

## Configuration format

The `ferric.conf` format supports five statement types:

### 1. Directives

Key-value pairs with optional nested blocks:

```ferric
server_name example.com
max_connections 1000
enabled true
cert "{{env.TLS_CERT}}"
```

### 2. Host blocks

Configuration scoped to specific hosts (top-level only):

```ferric
# Simple hostname
example.com {
    root /var/www/example
}

# Wildcard subdomains
*.example.com {
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }
}

# With protocol and port
http api.example.com:8080 {
    proxy http://localhost:3000
}

# IPv6
[2001:db8::1]:8080 {
    root /ipv6-only
}

# Multiple hosts (comma-separated)
example.com, www.example.com {
    root /var/www/shared
}
```

### 3. Global blocks

Global configuration applied to all hosts (top-level only):

```ferric
{
    runtime {
        io_uring true
    }

    tcp {
        listen "::"
        send_buf 65536
    }

    default_http_port 8080
    default_https_port 8443
}
```

### 4. Snippet blocks

Reusable configuration fragments:

```ferric
snippet tls_defaults {
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }

    http {
        protocols h1 h2
    }
}
```

### 5. Match blocks

Conditional logic based on request attributes:

```ferric
match api_request {
    request.uri.path ~ "/api"
    request.method in "GET,POST"
}

match curl_client {
    request.header.user_agent ~ "curl"
}
```

Supported operators: `==`, `!=`, `~` (regex), `!~` (negated regex), `in`

### Comments

```ferric
# This is a comment
server_name example.com  # inline comment
```

## Data types

| Type            | Example             | Description                                        |
| --------------- | ------------------- | -------------------------------------------------- |
| String (quoted) | `"hello world"`     | Supports escape sequences (`\n`, `\r`, `\t`, `\\`, `\"`, `\{`) |
| String (bare)   | `example.com`       | Unquoted alphanumeric with `_-.:/+*`               |
| Number          | `80`, `3.14`, `-10` | Integer or decimal                                 |
| Boolean         | `true`, `false`     | Case-sensitive literals                            |
| Interpolation   | `{{env.TLS_CERT}}`  | Variable reference with dotted path                |

## Library API

`Config::from_str` reads a file, and `Config::to_string` writes it. Reading the written text gives an equal `Config`, except for positions and blank lines (see `Config::is_equal_except_layout`). An error is a `ParseError` with the line and column.

```rust
use std::str::FromStr;

use ferricconf::{Config, Statement};

let config = Config::from_str(input)?;
for listed in &config.statements {
    if let Statement::HostBlock(host_block) = &listed.statement {
        for host in &host_block.hosts {
            println!("{}", host.to_host_and_port());
        }
    }
}
```

## Syntax highlighting

A TextMate grammar is provided in `ferric.tmLanguage.json` for editor syntax highlighting. Copy it to your editor's grammar directory or use it with tools like [`bat`](https://github.com/sharkdp/bat) or [`syntect`](https://github.com/trishume/syntect).

## Example configuration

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
        listen 127.0.0.1:8081
        health true
        status true
    }
}

# Reusable TLS configuration
snippet tls_acme {
    tls {
        provider "acme"
        challenge http-01
        contact "admin@example.com"
    }
}

# Reusable HTTP settings
snippet common_http {
    http {
        protocols h1 h2
    }
}

# Main site with static file serving
example.com:443 {
    use tls_acme
    use common_http

    root /var/www/example
    index index.html index.htm
    directory_listing
    compressed

    log "access" {
        format "combined"
    }
}

# Wildcard subdomains with ACME TLS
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

# API reverse proxy
api.example.com {
    proxy http://localhost:3000 http://localhost:3001 {
        lb_algorithm two_random
        keepalive true
        http2 true

        request_header +X-Real-IP "{{remote_address}}"
        request_header X-Forwarded-Proto "{{scheme}}"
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

# Conditional routing
match api_request {
    request.uri.path ~ "/api"
    request.method in "GET,POST"
}

match curl_client {
    request.header.user_agent ~ "curl"
}

# Location-based configuration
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

# Protocol-specific configuration
http * {
    header X-Powered-By "Ferric"
}

# TCP service
tcp *:5432 {
    proxy localhost:5432
}
```

## License

MIT
