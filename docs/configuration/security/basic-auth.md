---
title: "Configuration: HTTP basic authentication"
description: "HTTP Basic Authentication with hashed passwords, brute-force protection, and forward proxy support."
---

The `basic_auth` directive protects a host or location with HTTP Basic Authentication. Ferric accepts only hashed passwords. A plaintext password is a configuration validation error.

## basic_auth_concurrency

`basic_auth_concurrency` is global-only. It limits concurrent password verification tasks across all `basic_auth` blocks. Password hashing is expensive, and the limit prevents a flood of authentication requests from exhausting server resources.

| Value               | Behavior                                            |
| ------------------- | --------------------------------------------------- |
| `<positive integer>` | Maximum concurrent verification tasks. Default `128`. |
| `false`             | No limit.                                           |

```ferric
{
    basic_auth_concurrency 32
}
```

- Values less than `1` are treated as `1`.
- When Ferric reaches the limit, up to 1024 further authentication requests wait for a free slot. Ferric answers any more with `503 Service Unavailable` and `Retry-After: 5` without checking the password. This doesn't count as a failed login.
- If a password check can't be completed because of a fault in the server, Ferric answers with `500 Internal Server Error`, logs an error and records the result `error`. This doesn't count as a failed login either.
- A low limit queues authentication under load and increases latency.
- `false` removes the limit. Set it only when you understand the resource impact.

## basic_auth

```ferric
example.com {
    basic_auth {
        realm "Restricted Area"
        users {
            alice "$argon2id$v=19$m=19456,t=2,p=1$..."
            bob "$argon2id$v=19$m=19456,t=2,p=1$..."
        }

        brute_force_protection {
            max_attempts 5
            lockout_duration "15m"
            window "5m"
        }
    }
}
```

`basic_auth` needs a block with at least one user, or the value `false`. Otherwise configuration validation fails.

You can define multiple `basic_auth` blocks. Ferric merges the users from all blocks. When two blocks set the same user, `realm` or brute-force setting, the inner scope wins, for example a `location` over its host. Within one scope, the last block wins. A user of an outer block can still log in to an inner scope that has its own `basic_auth` block, unless that block sets the same username.

`basic_auth false` turns off the `basic_auth` blocks of the outer scopes, but not those of its own or an inner scope. So the users of another `basic_auth` in the same block still count, before or after the `false`. Use it for a path that everyone can request, such as a health check. Without it, the content of a [`status`](/docs/configuration/routing/response#status-and-authentication) needs the login, too:

```ferric
example.com {
    basic_auth {
        users {
            alice "$argon2id$v=19$m=19456,t=2,p=1$..."
        }
    }

    location /health {
        basic_auth false
        status 200 {
            body "OK"
        }
    }
}
```

An `if` or `if_not` block takes precedence over the `location` blocks next to it. Of several `if` blocks next to each other, a later one takes precedence, and the same applies to `if_not` blocks. Every `if_not` block takes precedence over the `if` blocks next to it, whichever comes first. So `basic_auth false` in an `if` also turns off their logins for the requests that it matches. Put it in the `location` that should be public instead.

> [!note]
> A named host does not inherit `basic_auth` from the wildcard `*` host. It still inherits from global defaults. A `location` block inherits `basic_auth` from its own host.

| Nested directive         | Arguments        | Description                                                                       | Default             |
| ------------------------ | ---------------- | --------------------------------------------------------------------------------- | ------------------- |
| `realm`                  | `<string>`       | Authentication realm shown in the browser auth dialog.                            | `Restricted Access` |
| `users`                  | block            | User credentials block (username to hash mappings). Required.                     | none                |
| `brute_force_protection` | block or `false` | Brute-force protection settings. Set to `false` to disable the protection.         | enabled (see below) |

### users block

Each entry maps a username to a hashed password:

```ferric
users {
    alice "$argon2id$v=19$m=19456,t=2,p=1$..."
    bob "$argon2id$v=19$m=19456,t=2,p=1$..."
}
```

Ferric supports these hash formats:

| Prefix            | Algorithm              |
| ----------------- | ---------------------- |
| `$argon2id$`      | Argon2id (recommended) |
| `$argon2i$`       | Argon2i                |
| `$argon2d$`       | Argon2d                |
| `$pbkdf2$`        | PBKDF2 (HMAC-SHA1)     |
| `$pbkdf2-sha256$` | PBKDF2-SHA256          |
| `$pbkdf2-sha384$` | PBKDF2-SHA384          |
| `$pbkdf2-sha512$` | PBKDF2-SHA512          |
| `$scrypt$`        | scrypt                 |
| `$2a$`            | bcrypt (legacy)        |
| `$2b$`            | bcrypt (modern)        |
| `$2x$`            | bcrypt (broken PHP)    |
| `$2y$`            | bcrypt (PHP default)   |

- Use `ferric-passwd`, which ships with Ferric, to create password hashes. `ferric-passwd --stdin` reads one password per line and stops with an error at a line that is blank or not valid UTF-8.
- Ferric embeds `realm` in the authentication challenge header, so it must not contain control bytes or line breaks. `ferric validate` reports an unusable value.
- `realm` can have variables. Ferric resolves them for each request.
- Configuration validation fails if any password value is not a complete hash in one of these formats. This includes values from environment variables, which must be set when Ferric validates the configuration. Variables that only a request has don't work here.
- Ferric also refuses hashes that need too many resources to check: Argon2 with more than 4 GiB of memory, 32768 iterations or 512 lanes, and scrypt with more than 32 MiB of memory (`ln=14,r=8,p=1` fits).
- Base64 salt and hash fields accept padded and unpadded encodings.
- PBKDF2 hashes accept a bare iteration count (`$pbkdf2-sha256$600000$...`) or the PHC parameter form (`$pbkdf2-sha256$i=600000,l=32$...`).

### brute_force_protection block

Brute-force protection is enabled by default. Each request counts at most once for the same limits, also when a `handle_error` block handles it again. If that block has another password for the user, Ferric checks it as well.

| Nested directive   | Type         | Default | Description                                                |
| ------------------ | ------------ | ------- | ---------------------------------------------------------- |
| `max_attempts`     | `<int>`      | `5`     | Maximum failed attempts before lockout.                    |
| `lockout_duration` | `<duration>` | `15m`   | How long to lock the account after exceeding max attempts. |
| `window`           | `<duration>` | `5m`    | Sliding window for counting attempts.                      |

Duration strings accept suffixes: `30s`, `15m`, `1h`, `1d`. Plain numbers without a suffix are seconds. `lockout_duration` and `window` must be from 1 second to 100 years, otherwise configuration validation fails.

When brute-force protection is active:

- The stage records each failed authentication attempt per IP with a timestamp.
- If `max_attempts` failures occur within `window`, Ferric locks the IP.
- During lockout, the stage rejects all authentication attempts for that IP and returns `429 Too Many Requests` with a `Retry-After` header. This includes requests whose password check was waiting or running when the lockout began, also when the password is right.
- After `lockout_duration`, the lockout expires and the stage resets the attempt history.

### Forward proxy support

On a host with [`forward_proxy`](/docs/configuration/proxy/forward-proxy), the login of a request to the proxy is in `Proxy-Authorization`, and a failed login returns `407 Proxy Authentication Required` instead of `401`. This applies to CONNECT requests and to requests with a full URL. See [Authentication](/docs/configuration/proxy/forward-proxy#authentication) of the forward proxy.

## Examples

### Forward proxy with authentication

```ferric
proxy.example.com {
    basic_auth {
        realm "Proxy Access"
        users {
            user1 "$argon2id$v=19$m=19456,t=2,p=1$..."
            user2 "$argon2id$v=19$m=19456,t=2,p=1$..."
        }

        brute_force_protection {
            max_attempts 3
            lockout_duration "30m"
            window "10m"
        }
    }

    forward_proxy {
        allow_domains "example.com" "*.example.com"
        allow_ports 80 443
    }
}
```

### Disable brute-force protection

```ferric
example.com {
    basic_auth {
        realm "Behind WAF"
        users {
            deploy "$argon2id$v=19$m=19456,t=2,p=1$..."
        }

        brute_force_protection false
    }
}
```

> [!warning]
> Disabling brute-force protection exposes your users to credential-guessing attacks. Only do this if you have equivalent protection at another layer.

## Applications behind basic_auth

CGI, FastCGI and SCGI applications don't get the `Authorization` header that `basic_auth` has accepted, unless [`pass_authorization`](/docs/configuration/content/fastcgi#pass_authorization) is on. They get the username in `REMOTE_USER`. A backend of [`proxy`](/docs/configuration/proxy/reverse-proxy) gets the header as the client sent it.

## Security considerations

Basic Auth credentials travel in the `Authorization` header as base64, which is encoding, not encryption. Without TLS, an attacker can intercept them in transit. Always use TLS for authenticated hosts.

- Use Argon2id for password hashes. It resists GPU-based attacks and side-channel attacks.
- The security of a hash depends on the entropy of the original password. Use strong passwords.
- Brute-force protection runs by default and gives a baseline of protection without extra configuration.
- Tune `basic_auth_concurrency` to your workload. Too low queues authentication under high load. Too high allows a flood of expensive hash operations to exhaust resources.

## Observability

### Access log fields

| Field                     | Type   | Description                                    |
| ------------------------- | ------ | ---------------------------------------------- |
| `ferric.basicauth.result` | string | Auth outcome: `skip`, `failure`, `overloaded`, `error`, or `success`. |

### Trace spans

The authentication stage sets these attributes on its `ferric.stage.basicauth` span:

| Attribute                 | Type   | Description                                                                     |
| ------------------------- | ------ | ------------------------------------------------------------------------------- |
| `ferric.basicauth.result` | string | Authentication result: `success`, `failure`, `overloaded`, `error`, or `skip`.                         |
| `user.name`               | string | The authenticated username, on success.                                         |
| `error.type`              | string | Set to `auth_failed` on authentication failure, enabling trace UI highlighting. |

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

- `basic_auth_concurrency false`: Disabling the global password-verification concurrency limit removes backpressure on expensive hash checks. Keep a bounded limit.
- Non-Argon2id password hashes: Prefer Argon2id for new Basic Auth credentials. Other hash algorithms are weaker against offline attacks.
- `brute_force_protection false`: Disabling credential-guessing protection removes a layer of security. Only disable it when equivalent protection exists at another layer.
