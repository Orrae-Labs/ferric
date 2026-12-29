---
title: "Migrating from Apache .htaccess to Ferric 3 (PHP hosting)"
description: "A practical guide for moving Apache-based PHP, WordPress, and Joomla hosting to Ferric 3 with PHP-FPM."
---

The mapping below covers the `.htaccess` patterns you know, translated to Ferric 3, and the differences in how the two servers handle configuration. It targets an Apache + `mod_php`/`mod_rewrite` setup that moves to Ferric 3 in front of [PHP-FPM](/docs/use-cases/content/php).

The examples assume a single WordPress-style site served through PHP-FPM over a Unix socket. The patterns apply equally to Joomla and other PHP applications.

## Before you start: how Ferric differs from `.htaccess`

Apache evaluates `.htaccess` per directory, per request, at runtime. Ferric uses a single central configuration file (`ferric.conf`) and validates it at startup. There is no per-directory `.htaccess` file. Changes require a server reload.

| Concept         | Apache `.htaccess`                            | Ferric 3                                    |
| --------------- | --------------------------------------------- | ------------------------------------------- |
| Config location | One `.htaccess` per directory in the web root | One `ferric.conf` for the whole server      |
| PHP execution   | `mod_php`, `mod_proxy_fcgi` + `SetHandler`    | `fcgi_php` (FastCGI to PHP-FPM)             |
| URL rewriting   | `RewriteRule`/`RewriteCond`                   | `rewrite` (regex)                           |
| Path matching   | Directory context + `RewriteBase`             | `location` (prefix) + `match` (expressions) |
| Access rules    | `Allow`/`Deny`, `Require`                     | `allow`/`block`                             |
| Error pages     | `ErrorDocument`                               | `error_page`                                |
| Headers         | `Header` / `RequestHeader`                    | `header` / `request_header`                 |
| Auth            | `AuthType Basic` + `htpasswd`                 | `basic_auth` (hashed passwords)             |

> [!important]
> Ferric deliberately does not read `.htaccess` files. After migration, leaving an `.htaccess` in the document root has no effect. Move every relevant rule into `ferric.conf`.

### PHP-FPM prerequisites

Install and run PHP-FPM, and point Ferric at its socket. For example, on Debian/Ubuntu:

```bash
sudo apt install php8.4-fpm
sudo systemctl enable --now php8.4-fpm
```

Make the socket reachable by the Ferric process:

```ini
; /etc/php/8.4/fpm/pool.d/www.conf
listen = /run/php/php8.4-fpm.sock
listen.owner = ferric
listen.group = ferric
```

Then reference it from Ferric with `fcgi_php unix:///run/php/php8.4-fpm.sock`.

## A complete WordPress example

Here is a full Ferric 3 configuration that reproduces the typical `WordPress` `.htaccess` + Apache vhost setup. It covers PHP-FPM execution, the front-controller rewrite, and HTTPS enforcement. It also covers a www-into-non-www canonical redirect, custom error pages, IP-based admin protection, and baseline security headers.

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    # Front-controller fallback: route anything that is not a real file or
    # directory to index.php (WordPress reads REQUEST_URI to route).
    rewrite r"^(.*)$" "/index.php" {
        file false
        directory false
    }

    # HTTPS enforcement (enabled by default once TLS is configured).
    https_redirect

    # Custom error pages.
    error_page 404 /var/www/html/404.html
    error_page 500 502 503 504 /var/www/html/50x.html

    # Baseline security headers.
    header X-Content-Type-Options "nosniff"
    header X-Frame-Options "DENY"
    header Referrer-Policy "strict-origin-when-cross-origin"
    header Strict-Transport-Security "max-age=31536000; includeSubDomains"

    match WP_ADMIN {
        request.uri ~ r"/wp-login\.php|/wp-admin(?:/|$)"
    }

    # Protect the admin area by IP.
    if WP_ADMIN {
        allow "203.0.113.0/24"
        block "0.0.0.0/0"
    }
}

# Canonical redirect: www -> non-www (handles both HTTP and HTTPS in one 301).
www.example.com {
    https_redirect false
    status 301 {
        location "https://example.com{{request.uri}}"
    }
}
```

The sections below explain each pattern in detail.

## Front-controller pattern (WordPress, Joomla)

Apache `.htaccess` for WordPress typically looks like this:

```apache
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
```

The goal: serve real files directly, and send everything else to `index.php`, which uses the request path to route internally.

In Ferric, `fcgi_php` already sends `.php` files to PHP-FPM, and `root` serves existing static files. The only remaining piece is the fallback for URLs that do not map to real files. Use `rewrite` with `file false` and `directory false`:

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    # Only rewrite when the URL is NOT an existing file or directory.
    rewrite r"^(.*)$" "/index.php" {
        file false
        directory false
    }
}
```

- `file false`: do not apply this rule when the URL corresponds to an existing file.
- `directory false`: do not apply when it corresponds to an existing directory.

This produces the same behavior as the Apache rules. Ferric serves existing files (CSS, images, uploaded `.php`) as-is, and clean URLs fall through to `index.php`. WordPress/Joomla read `REQUEST_URI` (set automatically by Ferric to the original request URI), so you do not need query-string juggling.

> [!tip]
> If your application expects the original path in `PATH_INFO` instead of `REQUEST_URI`, rewrite to the script plus the captured group: `rewrite "^(.*)$" "/index.php/$1"`.

### Joomla

Joomla uses the same front-controller idea with `index.php` as the entry script, so the rule is identical:

```ferric
example.com {
    root /var/www/joomla
    fcgi_php unix:///run/php/php8.4-fpm.sock

    rewrite r"^(.*)$" "/index.php" {
        file false
        directory false
    }
}
```

### Serving some paths without PHP

If a subtree should be static-only (no PHP execution), disable FastCGI with `fcgi_php false` in a `location` block. This mirrors the `SetHandler none` / `<Files>` exceptions in Apache:

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    location /static {
        fcgi_php false
        root /var/www/static
    }
}
```

## www / non-www canonical redirect

Apache:

```apache
RewriteEngine On
RewriteCond %{HTTP_HOST} ^www\.(.*)$ [NC]
RewriteRule ^(.*)$ https://%1/$1 [R=301,L]
```

Ferric has no host-rewriting `RewriteRule`. Instead, declare a separate host block for the `www` name that returns a 301 to the canonical host. Use `https_redirect false` on the `www` block so a single redirect goes straight to HTTPS on the canonical host:

```ferric
www.example.com {
    https_redirect false
    status 301 {
        location "https://example.com{{request.uri}}"
    }
}

example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock
    # https_redirect is enabled by default because TLS is configured.
}
```

The `{{request.uri}}` placeholder expands to the original path and query string, so `/about?ref=newsletter` on `www.example.com` becomes `https://example.com/about?ref=newsletter`.

To redirect the other way (non-www into www), swap the host names in the two blocks.

## HTTPS redirect

Apache forces HTTPS with:

```apache
RewriteEngine On
RewriteCond %{HTTPS} off
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
```

In Ferric, HTTPS redirection is automatic once a host name has TLS enabled. When you declare a host by name (for example, `example.com`) with no explicit port, Ferric starts two listeners. It listens on HTTP (`:80`) and HTTPS (`:443`). It issues a 308 Permanent Redirect from HTTP to HTTPS by default. Unless you want to disable it, you do not need to configure anything:

```ferric
example.com {
    https_redirect          # default when TLS is present
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock
}
```

Set `https_redirect false` only if you intentionally serve plain HTTP (for example, behind a TLS-terminating load balancer that already redirects). If the load balancer sends `X-Forwarded-Proto`, you can add it to `trusted_proxy` instead. See [Behind a proxy that ends TLS](/docs/configuration/server/host#behind-a-proxy-that-ends-tls).

> [!note]
> The 308 status preserves the request method and body, so `POST` form submissions redirect correctly. This differs from the common Apache `R=301`, which can change `POST` to `GET`.

## IP-based access control (ACLs)

Apache (legacy `Allow`/`Deny`):

```apache
Order Deny,Allow
Deny from all
Allow from 203.0.113.0/24
```

Apache (current `Require`):

```apache
Require ip 203.0.113.0/24
```

Ferric uses `allow` and `block`. When `allow` is present, Ferric permits only the listed networks. Everything else gets `403 Forbidden`. Add `block` entries to deny specific addresses even within an allowed range (`block` always wins over `allow`):

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    # Allow only the office network, deny one bad host inside it.
    allow "203.0.113.0/24"
    block "203.0.113.50"
}
```

Place these inside a `location` or `if` block to protect a single path (such as `/wp-admin` or `/administrator`).

> [!important]
> If Ferric sits behind a reverse proxy or load balancer, configure `client_ip_from_header` with a `trusted_proxy` list that names every proxy in front of Ferric. The IP rules then evaluate the real client IP rather than the address of the proxy.

### Deny access to sensitive files

Apache commonly blocks dotfiles and config files:

```apache
<FilesMatch "^\.">
    Require all denied
</FilesMatch>
```

In Ferric, use a named matcher with `if` and a custom `403` status:

```ferric
match sensitive_path {
    request.uri.path ~ r"^/(?:\.|wp-config\.php|\.env)"
}

example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    if sensitive_path {
        status 403 {
            body "Access denied"
        }
    }
}
```

## Custom error pages

Apache:

```apache
ErrorDocument 404 /404.html
ErrorDocument 500 /50x.html
```

Ferric uses `error_page`, mapping one or more status codes to an absolute file path:

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    error_page 404 /var/www/html/404.html
    error_page 500 502 503 504 /var/www/html/50x.html
}
```

When reverse proxying (rather than serving PHP directly), enable `intercept_errors` on the `proxy` block. Ferric then replaces upstream 5xx responses with your custom page:

```ferric
example.com {
    location / {
        proxy http://127.0.0.1:3000 {
            intercept_errors
        }
    }

    error_page 502 /var/www/html/502.html
    error_page 503 /var/www/html/503.html
}
```

> [!note]
> Ferric skips missing error page files silently and uses its built-in page instead, so always verify the paths exist.

## Directory listings

Apache enables or disables indexes per directory:

```apache
Options +Indexes
# or
Options -Indexes
```

Ferric disables `directory_listing` by default. Enable it to mirror `+Indexes`. Leave it off (the default) to mirror `-Indexes`:

```ferric
example.com {
    root /var/www/html
    directory_listing            # mirrors Options +Indexes

    # Optionally
    #index index.php index.html
}
```

`index` controls the files that Ferric tries when a client requests a directory. Ferric defaults to `index.html index.htm index.xhtml` and also includes `index.php` for PHP entry points when using PHP-FPM.

## Security and other response headers

Apache:

```apache
Header always set X-Content-Type-Options "nosniff"
Header always set Content-Security-Policy "default-src 'self'"
Header unset X-Powered-By
```

The `header` directive has three forms: add (`+`), remove (`-`), and replace (bare name):

```ferric
example.com {
    root /var/www/html
    fcgi_php unix:///run/php/php8.4-fpm.sock

    header +X-Content-Type-Options nosniff
    header +Content-Security-Policy "default-src 'self'"
    header -X-Powered-By
    header Server "Ferric"
}
```

Apply headers inside a `location` block for per-path policies (for example `Cache-Control: no-store` on `/wp-admin`).

## Password-protected areas (Basic Auth)

Apache uses `htpasswd` files:

```apache
AuthType Basic
AuthName "Admin Area"
AuthUserFile /etc/apache2/.htpasswd
Require valid-user
```

The `basic_auth` directive does not read `htpasswd` files. It expects hashed passwords (Argon2id recommended). Generate a hash with the `ferric-passwd` tool that ships with Ferric, then list the user in the config:

```ferric
example.com {
    root /var/www/html

    match WP_ADMIN {
        request.uri ~ r"/wp-login\.php|/wp-admin(?:/|$)"
    }

    if WP_ADMIN {
        basic_auth {
            realm "Admin Area"
            users {
                admin "$argon2id$v=19$m=19456,t=2,p=1$..."
            }
        }
    }
}
```

Brute-force protection is on by default. You can tune it:

```ferric
example.com {
    basic_auth {
        realm "Admin Area"
        users {
            admin "$argon2id$v=19$m=19456,t=2,p=1$..."
        }
        brute_force_protection {
            max_attempts 5
            lockout_duration "15m"
            window "5m"
        }
    }
}
```

> [!important]
> Use Basic Auth only over HTTPS. Credentials travel in the `Authorization` header on every request.

## Forcing download / MIME types

Apache:

```apache
AddType application/octet-stream .pdf
<FilesMatch "\.pdf$">
    ForceType application/octet-stream
</FilesMatch>
```

Ferric maps extensions to MIME types with `mime_type`, and you can add a `Content-Disposition` header for a subtree to force download:

```ferric
example.com {
    root /var/www/html
    mime_type ".pdf" "application/octet-stream"

    match DOWNLOADS {
        request.uri.path ~ r"^/downloads(?:/|$)"
    }

    if DOWNLOADS {
        header +Content-Disposition attachment
    }
}
```

## Browser caching (Expires / Cache-Control)

Apache uses `mod_expires`:

```apache
<IfModule mod_expires.c>
    ExpiresActive On
    ExpiresByType image/png "access plus 1 month"
    ExpiresDefault "access plus 1 week"
</IfModule>
```

Ferric does not compute `Expires` from durations, but you can set `Cache-Control` directly and let the client derive expiry. Use `file_cache_control` for static files:

```ferric
example.com {
    root /var/www/html
    file_cache_control "public, max-age=604800"   # 1 week default

    match ASSETS {
        request.uri.path ~ r"^/assets(?:/|$)"
    }

    if ASSETS {
        file_cache_control "public, max-age=2592000"   # 30 days
    }
}
```

## Hotlink protection

Apache blocks off-site referrers:

```apache
RewriteEngine On
RewriteCond %{HTTP_REFERER} !^$
RewriteCond %{HTTP_REFERER} !^https://example\.com/ [NC]
RewriteRule \.(jpg|png|gif)$ - [F]
```

In Ferric, match the `referer` header and return `403`:

```ferric
match hotlink {
    request.header.referer !~ r"^https://example\.com/"
    request.header.referer != ""
}

example.com {
    root /var/www/html

    if hotlink {
        status 403 {
            body "Hotlinking not allowed"
        }
    }
}
```

## Blocking bad user agents / bots

Apache:

```apache
RewriteCond %{HTTP_USER_AGENT} (BadBot|EvilScraper) [NC]
RewriteRule ^ - [F]
```

Ferric uses a `match` on `user_agent` and a `403` status:

```ferric
match bad_bot {
    request.header.user_agent ~ r"(?i)badbot|evilscraper"
}

example.com {
    if bad_bot {
        status 403 {
            body "Blocked"
        }
    }
}
```

For silently dropping connections instead of returning a response, use `abort` in place of `status 403`.

## Maintenance mode

Apache takes the site down with:

```apache
RewriteEngine On
RewriteCond %{REMOTE_ADDR} !^203\.0\.113\.10
RewriteRule ^ - [R=503,L]
```

Ferric returns a `503` for everyone except an allowed IP:

```ferric
match not_maintainer {
    remote.ip != "203.0.113.10"
}

example.com {
    if not_maintainer {
        status 503 {
            body "Site under maintenance"
        }
    }
}
```

## Migration checklist

1. Install and start PHP-FPM. Confirm the socket (or TCP port) is reachable by the Ferric user.
2. Create `ferric.conf` with the `root`, `fcgi_php`, and TLS settings for your domain.
3. Recreate each `.htaccess` rule using the mapping above. Use `rewrite` for routing, `allow`/`block` for ACLs, `error_page` for error documents, `header` for headers, and `basic_auth` for password areas.
4. Move the front-controller rewrite (and any `index`/`directory_listing` settings) to the host block.
5. Validate the configuration: `ferric validate -c ferric.conf`.
6. Run `ferric doctor -c ferric.conf` to catch TLS, redirect, and timeout best-practice issues.
7. Start Ferric and confirm:
   - `https://example.com/` loads the home page (PHP executed).
   - A clean URL (for example, `/sample-post`) renders via `index.php`.
   - `http://` redirects to `https://` (308).
   - `www.` redirects to the canonical host (301) if configured.
   - Custom 404/50x pages appear for missing routes and backend errors.
   - Protected areas require a password or allowed IP.

> [!tip]
> Keep the old Apache config until Ferric has served production traffic successfully. You can then roll back by repointing the service.

## See also

- [PHP hosting](/docs/use-cases/content/php): use FastCGI and CGI for PHP, plus troubleshooting.
- [FastCGI support](/docs/configuration/content/fastcgi): configure the `fcgi`/`fcgi_php` directives and environment variables.
- [URL rewriting](/docs/configuration/routing/rewrite): see `rewrite` syntax and the regex engine.
- [Access control](/docs/use-cases/security/access-control): combine `allow`/`block`, `basic_auth`, and `auth_to`.
- [Error pages](/docs/use-cases/traffic/error-pages): use `error_page` and `intercept_errors`.
- [Conditionals and variables](/docs/configuration/fundamentals/conditionals): use `match`/`if` and available variables.
