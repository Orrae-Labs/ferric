---
title: "Configuration: local TLS provider"
description: "Locally trusted certificates for development and testing on loopback addresses."
---

The `local` provider generates a local root CA and leaf certificates for development and testing. Ferric selects it automatically for `localhost`, the names below it such as `app.localhost`, and loopback addresses such as `127.0.0.1` and `::1`, when no explicit TLS configuration exists.

## Options

| Directive  | Value      | Default           | Description                  |
| ---------- | ---------- | ----------------- | ---------------------------- |
| `provider` | `local`    | none              | Set to `local`.              |
| `cache`    | `<string>` | platform data dir | Path for certificate caching |

```ferric
localhost:443 {
    tls {
        provider local
        cache /custom/cache/path
    }
}
```

## Automatic selection

Ferric selects the `local` provider for a loopback address when all of these conditions hold:

1. You have not configured an explicit `tls` directive.
2. The host is `localhost`, `127.0.0.1`, or `::1`.
3. The `local` provider is available.

Development hosts then get HTTPS without TLS configuration:

```ferric
localhost {
    root /var/www/local-site
}

127.0.0.1 {
    root /var/www/local-site
}
```

## Certificates

Ferric generates a local root CA on first use and caches the CA certificate in the data directory. The CA is valid for 10 years. You must import it into your OS or browser trust store yourself.

The certificate names the host of its block, so the `local` provider needs a host block with a host name or an IP address. A block for all hosts, such as `*:443`, is a configuration error.

Ferric generates a leaf certificate for each unique set of Subject Alternative Names (SANs). Leaf certificates are valid for 1 year. Ferric regenerates them when they expire, when the SANs change, or when you delete the cached files. When Ferric detects any loopback address, the certificate includes all loopback addresses (`localhost`, `127.0.0.1`, `::1`).

Ferric regenerates the CA certificate when the cached files are missing, or when the cached CA key is corrupted or is not ML-DSA-87. It then logs a warning: remove the old `Ferric Local Root CA` from your trust store and import the new one. If the CA files exist but Ferric cannot read them, for example because of their permissions, it reports an error and leaves them unchanged. The certificate issuer is `Ferric Local Root CA`.

The certificates have the extensions that RFC 5280 requires, so clients with strict checks, such as Python 3.13 or later, accept them.

## ML-DSA certificates

The local provider issues post-quantum certificates signed with ML-DSA (FIPS 204):

| Certificate | Algorithm  | NIST security category |
| ----------- | ---------- | ---------------------- |
| Root CA     | ML-DSA-87  | 5                      |
| Leaf        | ML-DSA-65  | 3                      |

Together with the [post-quantum key exchange](/docs/configuration/security/tls), both the key exchange and the certificate signatures on local connections are post-quantum.

A client must support ML-DSA certificate verification to connect. Clients built on rustls 0.23.49 or later with the aws-lc-rs provider verify them, and so do Ferric's own outbound connections. At the time of writing, browsers do not support ML-DSA certificates, so a browser fails the handshake even after you import the CA. Use a client that supports ML-DSA, or configure [manual certificates](/docs/use-cases/https/manual-tls) for browser testing.

## Cache location

| Platform    | Default path                            |
| ----------- | --------------------------------------- |
| Linux/macOS | `~/.local/share/ferric-local-tls/`      |
| Windows     | `%LOCALAPPDATA%\ferric-local-tls\`      |

If the platform has no data directory for the user, or Ferric cannot create the default directory, Ferric logs a warning and uses a temporary directory. That directory and its CA are deleted when Ferric stops, so clients have to trust a new CA after each start. To keep the CA, do one of these:

- Create the directory and set permissions.
- Set `cache` to a writable path. Ferric creates the directory, and refuses the configuration if it cannot.
- Run Ferric as a user with write access to the default location.

## Crypto options

The local provider accepts the same TLS crypto directives as other providers: `cipher_suite` and `ecdh_curve`. See [Security and TLS](/docs/configuration/security/tls).

## Trust the local CA

Your system or browser does not trust the local CA automatically. Ferric logs the CA certificate path at startup.

1. Find the CA certificate path in the startup log.
2. Import the certificate into your OS trust store or browser.

If the browser shows a security warning:

1. Check that the certificate issuer is `Ferric Local Root CA`.
2. Import the CA certificate.
3. Clear the browser cache, because some browsers cache certificate trust decisions.
4. Restart the browser.

> [!warning]
> Never use the local provider in production. Local certificates are not publicly trusted and cause security warnings for every visitor. Use the ACME provider for public sites.

## Migration from manual certificates

Replace manual localhost certificates with the provider:

```ferric
# Before: manual certificates
localhost:443 {
    tls /path/to/localhost.crt /path/to/localhost.key
}

# After: automatic local provider
localhost {
    # No explicit tls needed - automatically uses local provider
}
```

## See also

- [Security and TLS](/docs/configuration/security/tls): post-quantum key exchange, cipher suites, mTLS
- [ACME automatic TLS](/docs/configuration/security/acme): production TLS certificates
- [HTTP host directives](/docs/configuration/server/host): per-host TLS configuration

## Best practices

`ferric doctor` reports the following best-practice check for directives on this page.

- `provider local` on non-loopback hosts: The local TLS provider issues self-signed certificates. Use ACME or manual certificates for production hostnames.
