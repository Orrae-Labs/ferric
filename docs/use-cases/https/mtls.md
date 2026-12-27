---
title: mTLS (mutual TLS)
description: "Require client certificates for inbound access, or present a client certificate to an upstream backend."
---

Mutual TLS (mTLS) adds client certificate verification to normal server TLS. Ferron supports mTLS in two directions:

- Inbound: clients must present a valid certificate to connect to Ferron.
- Outbound: Ferron presents a client certificate when it connects to an HTTPS backend.

## Require client certificates

Verify client certificates against your internal CA:

```ferron
admin.example.com:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/admin.example.com.crt
        key /etc/ssl/private/admin.example.com.key

        client_auth
        client_auth_ca /etc/ssl/internal-client-ca.pem
    }

    proxy http://127.0.0.1:9000
}
```

You can also use the OS trust store or the Mozilla root bundle:

```ferron
admin.example.com:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/admin.example.com.crt
        key /etc/ssl/private/admin.example.com.key

        client_auth
        client_auth_ca system
    }

    proxy http://127.0.0.1:9000
}
```

> [!warning]
> `client_auth_ca system` accepts client certificates from any CA in the OS trust store. That includes public root CAs. For mTLS, use a private CA bundle instead.

> [!important]
> For internal mTLS, use a private CA and set `client_auth_ca` to the CA bundle file. Protect the CA material and rotate client certificates regularly.

> [!important]
> TLS must end at Ferron. Behind a proxy that ends TLS and connects to Ferron over plain HTTP, a host with `client_auth` gets a redirect to HTTPS or `421 Misdirected Request`, even when a trusted proxy sends `X-Forwarded-Proto: https`.

## TLS 1.3 only

```ferron
internal-api.example.com:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/internal-api.example.com.crt
        key /etc/ssl/private/internal-api.example.com.key

        min_version TLSv1.3
        max_version TLSv1.3

        client_auth
        client_auth_ca /etc/ssl/internal-ca-bundle.pem
    }

    proxy http://127.0.0.1:9000
}
```

## Mix public and internal hosts

`client_auth` belongs to the `tls` block, so it applies to one host. You can protect some hosts and leave others public:

```ferron
example.com:443 {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
    }

    root /var/www/html
}

admin.example.com:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/admin.example.com.crt
        key /etc/ssl/private/admin.example.com.key

        client_auth
        client_auth_ca /etc/ssl/internal-client-ca.pem
    }

    proxy http://127.0.0.1:9000
}
```

A client that connects to `example.com` and then requests `admin.example.com` on that connection gets `421 Misdirected Request`, because its handshake did not ask for a certificate. `admin.example.com` is not served over HTTP/3. For details, see [Client certificate authentication](/docs/configuration/security/tls#client-certificate-authentication-mtls).

## Pass the client's identity to a backend

The backend doesn't see the certificate that the client presented to Ferron. Send it the common name from the [`mtls.cn`](/docs/configuration/fundamentals/conditionals#client-certificate-name) variable in a header:

```ferron
admin.example.com {
    tls {
        provider manual
        cert /etc/ssl/certs/admin.example.com.crt
        key /etc/ssl/private/admin.example.com.key

        client_auth
        client_auth_ca /etc/ssl/internal-client-ca.pem
    }

    proxy http://127.0.0.1:9000 {
        request_header X-Client-CN "{{mtls.cn}}"
        request_header -X_Client_CN
    }
}
```

`request_header X-Client-CN "..."` replaces a header that the client sent with the same name. Don't write it with `+`, which would keep the client's header. If there is no verified name, the backend gets an empty header.

`request_header -X_Client_CN` removes the spelling with underscores. Many backends, such as CGI and WSGI applications, treat both spellings as one header, so a client could otherwise add a second value. For a name with more hyphens, remove every mix of hyphens and underscores that your backend doesn't tell apart, or choose a name without hyphens.

> [!warning]
> The backend must accept the header only from Ferron. If clients can reach the backend directly, they can send any name.

## Present a client certificate to a backend

Set `cert` and `key` on the upstream. Ferron presents the certificate when it connects to the HTTPS backend:

```ferron
example.com {
    proxy {
        upstream https://backend.internal:443 {
            cert /etc/ferron/client-cert.pem
            key /etc/ferron/client-key.pem
        }
    }
}
```

Both directives are required. The certificate chain and private key must use PEM encoding.

### One credential per upstream

Each upstream can use its own certificate:

```ferron
example.com {
    proxy {
        upstream https://service-a.internal:443 {
            cert /etc/ferron/service-a-client.crt
            key /etc/ferron/service-a-client.key
        }
        upstream https://service-b.internal:443 {
            cert /etc/ferron/service-b-client.crt
            key /etc/ferron/service-b-client.key
        }
    }
}
```

### SRV upstreams

For an SRV-based upstream, the same credential applies to every backend the record resolves:

```ferron
example.com {
    proxy {
        srv _https._tcp.backend.internal {
            cert /etc/ferron/client-cert.pem
            key /etc/ferron/client-key.pem
        }
    }
}
```

### Health checks

Active health checks use the same mTLS credentials as normal requests. A probe reflects reachability with client authentication.

> [!info]
> See [Configuration: TLS](/docs/configuration/security/tls) for all mTLS options.
