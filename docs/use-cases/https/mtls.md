---
title: mTLS (mutual TLS)
description: "Require client certificates for inbound access, or present a client certificate to an upstream backend."
---

Mutual TLS (mTLS) adds client certificate verification to normal server TLS. Ferric supports mTLS in two directions:

- Inbound: clients must present a valid certificate to connect to Ferric.
- Outbound: Ferric presents a client certificate when it connects to an HTTPS backend.

## Require client certificates

Verify client certificates against your internal CA:

```ferric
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

```ferric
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
> TLS must end at Ferric, or start again: a load balancer can [connect with a certificate of its own](#behind-a-load-balancer). Behind a proxy that ends TLS and connects to Ferric over plain HTTP, a host with `client_auth` gets a redirect to HTTPS or `421 Misdirected Request`, even when a trusted proxy sends `X-Forwarded-Proto: https`.

## Revoke a client certificate

To lock out a client before its certificate expires, revoke the certificate at your CA and give Ferric the CA's revocation list:

```ferric
admin.example.com:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/admin.example.com.crt
        key /etc/ssl/private/admin.example.com.key

        client_auth
        client_auth_ca /etc/ssl/internal-client-ca.pem
        client_auth_crl /etc/ssl/internal-client-ca.crl
    }

    proxy http://127.0.0.1:9000
}
```

New connections use a changed file without a reload. Renew the list before it expires, because Ferric accepts no certificate with an expired list. For the rules, see [Revoke client certificates](/docs/configuration/security/tls#revoke-client-certificates).

## Mix public and internal hosts

`client_auth` belongs to the `tls` block, so it applies to one host. You can protect some hosts and leave others public:

```ferric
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

A client that connects to `example.com` and then requests `admin.example.com` on that connection gets `421 Misdirected Request`, because its handshake did not ask for a certificate. This is the same over HTTP/3. A host block without `tls` next to a `*` or `*:443` block with `client_auth` needs a client certificate too. For details, see [Client certificate authentication](/docs/configuration/security/tls#client-certificate-authentication-mtls).

## Behind a load balancer

A load balancer that ends the visitor's TLS connection can open a new one to Ferric and present its own client certificate. Set `client_auth` once, for the HTTPS port. It then applies to all hosts without a `tls` directive. If another block that covers them, such as one for an IP address, has other settings, Ferric [refuses the configuration](/docs/configuration/security/tls#which-client_auth-applies-to-a-host):

```ferric
{
    client_ip_from_header x-forwarded-for {
        trusted_proxy "10.0.0.0/8"
    }
}

*:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/backend.internal.crt
        key /etc/ssl/private/backend.internal.key

        client_auth
        client_auth_ca /etc/ssl/load-balancer-ca.pem
    }
}

app.example.com {
    root /var/www/app
}

api.example.com {
    proxy http://127.0.0.1:9000
}
```

- **Server name**: the load balancer can connect with an internal name, with the public name, or by IP address without a name. Ferric routes each request by its `Host` header.
- **Pooled connections**: requests for all hosts with the same `client_auth` settings can share one connection, with HTTP/1.1, HTTP/2 and HTTP/3. Host blocks with a `tls` directive of their own can take part if they set the same `client_auth` and `client_auth_required` and trust the same CA certificates. These files can be different copies. If they set `client_auth_crl`, it must be the same path.
- **Hosts without `client_auth`**: they are served on the same connections. For them, `mtls.cn` is empty, because they didn't ask for the certificate.
- **Hosts with other `client_auth` settings**: requests for a host that trusts another CA, or has another `client_auth_required` or `client_auth_crl`, get `421 Misdirected Request` on such a connection. The error log names the host, the block with the setting, and what the connection did. Use the same settings for all hosts with `client_auth` that the load balancer reaches, or have it connect to that host with the host's own name as the server name.
- **Client address**: `trusted_proxy` lets `X-Forwarded-For` through. Neither this header nor `X-Forwarded-Proto` replaces the certificate.
- **Health checks**: a check by IP address, without a useful `Host` header, gets the `*:443` block. It must use HTTPS and present the certificate as well. Give the block content that answers it, for example `status 200`. For a check that has no certificate, add a host block with its own hostname, a `tls` directive without `client_auth`, and only the content for the check. That block also [inherits](/docs/configuration/fundamentals/syntax#inheritance) directives such as `status` from `*:443`, but not `proxy` or `root`, so keep responses that need the certificate out of `*:443`. Avoid a block for an IP address without `client_auth`: it answers without a certificate for every hostname without a block, with what it inherits from `*:443`. Ferric warns about this, and every named host then needs a `tls` directive of its own.

For hosts with `client_auth`, `mtls.cn` is then the name of the load balancer, not that of the visitor. The certificate shows that the request comes from the load balancer. Let the load balancer pass the visitor's identity in a header, and make sure that it replaces a header that the visitor sent.

## Mutual TLS end to end

There are two ways to authenticate visitors by certificate behind another server:

- **The load balancer passes TLS through** (layer 4). The handshake is between the visitor and Ferric, so Ferric checks the visitor's certificate, and `mtls.cn` is the visitor's name. Configure Ferric as if there were no load balancer. The load balancer must choose the server by the TLS server name. If it sends a PROXY header before the handshake, enable [`protocol_proxy`](/docs/configuration/server/host#protocol_proxy) to get the visitor's address. The header changes only the addresses. A host needs the same certificate with it, and a host block for an IP address matches the destination address in the header.
- **Ferric ends TLS at the edge** and connects to the backend with [its own certificate](#present-a-client-certificate-to-a-backend). Ferric checks the visitor's certificate for every request, including WebSocket upgrades and requests on a connection that is already open. The backend sees Ferric's certificate. It can't check the visitor's certificate itself, and learns only what Ferric [sends in a header](#pass-the-clients-identity-to-a-backend). Ferric shares its connections to a backend between visitors, so the backend must read the identity from each request and not once for the connection.

## Pass the client's identity to a backend

The backend doesn't see the certificate that the client presented to Ferric. Send it the common name from the [`mtls.cn`](/docs/configuration/fundamentals/conditionals#client-certificate-name) variable in a header:

```ferric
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

With [`cache`](/docs/configuration/content/cache#client-certificates) on the host, every client certificate has its own stored responses, so a response for one client doesn't reach another. Behind a load balancer, all visitors have its certificate. If the backend's response depends on a header that the load balancer sends for the visitor, name that header in the `vary` directive of `cache`, or have the backend send it in `Vary`.

> [!warning]
> The backend must accept the header only from Ferric. If clients can reach the backend directly, they can send any name.

## Present a client certificate to a backend

Set `cert` and `key` on the upstream. Ferric presents the certificate when it connects to the HTTPS backend:

```ferric
example.com {
    proxy {
        upstream https://backend.internal:443 {
            cert /etc/ferric/client-cert.pem
            key /etc/ferric/client-key.pem
        }
    }
}
```

Both directives are required. The certificate chain and private key must use PEM encoding. Ferric does not start, or keeps its old configuration on a reload, if it cannot use them.

### One credential per upstream

Each upstream can use its own certificate:

```ferric
example.com {
    proxy {
        upstream https://service-a.internal:443 {
            cert /etc/ferric/service-a-client.crt
            key /etc/ferric/service-a-client.key
        }
        upstream https://service-b.internal:443 {
            cert /etc/ferric/service-b-client.crt
            key /etc/ferric/service-b-client.key
        }
    }
}
```

### SRV upstreams

For an SRV-based upstream, the same credential applies to every backend the record resolves:

```ferric
example.com {
    proxy {
        srv _https._tcp.backend.internal {
            cert /etc/ferric/client-cert.pem
            key /etc/ferric/client-key.pem
        }
    }
}
```

The name must start with `_https.`, because Ferric connects to the backends of every other service name over plain HTTP. The certificate of each backend must be valid for the hostname in the SRV record. DNS chooses that hostname, so set `ca` to your own certificate authority if you do not control the DNS answers.

### Ferric as the backend

If the backend is also Ferric, it needs a host block that matches two names. The TLS handshake uses the hostname of the `upstream` URL, and the request keeps the public hostname in `Host`. If only one of the two has `client_auth`, or their settings differ, the backend answers `421 Misdirected Request`. The load balancer passes that answer on and does not retry, because a new connection would use the same names.

On a backend that only the load balancer uses, a block for all hosts covers both names:

```ferric
*:443 {
    tls {
        provider manual
        cert /etc/ferric/backend.crt
        key /etc/ferric/backend.key
        client_auth
        client_auth_ca /etc/ssl/load-balancer-ca.pem
    }
    client_ip_from_header x-forwarded-for {
        trusted_proxy "10.0.0.5"
    }
    root /var/www/app
}
```

Set `trusted_proxy` to the address of the load balancer. The backend then uses the address of the client in logs and access rules.

If visitors also present certificates, the backend sees only the certificate of the load balancer. Pass the identity of the visitor in a header, for example `request_header X-Client-CN "{{mtls.cn}}"`. Ferric replaces a header of that name that the visitor sent. Use a separate certificate authority for each hop, so that a visitor certificate does not open the backend.

### Rotate the certificate

Replace the `cert` and `key` files, then reload Ferric. Replace both files before the reload: if they do not belong together, Ferric refuses the reload and keeps the old certificate. After the reload, new requests use the new certificate, and Ferric does not reuse connections that it opened with the old one.

### Health checks

Active health checks use the same mTLS credentials as normal requests. A probe reflects reachability with client authentication.

> [!info]
> See [Configuration: TLS](/docs/configuration/security/tls) for all mTLS options.
