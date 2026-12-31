---
title: "Configuration: security and TLS"
description: "Certificate and key files, post-quantum key exchange, cipher suites, TLS versions, and client certificate authentication (mTLS)."
---

TLS options live in a `tls { ... }` block and apply to every provider: `manual`, `acme`, `http`, and `local`. Ferric uses safe defaults when you omit a setting.

## Certificate and key

| Directive | Value     | Description                                                       |
| --------- | --------- | ----------------------------------------------------------------- |
| `cert`    | `<path>`  | PEM certificate chain. Leaf certificate first, then intermediates. |
| `key`     | `<path>`  | PEM private key.                                                  |

The `manual` provider requires both directives. Ferric must read both files, and the certificate and key must match. A mismatch makes every TLS handshake fail. Both paths accept environment variable interpolation.

```ferric
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
    }
}
```

## Certificates for clients that request a trust anchor

`negotiated_cert <certificates> <key>` adds certificates that only some clients accept, such as Merkle Tree Certificates or certificates of a new root CA. It works with the `manual` provider. Repeat the directive to add more files.

```ferric
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
        negotiated_cert /path/merkle-tree.pem /path/merkle-tree.key
    }
}
```

A client can tell which trust anchors (CAs or groups of CAs) it accepts, with the `trust_anchors` extension of TLS ([draft-ietf-tls-trust-anchor-ids-08](https://datatracker.ietf.org/doc/draft-ietf-tls-trust-anchor-ids/08/)). Ferric then sends the first certificate that matches, in the order of the configuration. Every other client gets the certificate of `cert`. Clients that send the extension also get the list of the trust anchors that Ferric has certificates for, so that they can try again with one of them.

The file is a PEM credential list, as in section 7.5 of the draft: a `CERTIFICATE PROPERTIES` section, then the certificate, then its intermediates without the root. It can hold several such paths, all with the same private key. The properties have to name a trust anchor or a group. CAs that support the draft send files in this format. Put the smallest certificate first, for example a landmark-relative Merkle Tree Certificate before the standalone one.

> [!note]
> The extension is an Internet-Draft, not a finished standard. Its details, such as its number (51764), can still change, and Ferric then follows the new version.

## Trust a Merkle Tree CA

Ferric verifies Merkle Tree Certificates ([draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/09/)) of backends and of clients. To trust such a CA, put its certificate, as in section 5.5 of the draft, into the PEM file of `ca` in a [reverse proxy](/docs/configuration/proxy/reverse-proxy) or of `client_auth_ca`. The file can also hold ordinary CAs.

- The CA has to have signed the part of its log that the certificate is in. Signatures of other parties, such as mirrors and witnesses of the log, are not required and not checked. So Ferric does not notice a CA that hides certificates from the public.
- Ferric refuses serial numbers outside of the range in the certificate of the CA, and certificates that the CA signed directly.
- Only standalone certificates can be verified. Landmark-relative ones need data that Ferric does not download. A server sends them only to clients that ask for them, and Ferric does not.
- To its backends, the reverse proxy requests the trust anchors of the Merkle Tree CAs that it trusts, so a backend with several certificates can choose the right one. Ferric does not tell its clients which Merkle Tree CAs it accepts in this way, but their names are in the list of accepted CAs of the TLS certificate request.

## Post-quantum key exchange

Ferric uses post-quantum key exchange on every TLS connection: connections that clients make to Ferric, and connections that Ferric makes to other servers (reverse proxy backends, ACME servers, OCSP responders, OpenTelemetry collectors, forward authentication, cache purge targets, health checks and the APIs of DNS providers). Each handshake uses ML-KEM, the key encapsulation mechanism standardized in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), alone or combined with a classical curve. Classical-only key exchange (`x25519`, `secp256r1`, `secp384r1`) is never offered or accepted, and there is no directive that turns it back on. The one use of X25519 alone is the encryption of the host name in [Encrypted Client Hello](/docs/configuration/security/ech), which is off by default; the key exchange of those connections is post-quantum too.

The ML-KEM groups exist only in TLS 1.3, so Ferric negotiates TLS 1.3 only.

> [!warning]
> A client or server without ML-KEM support cannot connect to Ferric, and Ferric cannot connect to it. Current Chrome, Edge, Firefox and Safari releases support `x25519mlkem768`. So do OpenSSL 3.5 and later, Go 1.24 and later, and rustls with the aws-lc-rs provider. Older clients, monitoring probes and backends fail the handshake. Check each backend, ACME server and collector that Ferric connects to before you upgrade.

Post-quantum key exchange protects recorded traffic from later decryption by a quantum computer ("harvest now, decrypt later"). Certificates and handshake signatures still use RSA, ECDSA or Ed25519 unless you issue post-quantum certificates; see `key_algo` in [ACME](/docs/configuration/security/acme).

### Key exchange groups

`ecdh_curve <group>` adds one key exchange group to the allowed list, in priority order. Repeat the directive to add more groups: a second group in the same directive is a configuration error. When you omit it, Ferric uses all of these groups in the order shown.

| Group                | Type                        | Notes                                                    |
| -------------------- | --------------------------- | -------------------------------------------------------- |
| `x25519mlkem768`     | Hybrid (X25519 + ML-KEM-768) | Offered by current browsers; Ferric's first choice       |
| `secp256r1mlkem768`  | Hybrid (P-256 + ML-KEM-768)  | Hybrid with a NIST curve                                 |
| `secp384r1mlkem1024` | Hybrid (P-384 + ML-KEM-1024) | Highest security level                                   |
| `mlkem1024`          | ML-KEM-1024                 | Post-quantum only, no classical component                |
| `mlkem768`           | ML-KEM-768                  | Post-quantum only, no classical component                |

Any other value, including `x25519`, `secp256r1` and `secp384r1`, is a configuration error.

```ferric
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
        ecdh_curve secp384r1mlkem1024
        ecdh_curve mlkem1024
    }
}
```

## Cipher suites

`cipher_suite <suite>` adds one TLS 1.3 suite to the allowed list. Repeat the directive to add more suites: a second suite in the same directive is a configuration error. When you omit it, all three suites below are allowed.

```ferric
example.com {
    tls {
        provider manual
        cert /path/cert.pem
        key /path/key.pem
        cipher_suite TLS_AES_256_GCM_SHA384
        cipher_suite TLS_AES_128_GCM_SHA256
    }
}
```

| Suite                          | Notes                               |
| ------------------------------ | ----------------------------------- |
| `TLS_AES_128_GCM_SHA256`       | Default in most deployments         |
| `TLS_AES_256_GCM_SHA384`       | Stronger encryption                 |
| `TLS_CHACHA20_POLY1305_SHA256` | Software-optimized, good for mobile |

The first packets of every HTTP/3 connection use AES-128-GCM with keys that anyone can compute, as QUIC requires (RFC 9001 section 5.2). For everything after them, Ferric uses the suites of the host here too.

TLS 1.2 suites such as `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` are a configuration error.

## TLS protocol version

Ferric negotiates TLS 1.3 only, because the post-quantum key exchange groups exist only in TLS 1.3. No directive changes this.

## Client certificate authentication (mTLS)

| Directive              | Value                          | Default  | Description                                                  |
| ---------------------- | ------------------------------ | -------- | ------------------------------------------------------------ |
| `client_auth`          | `[bool]`                       | `false`  | Turn client certificate authentication on or off. The other settings need it. |
| `client_auth_required` | `[bool]`                       | `true`   | Require a valid client certificate when mTLS is enabled.      |
| `client_auth_ca`       | path, `system`, or `webpki`    | none     | Source of trusted CA certificates for client verification. Required with `client_auth`. |
| `client_auth_crl`      | path                           | none     | PEM file with the certificate revocation lists (CRLs) of these CAs. See [Revoke client certificates](#revoke-client-certificates). |

`client_auth_ca` accepts these values:

- A file path loads the CA certificates in that PEM file.
- `system` uses the OS root store. It requires the `native-certs` feature.
- `webpki` uses the Mozilla root bundle.

`client_auth_ca` has no default. When `client_auth` is on without it, `ferric validate`, startup and reload report an error. A host without a `tls` directive uses the settings, and so the CA, of the block that supplies its TLS. A host with its own `tls` directive and `client_auth` needs a `client_auth_ca` in it.

With `system` and `webpki`, any holder of a client certificate from a public CA can connect. Use the file of your private CA unless you want that.

```ferric
api.example.com {
    tls {
        provider manual
        cert /etc/ssl/api.example.com/cert.pem
        key /etc/ssl/api.example.com/key.pem

        cipher_suite TLS_AES_256_GCM_SHA384
        cipher_suite TLS_CHACHA20_POLY1305_SHA256

        ecdh_curve x25519mlkem768
        ecdh_curve secp256r1mlkem768

        client_auth
        client_auth_ca /etc/ssl/internal-ca/ca-bundle.pem
    }
}
```

Client certificate verification uses the same trust model as server-side TLS. The client chain must validate against the configured CA roots.

A `client_auth_ca` file can hold multiple CA certificates. Ferric loads all of them into the trust store.

The file can also hold certificates of CAs that issue Merkle Tree Certificates; see [Trust a Merkle Tree CA](#trust-a-merkle-tree-ca).

Ferric chooses the TLS settings during the handshake, from the server name (SNI) that the client sends. The request then names its own host, and one connection can carry requests for several hosts. A host without `client_auth` is served on any of these connections. A host with `client_auth` is served only when the handshake used the same settings: any difference in `client_auth`, `client_auth_required`, `client_auth_ca` or `client_auth_crl` counts, but two `client_auth_ca` files with the same CA certificates are equal. Otherwise Ferric answers `421 Misdirected Request` and does not process the request. Browsers and other clients that support this status open a new connection for the host. A request for a hostname that no host block covers also gets `421` on a connection whose handshake asked for a client certificate. The error log names the host, the client certificate that it asks for, the block that says so, and what the connection did instead (`error.type` is `client_auth_mismatch`).

Every new connection to a host with `client_auth` does a full TLS handshake, so that Ferric checks the client certificate each time. [Session tickets](/docs/configuration/security/session-tickets#hosts-with-client-certificates) are not used there.

A host without `client_auth` never sees a client certificate. When the connection has one for another host, [`mtls.cn`](/docs/configuration/fundamentals/conditionals#client-certificate-name) is empty there, because the certificate was checked against the CA of the other host.

`client_auth` needs TLS to end at Ferric, because Ferric checks the certificate in its own TLS handshake. A host with `client_auth` is never served over plain HTTP, on a TCP port or a Unix socket. Ferric redirects such requests to HTTPS as usual (see [HTTPS redirect](/docs/configuration/server/host#https-redirect)). When no redirect applies, for example with `https_redirect false` or when a [trusted proxy](/docs/configuration/server/host#behind-a-proxy-that-ends-tls) sends `X-Forwarded-Proto: https`, it answers `421`. Only ACME HTTP-01 challenges still work over plain HTTP. If a proxy in front of Ferric ends TLS, check client certificates in that proxy instead, or let it pass the TLS connection through.

All of this applies to HTTP/3 as well as to HTTP/1.1 and HTTP/2. A browser may be unable to send client certificates over HTTP/3. With `client_auth_required true`, its handshake over HTTP/3 then fails, and it can go on over TCP. With `client_auth_required false`, it would silently become a client without a certificate. So Ferric does not advertise HTTP/3 (`Alt-Svc`) in the responses of a host with an optional client certificate. Clients that use HTTP/3 without this header still can.

### Revoke client certificates

Without `client_auth_crl`, Ferric accepts a client certificate until it expires, also when its CA has revoked it. With the directive, Ferric checks the lists in the file:

```ferric
api.example.com {
    tls {
        provider manual
        cert /etc/ssl/api.example.com/cert.pem
        key /etc/ssl/api.example.com/key.pem

        client_auth
        client_auth_ca /etc/ssl/internal-ca/ca-bundle.pem
        client_auth_crl /etc/ssl/internal-ca/crl.pem
    }
}
```

Ferric refuses the handshake in these cases:

- The certificate is on the list of the CA that issued it.
- The file has no list from that CA.
- The list has expired: the time in its `nextUpdate` field has passed. Publish a new list before then, or no client can connect.

This also applies to every intermediate CA certificate between the client certificate and the CA in `client_auth_ca`. The file therefore needs a list from each CA that issued a certificate in the chain. Put one current list per CA in the file, one after the other. Ferric doesn't download lists. A list from a CA with a `keyUsage` extension counts only if the extension allows signing CRLs (`cRLSign`). Delta CRLs and indirect CRLs are not supported.

The file must be in PEM format. To convert a list in DER format:

```bash
openssl crl -inform DER -in crl.der -out crl.pem
```

Ferric checks for a changed file at each handshake that brings a client certificate, so a new list needs no reload. Write it to a temporary file in the same directory and rename that over the old one, so that Ferric never reads half a file. If Ferric can't use the changed file, it logs an error and keeps the lists it read before, until they expire. At startup and on a reload, a file that it can't use is an error.

A new list doesn't close connections that are already open. To cut off a client at once, restart Ferric after you publish the list.

### Which `client_auth` applies to a host

A host block with a `tls` directive uses the `client_auth` settings in it. For other host blocks, Ferric uses the settings of the block that supplies their TLS:

- A block without a port, such as `app.example.com`, uses the settings that it has on the default HTTPS port. These come from a less specific block there, such as `*`, `*:443` or a block for the IP address that the client connected to, or from the global block. They also count for plain HTTP. If a less specific block has `client_auth`, the host doesn't get an automatic certificate, because that would open it to clients without a certificate.
- A block with a port, such as `app.example.com:8443`, uses those of a less specific block on the same port, such as `*:8443`, `192.0.2.2:8443` or, on a default port, `*`. The global `tls` directive does not apply to it.
- A block for a hostname on one IP address, which only JSON configurations can have, comes before the block for the same hostname on every address. Its own `tls` directive for the HTTPS port decides for its content on both default ports. If that directive is public, so is the content of the block on this address, also over plain HTTP.
- On a `unix` socket, which serves the blocks of all ports, a less specific block for any port and the global block count.

A request must satisfy the settings of the hostname that it names and those of the block that answers it. They differ when the hostname has a block for the HTTPS port only. With `*:443 { tls { ... client_auth } }`, `* { root /srv/www }` and a public `www.example.com:443`, plain HTTP requests for `www.example.com` are answered by `*`, so they are redirected to HTTPS or get `421`, like those for any other hostname. To serve the host over plain HTTP too, give it a block of its own there, such as `www.example.com:80 { tls false }`. [`mtls.cn`](/docs/configuration/fundamentals/conditionals#client-certificate-name) and the [cache](/docs/configuration/content/cache#client-certificates) only use the certificate if the answering block asks for the same one as the hostname. The log message for `421` names the answering block.

When several blocks could supply the TLS of a host without a `tls` directive, they must not take away its client authentication. Ferric refuses the configuration if the host would lose the `client_auth` of a block that covers it on every address, such as `*`, `*:443`, a wildcard name or the global block, on any address or port. The error names all such hosts and the blocks that differ. For example, a block for an IP address without `client_auth` would replace the one of `*:443` for every named host on that address:

```ferric
*:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/backend.crt
        key /etc/ssl/private/backend.key

        client_auth
        client_auth_ca /etc/ssl/internal-ca/ca-bundle.pem
    }
}

# Without this `tls` directive, the configuration is refused.
app.example.com {
    tls {
        provider manual
        cert /etc/ssl/certs/backend.crt
        key /etc/ssl/private/backend.key

        client_auth
        client_auth_ca /etc/ssl/internal-ca/ca-bundle.pem
    }
}

192.0.2.2:443 {
    tls {
        provider manual
        cert /etc/ssl/certs/backend.crt
        key /etc/ssl/private/backend.key
    }

    location /healthz {
        status 200
    }
}
```

The same applies to a wildcard name such as `*.example.com` that differs from `*`, and to the global block. The solution is a `tls` directive in the host block itself, with a `provider`: `tls { provider acme }` or `tls { provider local }` for a public host, or one with `client_auth` for a protected host. A more specific block that adds `client_auth`, such as `*.internal.example.com` next to a public `*`, is accepted, because the hosts under it need the certificate everywhere.

The rule also covers the `*` block. With `*:443 { tls { ... client_auth } }`, `* { root /srv/www }` and the block for `192.0.2.2:443` above, plain HTTP on `192.0.2.2` would serve `/srv/www` without a certificate, so Ferric refuses this too. Put the `tls` directive with `client_auth` in the `*` block, without a port.

`client_auth` in a block for an IP address protects that block. It covers other hosts only where they have no TLS of their own:

- A host that is public on every address, such as `app.example.com` with an automatic certificate or `localhost` next to `127.0.0.1`, stays public on this address too. The same goes for a host that only has a block for a plain HTTP port, such as `app.example.com:80`, which is then public on the other addresses. Ferric accepts this, and warns that the `client_auth` of the address doesn't protect the host. A `tls` directive in the host block, or `tls false` for plain HTTP, states what you want and removes the warning.
- If a host would need the certificate on one address but not on another, Ferric refuses the configuration. This happens with two IP addresses that have different settings, and for a host such as `app.example.com:8443` that has no certificate of its own.

Ferric treats all loopback addresses as one, so blocks for `127.0.0.1` and `[::1]` on one port need the same `client_auth` settings.

A `tls` directive in a block for an IP address, or in any other block, also decides for the directives that the block inherits from `*`. In the example, a `status` directive with a `body` in the `*:443` block would answer without a client certificate on `192.0.2.2`, for every hostname without a block. `proxy`, `root` and other [host-isolated directives](/docs/configuration/fundamentals/syntax#inheritance) are not inherited. Ferric accepts such a block for an IP address, but warns if it lets more clients in than a `*` block that has other directives. For a health check without a certificate, use a host block with its own hostname, and keep inherited directives that need the certificate out of `*`. Ferric reports these warnings on start, on reload, and in `ferric validate` and `ferric doctor`.

To serve a host without a client certificate next to such a block, give it a `tls` directive of its own without `client_auth`. `tls false` does the same for plain HTTP.

Blocks of one host with different ports are separate: `app.example.com:80` can be public while `app.example.com:443` has `client_auth`. This is different when the host also has a block without a port, because its directives apply on both default ports.

When Ferric merges several blocks of one host, all `tls` directives in them must have the same `client_auth` settings, and `tls false` counts as no `client_auth`. Otherwise Ferric refuses the configuration and names both blocks, because content of one block could be served by the rules of the other. Ferric merges a block without a port with those for the default HTTP and HTTPS ports, and on a `unix` socket the blocks of all ports. To serve public content next to protected content, use a different hostname.

Ferric also refuses a configuration if `client_auth` in it would silently not protect content:

- **The global block has `client_auth`, and a block with a port has no `tls` directive**: the global directive doesn't apply to `app.example.com:443`, `*:80` or `*:8080`, so their content would be open. The error names each such block. Give it `tls { ... client_auth }`, or state that it is public, with `tls false` for plain HTTP or for example `tls { provider acme }`. A block with a port is accepted without a `tls` directive if less specific blocks on that port already give it the same `client_auth`. If Ferric was built without ACME, it can refuse a block for the HTTPS port only when it loads the configuration, and `ferric validate` doesn't report it. This happens if the host also has a block without a port, because that block is not served over HTTPS then.
- **A block without a port and without a `tls` directive has different `client_auth` settings on the two default ports**: with `app.example.com { root /srv/app }` and `app.example.com:80 { tls { ... client_auth } }`, `/srv/app` would need a certificate on port 80, but not on port 443, where the host has an automatic certificate. The error names the blocks. Put the `tls` directive in the block without a port.
- **A `tls` directive is in a `location`, `if`, `if_not` or `handle_error` block**: TLS starts before Ferric knows the path and the rest of the request, so the directive has no effect there, at any depth. Give the content that needs a client certificate a host block of its own, such as `admin.example.com { tls { ... client_auth } }`. This applies to any `tls` directive, also in the global block.
- **`client_auth_ca` or `client_auth_required true` is set without `client_auth`, or `client_auth` is in a `tls false` block**: Ferric would ask for no certificate. Add `client_auth`, or remove `false`. To turn client certificates off for a while and keep the other settings, write `client_auth false`.
- **`client_auth_ca` has several different values, or is set several times with different values**: only one of them counts. With `client_auth_ca webpki` in a shared snippet that is used after `client_auth_ca /etc/ssl/ca.pem`, Ferric would accept a certificate from any WebPKI CA. To trust several private CAs, put their certificates in one file. Identical values are accepted, and so are different ones after `client_auth false`.
- **`client_auth_ca` has no value, an empty one or one that is not text, or uses a variable that is not set**: Ferric doesn't replace it with a public trust store. `{{env.NAME}}` must be set in the environment of the server, and also in the one where you run `ferric validate`. `client_auth` and `client_auth_required` only accept `true` and `false`, or no value for `true`.
- **The global block has several `tls` directives with different `client_auth` settings**: only the last one applies.

These settings also take only one value. If one of them is in the same block again with another value, Ferric refuses the configuration, because only one of them counts. A `tls` block can therefore not override a value from a snippet, so take such a value out of the snippet:

- in `tls`: `provider`, `cert`, `key`, `client_auth`, `client_auth_required`, `ocsp`, `ticket_keys`, `no_verification`, `on_demand`, `on_demand_ask`, `on_demand_ask_auth` and `on_demand_ask_no_verification`
- in `ticket_keys`: `file`, `auto_rotate`, `rotation_interval` and `max_keys`

The `system` trust store includes every OS-trusted root CA. Use it only when you want to accept client certificates from any publicly trusted CA, which is rarely right for mTLS. For internal mTLS, use a private CA and point `client_auth_ca` at the CA bundle file.

> [!tip]
> If client certificate handshakes fail:
>
> - Verify that the client certificate chain validates against the CA in `client_auth_ca`.
> - Check that the CA certificate file is valid PEM and has not expired.
> - With `client_auth_ca system`, check that the OS trusts the issuing CA.

## Metrics

| Metric                             | Type  | Attributes                                                                        | Description                                  |
| ---------------------------------- | ----- | --------------------------------------------------------------------------------- | -------------------------------------------- |
| `ferric.tls.certificate_not_after` | Gauge | `ferric.host`, `ferric.tls.provider` (provider name), `crypto.certificate.serial_number` | Certificate `notAfter` as Unix epoch seconds |

## See also

- [ACME automatic TLS](/docs/configuration/security/acme)
- [TLS session ticket keys](/docs/configuration/security/session-tickets)
- [Encrypted Client Hello](/docs/configuration/security/ech)
- [OCSP stapling](/docs/configuration/security/ocsp)

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

- `client_auth` with public trust store: Using `system` or `webpki` roots for mTLS client authentication trusts any certificate from the public PKI. Use a private CA bundle file for mTLS instead.
- `client_auth_required false`: This setting allows unauthenticated connections. If possible, deny unauthenticated connections for better access control.
- `ocsp` disabled: OCSP stapling improves TLS privacy, performance, and revocation behavior. Keep it enabled.
- `ticket_keys` with `client_auth`: The keys have no effect, because sessions are not resumed on such a host. Remove `ticket_keys` there.
- `ticket_keys` without `auto_rotate`: Session ticket keys should rotate automatically in production to limit the impact of key compromise.
- `ticket_keys.max_keys` outside 2-5: The optimal range keeps enough old keys for rotation without interruption and without excessive retention.
- `ticket_keys.rotation_interval` longer than 24h: Rotate session ticket keys every 12-24 hours in production.
