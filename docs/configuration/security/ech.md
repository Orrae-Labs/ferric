---
title: "Configuration: Encrypted Client Hello"
description: "Hide the name of the requested host from the network with Encrypted Client Hello (ECH), its key file, and the HTTPS record in the DNS."
---

At the start of a TLS connection, a client normally sends the name of the host in the clear, so everyone on the network sees which site it visits. With Encrypted Client Hello (ECH, [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849)), the client encrypts this name with a public key of the server, and sends a public name in the clear in its place.

ECH is off by default. It needs two things: the global `ech` directive, and the public keys in the HTTPS records of your hosts in the DNS. It works over TCP and HTTP/3, and with every TLS provider.

## Turn it on

```ferric
{
    ech public.example.com {
        file /var/lib/ferric/ech.pem
    }
}

public.example.com {
    root /srv/public
}

secret.example.com {
    root /srv/secret
}
```

| Directive                 | Where        | Description                                                                      |
| ------------------------- | ------------ | -------------------------------------------------------------------------------- |
| `ech <public_name>`       | Global block | Turns ECH on for all hosts. The public name is what the network sees.            |
| `file <path>`             | `ech`        | The file with the keys. Required. Ferric creates it with new keys if it is missing. |

Both values accept environment variable interpolation. If `ech` is there several times, the last one counts.

Give the public name a host block with a certificate that browsers trust. A client whose keys are out of date connects to this name to get the current keys, and the connection fails if the certificate isn't valid for it. Ferric logs a warning if no host serves the public name over TLS.

Choose a public name that may be known to everyone, and use it for all your hosts: the more hosts share it, the less it tells.

## Publish the keys in the DNS

At each start and reload, Ferric logs the value for the DNS:

```text
Encrypted Client Hello is on with the public name public.example.com. Clients use it for a host whose HTTPS record in the DNS has the parameter ech=BTr+DQ...
```

Add an HTTPS record ([RFC 9848](https://www.rfc-editor.org/rfc/rfc9848)) with this `ech` parameter for each host whose name you want to hide:

```text
secret.example.com. 300 IN HTTPS 1 . alpn="h3,h2" ech="BTr+DQ..."
```

- For a host on another port than 443, the name of the record starts with the port, such as `_8443._https.secret.example.com.`.
- List only the protocols in `alpn` that the host serves. If the host has an HTTPS record already, add `ech` to it.
- The value is about 1,800 characters long, because the post-quantum key is large. DNS servers send such an answer over TCP. If your DNS provider refuses the value because of its length, you can make a key file with an X25519 key only; see [Key file format](#key-file-format).
- Before you turn ECH off, remove the `ech` parameter from the records and wait until their time to live is over. Otherwise, clients that still have the keys need one more connection, and fail if no host has a certificate for the public name.

Ferric doesn't write these records itself.

## What ECH hides

ECH hides the name in the TLS handshake, and nothing else:

- The name is also in the DNS query of the client, so ECH only helps clients that use encrypted DNS, such as DNS over HTTPS.
- The network still sees the IP address of the server. If only one host is on that address, the address tells its name.
- The length of the certificates could tell the host, so Ferric adds padding to the handshake of a connection with an encrypted name: up to the next multiple of 4096 bytes over TCP, and full packets over HTTP/3. Hosts can still be told apart if their certificates need a different number of these blocks, or by the size of their responses.
- If a proxy or load balancer in front of Ferric ends TLS, ECH has to be set up there. The directive has no effect on connections without TLS.
- Clients without ECH support, or without the HTTPS record, send the name in the clear and are served as before.

## Encryption methods

Ferric has two methods, and creates one key for each:

| Method   | Key exchange               | Used by                                                       |
| -------- | -------------------------- | ------------------------------------------------------------- |
| `X-Wing` | X25519 and ML-KEM-768      | Clients that support post-quantum ECH. It comes first in the DNS value. |
| `X25519` | X25519                     | All other clients. The standard requires it, and current browsers have nothing else. |

> [!important]
> With the X25519 method, someone who records the traffic today can find out the name of the host later with a quantum computer. This concerns only the name and the other content of the first message. The key exchange of the connection itself is [post-quantum](/docs/configuration/security/tls#post-quantum-key-exchange) in both cases, so the requests and responses stay protected.

## Change the keys

Ferric keeps the keys until you change them. Someone who gets hold of a private key can decrypt all names that were encrypted with it, also in earlier recordings.

To change the keys, put new ones in front of the old ones, so that clients with the old DNS record are still served without a detour:

1. Rename the key file, and reload Ferric. It creates a new file with new keys.
2. Append the content of the old file to the new one, and reload Ferric again.
3. Update the HTTPS records with the new value from the log.
4. After the time to live of the old records is over, remove the old keys from the end of the file and reload Ferric.

Between steps 1 and 2, clients with the old keys need one more connection: Ferric sends them the new keys with the certificate of the public name, and they try again.

## Key file format

The file has a private key in PEM format, followed by an `ECHCONFIG` block with its public configuration, once for each key. The first key of each method is the current one, which Ferric puts into the DNS value and sends to clients. The order of the methods in the file is the order of preference. The other keys only decrypt.

- An X25519 key is a `PRIVATE KEY` block in PKCS#8 format. A file with a single X25519 key has the format of [RFC 9934](https://www.rfc-editor.org/rfc/rfc9934), so you can use one from another program.
- An X-Wing key is an `X-WING EXPANDED PRIVATE KEY` block, with the expanded ML-KEM-768 key of FIPS 203 and the X25519 key. This is a format of Ferric. Other programs can't read it.

Several servers can share the file, for example behind a load balancer. If it is missing, one of them creates it, and the others wait for up to 5 seconds. All servers behind the same DNS name need the same keys. Ferric creates the file so that only its own user can read it, and reads it only at a start and reload.

## See whether clients use it

The attribute `ferric.tls.ech` of the metric `ferric.tls.handshake.total` tells for each successful handshake over TCP or a Unix socket whether Ferric `accepted` the encrypted name. See [TLS metrics](/docs/configuration/observability/metrics#tls-metrics).

## Errors

Ferric never goes on without ECH if it can't use the settings. These are errors:

- `ech` without a value, with several, or with one that is not a host name, such as an IP address or a wildcard.
- `ech` without `file`, or a `file` that is empty, not text, or uses a variable that is not set.
- A key file that can't be created or read, has no keys, or has a key without its `ECHCONFIG` block, with one that doesn't belong to it, or of another kind.
- Current keys for another public name. The name is part of the keys, so use a new file if you change it.
- `ech` in a FIPS build. The standard requires X25519, which FIPS doesn't approve for this purpose.

## See also

- [Security and TLS](/docs/configuration/security/tls)
- [TLS session ticket keys](/docs/configuration/security/session-tickets)
- [FIPS builds](/docs/use-cases/https/fips)
