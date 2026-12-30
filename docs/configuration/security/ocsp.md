---
title: "Configuration: OCSP stapling"
description: "Attach signed OCSP responses to the TLS handshake."
---

OCSP stapling attaches a signed OCSP response to the TLS handshake. Clients then do not contact the CA responder themselves. Ferric fetches responses in the background and refreshes them before they expire. Stapling works with every TLS provider (`manual`, `acme`, `http`, and `local`).

Clients learn revocation status without a separate request, so:

- Their browsing habits stay private from the CA.
- Handshakes avoid an extra round-trip to the responder.
- Validation still works when the responder is unreachable.

## Enable or disable stapling

Stapling is enabled by default. You do not need to configure it.

| Directive    | Effect                    |
| ------------ | ------------------------- |
| `ocsp`       | Enable stapling (default) |
| `ocsp false` | Disable stapling          |

`ocsp { enabled false }` has the same effect as `ocsp false`.

```ferric
example.com {
    tls {
        provider manual
        cert "cert.pem"
        key "key.pem"
        ocsp false
    }
}
```

When a TLS provider loads or obtains a certificate, Ferric reads the OCSP responder URL from the certificate's Authority Information Access (AIA) extension, fetches a response in the background, caches it, and staples it during handshakes. The server does not wait for the response, so handshakes in the first moments can be without one. It refreshes responses before they expire. When it cannot get a new response in time, it staples nothing after the old one has expired. If the certificate has no OCSP URL, Ferric skips stapling for that certificate without an error. A response without an expiry time (`nextUpdate`) is refused.

The CA has to sign the response itself or through a responder certificate in the response that it issued for OCSP signing. Ferric accepts RSA signatures (PKCS #1 and PSS), ECDSA and, except in FIPS builds, Ed25519. When no signature counts, `OCSP fetch failed` gives the reason for the CA and for each responder certificate.

Ferric identifies the certificate to the responder with SHA-256 (RFC 9919). It asks again with SHA-1 when the responder does not know the certificate that way, except in FIPS builds. Requests use HTTP `GET`, so that caches can answer them, and `POST` when the URL would be longer than 255 characters when the responder refuses `GET`, or when `GET` gets no complete response within 5 seconds.

A fetch may take 15 seconds in total, and a response may have up to 64 KiB. Ferric runs at most four fetches at a time for each responder, so a responder that is slow or does not answer does not delay the responses from others. Ferric stops fetching responses for a certificate when it expires, and about a minute after a renewal or a reload has replaced it.

> [!warning]
> A certificate with the OCSP Must-Staple extension (TLS Feature `status_request`, RFC 7633) requires a stapled response. Clients that enforce Must-Staple reject connections without one. Keep stapling enabled for these certificates; Ferric logs a warning when it loads one with stapling off. These clients also reject connections until the first response has been fetched, and when the responder stays unreachable until the last response has expired.

## Verify stapling

```bash
openssl s_client -connect example.com:443 -status -servername example.com </dev/null 2>/dev/null | grep -A 20 "OCSP response"
```

The output should include `OCSP Response Status: successful`.

## Observability

OCSP emits log events and metrics through the configured observability pipeline.

> [!note]
> When a fetch fails, Ferric retries with jitter. `OCSP fetch failed` names the certificate common name, or a SPKI hash prefix when the CN is unavailable. Common causes are network problems, an unavailable responder, or a certificate without an OCSP URL in its AIA extension.

### Logs

| Level   | Message                                                                | When                               |
| ------- | ---------------------------------------------------------------------- | ---------------------------------- |
| `ERROR` | `Failed to initialize HTTPS for OCSP fetching, so OCSP stapling is disabled: <error>` | HTTPS client setup failed; no OCSP responses are fetched |
| `INFO`  | `OCSP response cached for <ident> (<primary_san>), valid until <time>` | Successful OCSP fetch              |
| `DEBUG` | `OCSP fetch triggered for certificate <ident>`                         | Certificate preloaded into service |
| `DEBUG` | `OCSP stapling skipped — no OCSP URL in certificate <ident>`           | Certificate lacks OCSP URL         |
| `WARN`  | `OCSP fetch failed for <ident>: <error>`                               | Fetch error (retried with jitter)  |

### Structured logs

In OTLP log records, the `summary` field is the log body. The `attributes` are typed OpenTelemetry log record attributes.

| Summary                          | Level | Attributes                                                                                                                                                                                                                                 |
| -------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| OCSP HTTPS initialization failed | ERROR | none                                                                                                                                                                                                                                       |
| OCSP response cached             | INFO  | `ferric.ocsp.cert.subject` (string), `ferric.ocsp.next_update` (int): Unix timestamp of next update, `ferric.ocsp.cert.primary_san` (string): first SAN, `ferric.ocsp.cert.status` (`good`, `revoked`, `unknown`): certificate OCSP status |
| OCSP fetch triggered             | DEBUG | `ferric.ocsp.cert.subject` (string): certificate subject                                                                                                                                                                                   |
| OCSP stapling skipped            | DEBUG | `ferric.ocsp.cert.subject` (string), `ferric.ocsp.reason` (string): reason for skipping                                                                                                                                                    |
| OCSP fetch failed                | WARN  | `ferric.ocsp.cert.subject` (string), `error.message` (string)                                                                                                                                                                              |

### Metrics

| Metric                                   | Type      | Attributes                                                                                                                    | Description                               |
| ---------------------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| `ferric.ocsp.fetches_total`              | Counter   | `ferric.ocsp.status` (`success`, `error`, `skipped`), `ferric.host`, `ferric.ocsp.cert.status` (`good`, `revoked`, `unknown`) | Total OCSP fetch attempts per host        |
| `ferric.ocsp.fetch_duration_seconds`     | Histogram | `ferric.host`                                                                                                                 | Time to fetch OCSP response               |
| `ferric.ocsp.stapling.hit_total`         | Counter   | `ferric.host`                                                                                                                 | OCSP responses served to clients per host |
| `ferric.ocsp.cached_certificates`        | Gauge     | None                                                                                                                          | Number of certificates tracked            |
| `ferric.ocsp.certificates_with_stapling` | Gauge     | None                                                                                                                          | Certificates with valid stapled responses |

## See also

- [Security and TLS](/docs/configuration/security/tls). Cipher suites, ECDH curves, mTLS.
- [ACME automatic TLS](/docs/configuration/security/acme). OCSP stapling with ACME-obtained certificates.
- [TLS session ticket keys](/docs/configuration/security/session-tickets)
