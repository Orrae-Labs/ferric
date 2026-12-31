---
title: "Configuration: ACME automatic TLS"
description: "Automatic certificate issuance and renewal through ACME, with HTTP-01, TLS-ALPN-01, and DNS-01 challenges."
---

Ferric obtains and renews certificates from ACME CAs such as Let's Encrypt. Issuance runs at startup (eager mode) or on the first handshake for a hostname (`on_demand`). Ferric caches certificates in memory and on disk, and renews them before they expire.

| Challenge                  | How it works                                                              | Requirement                          |
| -------------------------- | ------------------------------------------------------------------------- | ------------------------------------ |
| `http-01` (default)        | Ferric serves a token at `/.well-known/acme-challenge/`.                  | Port 80 reachable by the CA.          |
| `tls-alpn-01`              | Ferric answers the handshake with a self-signed `acme-tls/1` certificate. | Port 443 reachable. No wildcards.     |
| `dns-01`                   | Ferric creates a `_acme-challenge.<domain>` TXT record.                   | A DNS provider. Supports wildcards.   |

> [!note]
> When Ferric creates the ACME account, it agrees to the terms of service of the certificate authority for you. If you use the `acme` provider, also through the automatic TLS default, you accept these terms: those of Let's Encrypt, or of the CA that you set with `directory` and `fallback`. Read them first. To use no ACME CA, choose another TLS provider, or set `tls false` for the host.

Ferric enables ACME automatically for public hosts:

```ferric
example.com {
    # Automatic TLS is enabled by default, no explicit TLS directive needed
}
```

## Challenge types

### HTTP-01

Ferric listens on port 80 and serves `/.well-known/acme-challenge/<token>`. The CA must reach port 80 to validate the challenge.

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
    }
}
```

### TLS-ALPN-01

Ferric responds with a self-signed certificate when the CA connects with the `acme-tls/1` ALPN protocol. It needs no extra port. The server must be reachable on port 443. This challenge does not support wildcard domains.

Set it with `challenge tls-alpn-01`. It also works for an IP address, for which the ACME server connects with the reverse DNS name as the hostname (RFC 8738).

### DNS-01

Ferric creates a TXT record through a DNS provider. This is the only challenge type that supports wildcard certificates.

```ferric
*.example.com {
    tls {
        provider acme
        challenge dns-01
        contact admin@example.com
        dns {
            provider cloudflare
            api_key "EXAMPLE_API_KEY"
        }
    }
}
```

The `dns` block must name a `provider` and supply its credentials. See [DNS providers](/docs/configuration/security/dns-providers) for the supported providers and their directives.

After creating the record, Ferric queries every address of the zone's authoritative nameservers every 2 seconds. It asks the CA to validate as soon as all of them serve the record, or after 60 seconds at most. If Ferric cannot resolve the zone's nameservers, for example for a private zone, it waits the full 60 seconds. Ferric sends these queries from its own network, so with anycast nameservers it only sees the sites nearest to it.

> [!note]
> If the log shows `DNS-01 record for ... isn't served by all authoritative nameservers after 60 seconds`, the provider is slow to publish, or Ferric cannot query the nameservers directly. Check that outbound DNS is allowed. Ferric requests validation anyway. If validation fails, it retries on later cycles.

## Options

| Parameter                       | Type                               | Default                                                                       | Description                                           |
| ------------------------------- | ---------------------------------- | ----------------------------------------------------------------------------- | ----------------------------------------------------- |
| `provider`                      | `acme`                             | none                                                                          | Must be `acme`.                                       |
| `challenge`                     | `http-01`, `tls-alpn-01`, `dns-01` | `http-01`                                                                     | ACME challenge type.                                  |
| `contact`                       | `<string>`                         | none                                                                          | Email for the ACME account.                           |
| `directory`                     | `<string>`                         | Let's Encrypt production                                                      | ACME directory URL.                                   |
| `profile`                       | `<string>`                         | none                                                                          | ACME profile name (optional).                         |
| `eab`                           | `"<key-id>" "<hmac>"`              | none                                                                          | External Account Binding.                             |
| `cache`                         | `<string>`                         | `/var/cache/ferric-acme` if on Unix and writable, otherwise platform data dir | Path for file-based certificate caching.              |
| `save`                          | `<cert> [key]`                     | none                                                                          | Save the certificate, and optionally the key, to disk. |
| `post_obtain_command`           | `<string>`                         | none                                                                          | Command to run after certificate issuance.            |
| `no_verification`               | `<bool>`                           | `false`                                                                       | Skip ACME directory TLS verification. Without it, Ferric trusts the CA certificates of the operating system, or those of Mozilla if the system has no store.                 |
| `on_demand`                     | `<bool>`                           | `false`                                                                       | Issue certificates on the first handshake.            |
| `on_demand_ask`                 | `<string>`                         | none                                                                          | Approval endpoint URL.                                |
| `on_demand_ask_auth`            | `<string>`                         | none                                                                          | Authorization header for the approval endpoint (optional). |
| `on_demand_ask_no_verification` | `<bool>`                           | `false`                                                                       | Skip TLS verification for the approval endpoint.      |
| `fallback`                      | `{ ... }`                          | none                                                                          | Fallback provider block (repeatable).                 |
| `merkle_tree`                   | `{ ... }`                          | none                                                                          | Also order a [Merkle Tree Certificate](#merkle-tree-certificates). |
| `key_algo`                      | `<string>`                         | `PKCS_ECDSA_P384_SHA384`, or `PKCS_RSA_SHA256` when `key_size` is set          | Key algorithm for certificate signing.                |
| `key_size`                      | `<int>`                            | `3072` for RSA algorithms                                                     | RSA key size in bits: `2048`, `3072`, `4096`. RSA algorithms only. |

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com

        directory https://acme-v02.api.letsencrypt.org/directory
        cache /var/cache/ferric-acme

        save /etc/ssl/certs/example.com.pem /etc/ssl/private/example.com.pem
        # `post_obtain_command` arg is a script/binary name + args, separated by spaces.
        post_obtain_command /var/lib/post_obtain_command.sh

        key_algo PKCS_ECDSA_P521_SHA512

        ocsp
    }
}
```

### Supported key algorithms

| Identifier               | Description                                  |
| ------------------------ | -------------------------------------------- |
| `PKCS_ECDSA_P256_SHA256` | ECDSA P-256 with SHA-256 (deprecated)        |
| `PKCS_ECDSA_P384_SHA384` | ECDSA P-384 with SHA-384                     |
| `PKCS_ECDSA_P521_SHA256` | ECDSA P-521 with SHA-256                     |
| `PKCS_ECDSA_P521_SHA384` | ECDSA P-521 with SHA-384                     |
| `PKCS_ECDSA_P521_SHA512` | ECDSA P-521 with SHA-512                     |
| `PKCS_ED25519`           | Ed25519 (deprecated)                         |
| `PKCS_ML_DSA_44`         | Post-quantum ML-DSA-44                       |
| `PKCS_ML_DSA_65`         | Post-quantum ML-DSA-65                       |
| `PKCS_ML_DSA_87`         | Post-quantum ML-DSA-87                       |
| `PKCS_RSA_SHA256`        | RSA with SHA-256                             |
| `PKCS_RSA_SHA384`        | RSA with SHA-384                             |
| `PKCS_RSA_SHA512`        | RSA with SHA-512                             |
| `ECDSA`                  | Alias for `PKCS_ECDSA_P384_SHA384`           |
| `RSA`                    | Alias for `PKCS_RSA_SHA256`                  |

NIST has [deprecated](https://csrc.nist.gov/projects/crypto-transitions/timelines) P-256 and Ed25519 and disallows them for new signatures after 2027. RSA and the larger curves are deprecated after 2028. The ACME server decides which algorithms it accepts.

### Account key

Ferric signs its requests to the ACME server with an account key, apart from the key of the certificate. The account key is always ECDSA P-384 (`ES384`), and `key_algo` does not change it. A server that does not accept `ES384` refuses the account with `badSignatureAlgorithm`. The thumbprint of the key in challenge responses is SHA-256, as RFC 8555 requires.

Ferric does not use an `account_<hash>` file whose key is of another type: provisioning fails with `the ACME account key is not an ECDSA P-384 private key in PKCS#8`. Remove the file, and Ferric registers a new account.

## Modes

### Eager mode

Eager mode obtains certificates at startup, before client traffic arrives. Ferric uses it unless `on_demand` is set. It fits static configurations where you know every domain name in advance.

### On-demand mode

On-demand mode issues a certificate during the first TLS handshake for a hostname. Use it for wildcard domains, multi-tenant hosting, or domains you do not know at startup.

### Approval endpoint

To prevent abuse, configure an approval endpoint. Before issuing a certificate, Ferric sends an HTTP GET request to the endpoint with `?domain=<sni>`. A `200` response authorizes issuance. Ferric asks the endpoint of the host block that matches the handshake, and the certificate serves only that host block.

```ferric
*.example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
        on_demand
        on_demand_ask https://internal-api.example.com/check-cert
    }
}
```

## Certificate caching

Ferric writes certificates and account data to a file cache by default. On Unix it uses `/var/cache/ferric-acme` when that directory exists and is writable. Otherwise it uses the platform data directory. Without a writable location, the cache stays in memory and does not survive a restart.

Ferric treats only a missing file as a missing entry. If it cannot read an existing account or certificate file, for example because of its permissions or a network file system that is down, provisioning fails with an error that names the file. Ferric does not register another account or order another certificate in that case. A corrupt account or certificate file is replaced, and the log says so. Ferric never replaces a corrupt `hostname_<hash>` file, because it would lose the hostnames in it. Repair or remove such a file yourself.

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
        cache /var/cache/ferric-acme
    }
}
```

### Cache layout

```text
/var/cache/ferric-acme/
├── account_<hash>          # ACME account credentials
├── certificate_<hash>      # Certificate chain + private key (JSON)
├── hostname_<hash>         # Hostnames of an on-demand host block
├── challenge_http_<hash>   # Shared HTTP-01 challenge (distributed mode)
├── challenge_tls_<hash>    # Shared TLS-ALPN-01 challenge (distributed mode)
└── lock_certificate_<hash> # Provisioning lockfile (distributed mode)
```

### Cache keys

- Account cache key: hash of `contact emails + directory URL`.
- Certificate cache key: hash of `sorted domains + profile name + key_algo + key_size`.
- Challenge keys: hash of the challenge `token` (`challenge_http_*`) or identifier (`challenge_tls_*`).
- Lock keys: `lock_` plus the paired `certificate_*`, `account_*`, or `hostname_*` key, so `ls lock_*` groups all locks.

## Distributed cache

Point every Ferric instance at the same shared `cache` directory (NFS, EFS, or CephFS) to run ACME behind a load balancer. Use the file cache settings above and give every node the same path.

- Challenge sync: the node that creates an order publishes `challenge_http_*` or `challenge_tls_*` files with a 15-minute TTL. Peers serve CA validation from these files when their in-memory locks miss, so validation succeeds whichever node the CA reaches.
- One order at a time: before ordering, a node takes the paired `lock_certificate_*` lockfile with an atomic create. Peers skip that cycle and pick up the resulting `certificate_*` file later. On-demand `hostname_*` appends take `lock_hostname_*` the same way.
- Self-healing locks: the holder refreshes a heartbeat every 30 seconds. A lock without a heartbeat for 5 minutes is treated as stale and broken by the next contender, which logs a warning. A configuration reload cancels an order and removes its lock at once, so the next cycle can order again. A release deletes only its own lock, never a peer's.
- Herd damping: skipped cycles return to the 10-second loop, and cycle sleeps include jitter so restarted nodes desynchronize.

All nodes need one writable `cache` path with atomic create and rename semantics and hard links, and roughly synchronized clocks. In-memory caching cannot coordinate nodes.

Challenge and key material is `0600` on Unix, but any node with cache access can read it. Restrict cache access to your Ferric hosts.

DNS-01 needs no challenge files because the TXT record is already shared. The provisioning lock still prevents duplicate orders.

To debug, run `ls lock_*`. Stuck entries show the owner as `host-pid`. Also check the `ACME lock stale, broken` and `ACME provisioning skipped, peer holds lock` log messages.

## Renewal

Ferric checks for renewal in the background every 10 seconds. It uses the ACME `renewalInfo` endpoint (RFC 9773) when available. Otherwise it falls back to half of the certificate lifetime, capped at 24 hours before expiry.

Ferric asks the `renewalInfo` endpoint at the start, after each issuance, and then as often as the ACME server requests it, between once a minute and once a day. After an error it asks again after 6 hours. It renews the certificate at a point in the suggested window that is random for each certificate, but the same for every instance and after a restart. An expired certificate is renewed at once. The order names the certificate that it replaces, which an ACME server can use to exempt the renewal from rate limits.

After a failed order, Ferric waits before the next one: 30 seconds at first, then four times as long after every failure, up to 4 hours. Each Ferric instance counts its own failures. The same delays apply when a new certificate is due for renewal as soon as it is issued, for example because the clock of the server is wrong. A configuration reload or a restart ends the wait, so reload the configuration after you have fixed the cause.

A configuration reload does not cancel an order in progress. The order finishes under the previous configuration, or is cancelled if it is still running after 5 minutes. With a file-based `cache` (the default), the reloaded configuration then installs the certificate from the cache.

The background task obtains and renews up to 4 certificates at once. Within one Ferric instance, orders that use the same ACME account create it only once. Orders that share a name run one after another, for example `example.com` and `*.example.com` in separate host blocks, because they share an `_acme-challenge` record.

> [!warning]
> `ACME certificate provisioning error: ...` means issuance failed. The message includes the affected domains. Check DNS resolution and the ACME server response. At debug log level, Ferric also logs each step: account loading, order creation, challenge solving, and certificate installation.

## External Account Binding (EAB)

Some CAs, especially enterprise or internal ACME servers, require External Account Binding. Set the key ID and HMAC secret:

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
        eab my-key-id "an-hmac-key-encoded-in-base64url"
        directory https://acme.internal.example.com/directory
    }
}
```

The HMAC secret must be base64url-encoded. An `eab` with another value, or with a variable that is not set, is a configuration error.

## Fallback providers

If the primary provider fails, Ferric tries the configured fallback providers in order. A failure can be an unreachable CA or a failed provisioning attempt.

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
        directory https://acme-v02.api.letsencrypt.org/directory

        fallback {
            directory https://acme-staging-v02.api.letsencrypt.org/directory
            contact admin@example.com
        }

        fallback {
            directory https://other-ca.example.com/directory
            eab my-key-id an-hmac-key-encoded-in-base64url
            profile my-profile
        }
    }
}
```

Each `fallback` block accepts `directory`, `contact`, `eab`, and `profile`. Without a `contact`, it uses that of the primary provider. It does not inherit the other settings, because they belong to one CA. Without a `directory`, it uses Let's Encrypt production.

## Merkle Tree Certificates

With a `merkle_tree` block, Ferric orders a second certificate for the same hostnames: a Merkle Tree Certificate ([draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/09/)). Clients that request the trust anchor of its CA get this one, and all others get the ordinary certificate. A Merkle Tree Certificate makes post-quantum signatures practical, because one signature of the CA covers many certificates.

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com

        merkle_tree {
            directory https://acme-staging-v02.api.letsencrypt.org/directory
            profile mtcshortlived
        }
    }
}
```

This example uses the staging environment of Let's Encrypt, whose certificates no browser trusts by default. Use it only for tests.

| Directive   | Default                          | Description                                                          |
| ----------- | -------------------------------- | -------------------------------------------------------------------- |
| `directory` | the CA of the `tls` block        | ACME directory URL of a CA that issues Merkle Tree Certificates      |
| `profile`   | none                             | ACME profile. A `profile` of the `tls` block does not apply here     |
| `contact`   | that of the `tls` block          | Contact email address for the account                                |
| `eab`       | that of the `tls` block, if `directory` is not set here | External account binding key ID and HMAC secret |
| `key_algo`  | `PKCS_ML_DSA_44`                 | Key algorithm. Let's Encrypt accepts no other for these certificates |
| `key_size`  | `3072` for RSA algorithms        | RSA key size in bits                                                 |

The challenge, the cache, `no_verification` and `on_demand` are those of the `tls` block. `fallback`, `save` and `post_obtain_command` apply only to the ordinary certificate.

The CA issues a standalone certificate at once. If it also offers a landmark-relative certificate, which is much smaller, Ferric asks for it until the CA has it. It then sends that one to clients that are up to date enough for it. If one of these steps fails, Ferric logs it and keeps using the certificates that it has.

If the CA does not say which trust anchors a standalone certificate belongs to, Ferric takes them from the certificate. If the CA issues an ordinary certificate, the order counts as failed, because the `directory` or the `profile` is wrong.

> [!note]
> Merkle Tree Certificates and the TLS extension that selects them are Internet-Drafts, not finished standards. They can still change, and Ferric then follows the new version.

To use certificates from other tools, see `negotiated_cert` in [Security and TLS](/docs/configuration/security/tls#certificates-for-clients-that-request-a-trust-anchor).

## Save certificates

Use `save` to write certificates for other tools or for backup:

```ferric
example.com {
    tls {
        provider acme
        challenge http-01
        contact admin@example.com
        save /etc/ssl/certs/example.com.pem /etc/ssl/private/example.com.pem
    }
}
```

With one path, the key path is the certificate path with a `.key` extension. The two paths can also be in two `save` directives. More than two in one `tls` block are a configuration error. After issuance, Ferric creates the private key file with `0600` permissions on Unix. If the file already exists, Ferric keeps its owner, group, and group permissions, and removes any access for other users. To let another program read the key, create the file in advance with the group of that program and `0640` permissions.

Ferric replaces the files, so another program never reads a part of a new one. If a path is a symbolic link, the link stays and its target is replaced. Ferric writes into the existing file only if it cannot replace it, for example because it is a mount point, or because Ferric cannot create a file with the same owner and group in that directory.

If Ferric cannot write a file or remove that access, it logs the error and does not run `post_obtain_command`. Ferric still uses the new certificate, and tries to save it again at the next reload, start or renewal.

Ferric logs a warning if `post_obtain_command` cannot be started or ends with an exit status other than `0`. It stops the command after 5 minutes, and also when Ferric itself stops.

## Verify certificates

```bash
# Check the certificate served by Ferric
echo | openssl s_client -connect example.com -servername example.com 2>/dev/null | openssl x509 -noout -subject -dates -issuer

# Verify OCSP stapling
openssl s_client -connect example.com -status -servername example.com </dev/null 2>/dev/null | grep -A 5 "OCSP response"
```

## Security

- Ferric never logs private keys or exposes them in error messages.
- When Ferric saves keys to disk, other users cannot read them on Unix. New key files get `0600` permissions.
- In on-demand mode, always configure `on_demand_ask` in production. An `on_demand_ask` that is not an `https://` or `http://` URL, or with a variable that is not set, is a configuration error. Without it, clients can request certificates for arbitrary hostnames.
- The approval endpoint must answer within 10 seconds. Ferric asks it about up to 16 hostnames at the same time. After a refusal or an error, Ferric waits one minute before it asks about the hostname again.

## Observability

The ACME background task emits log events and metrics through the configured observability pipeline.

> [!note]
> ACME log events are global-only. Ferric does not emit them through per-host observability sinks.

### Logs

| Level   | Message                                                                   | When                                    |
| ------- | ------------------------------------------------------------------------- | --------------------------------------- |
| `INFO`  | `ACME background task started with N configuration(s) for domains: ...`   | Service initialization                  |
| `INFO`  | `On-demand certificate requested for SNI <host>:<port>`                   | On-demand certificate request received  |
| `INFO`  | `On-demand certificate pre-loaded for SNI <host>:<port>`                  | On-demand certificate loaded from cache |
| `INFO`  | `ACME certificate issued for domains: ...`                                | Successful certificate issuance         |
| `INFO`  | `ACME account created for directory ..., contact: ...`                    | New ACME account registration           |
| `INFO`  | `Installed the landmark-relative Merkle Tree Certificate for ...`         | The smaller certificate is in use       |
| `WARN`  | `Failed to get the landmark-relative Merkle Tree Certificate for ...`     | Ferric keeps the standalone one and asks again |
| `INFO`  | `Post-obtain command started for ...: <cmd>`                              | Post-obtain hook execution              |
| `WARN`  | `ACME certificate provisioning error for ...: <error>`                    | Certificate issuance failure            |
| `WARN`  | `The primary ACME provider <directory> issued no certificate for ..., trying the next one: <error>` | A provider failed and a fallback is tried |
| `WARN`  | `ACME account not found on server for ..., recreating`                    | Account expired or removed on CA side   |
| `WARN`  | `Post-obtain command failed for ...: <error>`                             | Post-obtain hook error                  |
| `WARN`  | `Post-obtain command has malformed quoting for ...`                       | Post-obtain hook malformed command      |
| `WARN`  | `Failed to save ACME account cache: <error>`                              | Account cache write failure             |
| `WARN`  | `Failed to save ACME certificate cache: <error>`                          | Certificate cache write failure         |
| `WARN`  | `Failed to install the cached ACME certificate for ...: <error>`          | Unusable private key in the cache       |
| `WARN`  | `Failed to save the ACME certificate for ... to <cert> and <key>...: <error>` | `save` failure                      |
| `WARN`  | `The cached ACME <kind> "<key>" is corrupt and will be replaced: <error>` | Unusable account or certificate in the cache |
| `WARN`  | `cannot read the ACME cache file "<path>": <error>` | Cache read failure |
| `WARN`  | `Failed to cache the on-demand hostname <host>, ...: <error>` | Lock or write failure of the hostname list |
| `WARN`  | `Failed to share the ACME challenge for <host> with the other servers ...: <error>` | Challenge file write failure |
| `WARN`  | `Broke a stale ACME provisioning lock for ...`                            | Stale lockfile cleared (holder crashed) |
| `WARN`  | `Failed to acquire ACME provisioning lock for ..., proceeding without it` | Lock I/O failure, fail-open             |
| `WARN`  | `Failed to refresh the ACME lock "<path>"...: <error>` | Lockfile heartbeat failure, tried again after 30 seconds |
| `DEBUG` | `Skipping ACME provisioning for ...: a peer holds the provisioning lock`  | Contended cycle skipped (herd damping)  |
| `DEBUG` | `ACME provisioning cycle started — checking N configurations`             | Each background loop iteration          |
| `DEBUG` | `ACME account loaded from cache for ...`                                  | Account reused from cache               |
| `DEBUG` | `ACME order created for domains: ...`                                     | New order placed with CA                |
| `DEBUG` | `ACME <type> challenge initiated for ...`                                 | Challenge setup started                 |
| `DEBUG` | `ACME <type> challenge solved for ...`                                    | Challenge ready for validation          |
| `DEBUG` | `DNS-01 record created for _acme-challenge.<domain>, TTL <ttl>`           | DNS record published                    |
| `DEBUG` | `DNS-01 record for _acme-challenge.<domain> is served by all authoritative nameservers` | DNS record propagated |
| `DEBUG` | `Couldn't resolve the authoritative nameservers for _acme-challenge.<domain>, waiting out the 60-second DNS propagation delay` | Propagation not checked, fixed wait |
| `WARN`  | `DNS-01 record for _acme-challenge.<domain> isn't served by all authoritative nameservers after 60 seconds, requesting validation anyway` | Slow DNS propagation |
| `DEBUG` | `DNS-01 record cleanup completed for _acme-challenge.<domain>`            | DNS record removed                      |
| `WARN`  | `DNS-01 record cleanup failed for _acme-challenge.<domain>: <error>` | DNS record removal failed |
| `DEBUG` | `Certificate installed for ..., chain length: N`                          | Certificate loaded into TLS config      |

### Structured logs

In OTLP log records, the `summary` field acts as the log body and Ferric emits `attributes` as typed OpenTelemetry log record attributes.

| Summary                             | Level | Attributes                                                                                                                          |
| ----------------------------------- | ----- | ----------------------------------------------------------------------------------------------------------------------------------- |
| ACME background task started        | INFO  | `ferric.acme.config_count` (int), `ferric.acme.domains` (string)                                                                    |
| ACME account created                | INFO  | `ferric.acme.directory` (string): ACME directory URL, `ferric.acme.contact` (string): account email, `ferric.acme.profile` (string) |
| ACME certificate issued             | INFO  | `ferric.acme.domains` (string)                                                                                                      |
| ACME post-obtain command started    | INFO  | `ferric.acme.domains` (string)                                                                                                      |
| On-demand certificate pre-loaded    | INFO  | `tls.sni` (string), `tls.port` (int)                                                                                                |
| On-demand certificate requested     | INFO  | `tls.sni` (string), `tls.port` (int)                                                                                                |
| ACME account recreated              | WARN  | `ferric.acme.domains` (string), `ferric.acme.directory` (string)                                                                    |
| ACME certificate provisioning error | WARN  | `ferric.acme.domains` (string), `error.message` (string)                                                                            |
| ACME post-obtain command malformed  | WARN  | `ferric.acme.domains` (string)                                                                                                      |
| ACME post-obtain command failed     | WARN  | `ferric.acme.domains` (string), `error.message` (string)                                                                            |
| ACME post-obtain command empty      | WARN  | `ferric.acme.domains` (string)                                                                                                      |
| ACME account cache save failed      | WARN  | `error.message` (string)                                                                                                            |
| ACME certificate cache save failed  | WARN  | `error.message` (string)                                                                                                            |
| ACME certificate not saved | WARN | `ferric.acme.domains` (string), `error.message` (string) |
| ACME cached certificate not installed | WARN | `ferric.acme.domains` (string), `error.message` (string) |
| ACME cache entry corrupt | WARN | `error.message` (string) |
| ACME cache read failed | WARN | `error.message` (string) |
| On-demand hostname not cached | WARN | `tls.sni` (string), `error.message` (string) |
| ACME challenge not shared | WARN | `error.message` (string) |
| ACME provisioning cycle started     | DEBUG | `ferric.acme.config_count` (int)                                                                                                    |
| ACME account loaded from cache      | DEBUG | `ferric.acme.domains` (string), `ferric.acme.provider` (string)                                                                     |
| ACME order created                  | DEBUG | `ferric.acme.domains` (string)                                                                                                      |
| ACME certificate installed          | DEBUG | `ferric.acme.domains` (string), `ferric.acme.chain_length` (int)                                                                    |
| ACME challenge initiated            | DEBUG | `ferric.acme.domains` (string), `ferric.acme.challenge_type` (string)                                                               |
| ACME challenge solved               | DEBUG | `ferric.acme.domains` (string), `ferric.acme.challenge_type` (string)                                                               |
| ACME DNS-01 record created          | DEBUG | `ferric.acme.dns_challenge_domain` (string), `ferric.acme.dns_ttl` (int)                                                            |
| ACME DNS-01 record propagated       | DEBUG | `ferric.acme.dns_challenge_domain` (string)                                                                                         |
| ACME DNS-01 propagation unchecked   | DEBUG | `ferric.acme.dns_challenge_domain` (string)                                                                                         |
| ACME DNS-01 record not propagated   | WARN  | `ferric.acme.dns_challenge_domain` (string)                                                                                         |
| ACME DNS-01 record cleanup          | DEBUG or WARN | `ferric.acme.dns_challenge_domain` (string)                                                                                         |
| ACME lock stale, broken             | WARN  | `ferric.acme.domains` (string), `ferric.acme.lock_key` (string): stale lockfile cleared after heartbeat lease expiry                |
| ACME provisioning skipped           | DEBUG | `ferric.acme.domains` (string): peer holds the provisioning lock; this cycle is skipped                                             |
| ACME lock acquisition failed        | WARN  | `ferric.acme.domains` (string), `error.message` (string): lock I/O failed, provisioning proceeds without coordination               |
| ACME lock refresh failed | WARN | `error.message` (string): peers can take the lock over when no refresh succeeds for 5 minutes |
| ACME account creation failed        | WARN  | `ferric.acme.domains` (string), `ferric.acme.provider` (string), `error.message` (string)                                           |
| ACME provider failed                | WARN  | `ferric.acme.domains` (string), `ferric.acme.provider` (string), `error.message` (string)                                           |
| ACME account load/create failed     | ERROR | `ferric.acme.domains` (string), `error.message` (string)                                                                            |
| ACME order creation failed          | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| ACME authorization failed           | ERROR | `ferric.acme.domains` (string), `ferric.acme.auth_status` (string), `ferric.acme.provider` (string)                                 |
| ACME challenge type unsupported     | ERROR | `ferric.acme.domains` (string), `ferric.acme.challenge_type` (string), `ferric.acme.provider` (string)                              |
| ACME challenge ready failed         | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| ACME order readiness failed       | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| ACME CSR generation failed          | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| ACME order invalid                  | ERROR | `ferric.acme.domains` (string)                                                                                                      |
| ACME order not ready                | ERROR | `ferric.acme.domains` (string), `ferric.acme.order_status` (string)                                                                 |
| ACME finalize failed                | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| ACME certificate obtain failed      | ERROR | `ferric.acme.domains` (string), `error.message` (string), `ferric.acme.provider` (string)                                           |
| Certificate issuance denied         | ERROR | `tls.sni` (string): hostname blocked by ask endpoint                                                                                |
| Ask endpoint error                  | ERROR | `tls.sni` (string), `error.message` (string)                                                                                        |

### Metrics

| Metric                                  | Type    | Attributes                                                                        | Description                                  |
| --------------------------------------- | ------- | --------------------------------------------------------------------------------- | -------------------------------------------- |
| `ferric.acme.certificates_issued_total` | Counter | `ferric.acme.status` (`success`, `error`), `ferric.acme.challenge_type`           | Certificate issuance outcomes                |
| `ferric.acme.on_demand_requests_total`  | Counter | None                                                                              | On-demand certificate requests               |
| `ferric.acme.lock_acquired_total`       | Counter | `ferric.acme.domains`, `ferric.acme.lock_key`                                     | Provisioning locks acquired                  |
| `ferric.acme.lock_contention_total`     | Counter | `ferric.acme.domains`, `ferric.acme.lock_key`                                     | Cycles skipped, peer holds the lock          |
| `ferric.acme.lock_breaks_total`         | Counter | `ferric.acme.domains`, `ferric.acme.lock_key`                                     | Stale locks broken (crashed holder)          |
| `ferric.tls.certificate_not_after`      | Gauge   | `ferric.host`, `ferric.tls.provider` (`acme`, `acme_merkle_tree`), `crypto.certificate.serial_number` | Certificate `notAfter` as Unix epoch seconds |

## See also

- [DNS providers](/docs/configuration/security/dns-providers): all supported DNS-01 provider backends and their configuration
- [Security and TLS](/docs/configuration/security/tls): post-quantum key exchange, cipher suites, mTLS
- [TLS session ticket keys](/docs/configuration/security/session-tickets): session resumption
- [OCSP stapling](/docs/configuration/security/ocsp): OCSP response stapling
- [HTTP host directives](/docs/configuration/server/host): per-host TLS configuration

## Best practices

`ferric doctor` reports the following best-practice checks for directives on this page.

- `no_verification` for ACME directory: Only disable TLS verification for the ACME directory in testing.
- `on_demand` without `on_demand_ask`: On-demand issuance without an approval endpoint allows certificate issuance for arbitrary hostnames. Configure `on_demand_ask` to approve requests.
- `on_demand_ask_no_verification`: Only disable TLS verification for the approval endpoint on strictly internal and otherwise authenticated endpoints.
- Missing `contact`: Without an ACME account email, the certificate authority cannot send expiry or account notices.
- Non-public domain: Domains with non-public TLDs (`.local`, `.internal`, `.home`, `.lan`, `.test`, `.localhost`) or bare IP addresses are unlikely to be publicly resolvable. ACME issuance fails because the CA cannot complete domain validation. This check applies to explicit `domains` directives and to the host block hostname when you use `on_demand` TLS.
