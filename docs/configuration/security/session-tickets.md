---
title: "Configuration: TLS session ticket keys"
description: "Stateless TLS session resumption with automatic key rotation and file-backed persistence."
---

TLS session tickets let clients resume an earlier TLS session without a full handshake. This reduces latency for returning clients. Ferron reads ticket keys from a file and can rotate them automatically.

## Static keys

```ferron
example.com {
    tls {
        provider manual
        cert cert.pem
        key key.pem
        ticket_keys {
            file session_tickets.keys
        }
    }
}
```

Ferron validates the key file and enables session tickets. It loads the keys once at startup.

> [!note]
> If the key file does not exist and `auto_rotate` is off, or if Ferron can't use the file, Ferron logs a warning and uses random keys that it keeps in memory. Session tickets still work, but sessions can't be resumed after a restart or reload, or on another server.

## Automatic key rotation

```ferron
example.com {
    tls {
        provider manual
        cert cert.pem
        key key.pem
        ticket_keys {
            file session_tickets.keys
            auto_rotate
            rotation_interval "12h"
            max_keys 3
        }
    }
}
```

With `auto_rotate`, Ferron does the following:

- Creates the file with initial keys when the file does not exist. Of several servers that start on an empty shared volume, one creates the file, and the others wait for it. A start or reload waits for at most 5 seconds for each key file, no matter how many hosts use it.
- Rotates the keys every `rotation_interval`, counted from the time the key file was last written, so restarts and reloads don't put a rotation off. Each rotation adds a new key at the front of the file. If another server sharing the file has already added a newer key, Ferron uses that key instead of adding one.
- Keeps up to `max_keys` keys, the current key included, in memory and in the file. The older keys still decrypt tickets, so a ticket stays usable for `max_keys - 1` rotation intervals. Ferron tells clients that lifetime for new tickets, but at most 7 days, the limit of TLS 1.3. Without `auto_rotate`, it tells them 7 days.
- Holds a lock on the file `<file>.lock` next to the key file while it rotates the keys, so that servers and hosts that share the key file don't overwrite each other's new key. Ferron creates the lock file and leaves it there. While another server holds the lock, Ferron goes on with its current keys and tries again at the next ticket. If it still can't get the lock after another `rotation_interval`, it logs one warning. Then look for a server that hangs, or for a lock that the network file system has kept. If the file system has no locks, Ferron rotates without one and logs a warning.
- Writes each new key set to disk atomically: to a temporary file in the same directory, `.ticket-keys-*.tmp`, which then replaces the key file. If the key file is a symbolic link, Ferron replaces the file that it points to, and the link stays. The server user needs write access to the directory of that file. If the key file is missing at a rotation, Ferron creates it again with the new key. If it can't be read or written, Ferron rotates the keys only in memory and logs a warning.

> [!tip]
> Automatic rotation also works when several servers share the key file on a network volume.

> [!important]
> The lifetime is what Ferron tells the client. Ferron doesn't check the age of a ticket: it accepts each ticket whose key it still has, and a client that resumes a session gets a new ticket. Only rotation makes old tickets useless.

## Turn the key file off

`ticket_keys false { ... }` keeps the settings but doesn't use them: Ferron neither reads nor writes the key file. Session tickets still work, with random keys that Ferron keeps in memory, so sessions can't be resumed after a restart or on another server.

## Options

| Parameter           | Type         | Default | Required | Description                   |
| ------------------- | ------------ | ------- | -------- | ----------------------------- |
| `file`              | `<string>`   | none    | Yes      | Path to the ticket key file   |
| `auto_rotate`       | `[<bool>]`   | `false` | No       | Enable automatic key rotation |
| `rotation_interval` | `<duration>` | `12h`   | No       | How often to rotate keys      |
| `max_keys`          | `<int>`      | `3`     | No       | Maximum keys to retain (2-5)  |

These are configuration errors, except with `ticket_keys false`:

- `ticket_keys` without `file`, or with a `file` that is empty, not text, or uses a variable that is not set. To use random keys that Ferron keeps in memory, leave out `ticket_keys`.
- A `rotation_interval` that is not a duration, is shorter than one second, or uses a variable that is not set.
- A `max_keys` that is not a whole number, or is less than 1. Ferron uses 2 instead of 1, and 5 instead of a larger number, and logs a warning.

## Key file format

The file size must be a multiple of 80 bytes. Ferron reads at most the first 5 keys and logs a warning when the file has more. It skips a record whose name, AES key or HMAC key is all zeros, also with a warning. Each 80-byte record contains:

- 16 bytes: key name
- 32 bytes: AES-256 key for encryption and decryption
- 32 bytes: HMAC-SHA256 key for authentication

### Generate a key file

When `auto_rotate` is off, generate the keys yourself:

```bash
# Generate a single 80-byte key
openssl rand 80 > session_tickets.keys

# Generate multiple keys (for rotation support)
openssl rand 80 > session_tickets.keys
openssl rand 80 >> session_tickets.keys
openssl rand 80 >> session_tickets.keys
```

> [!important]
> Use cryptographically secure randomness to generate keys.

### Rotate keys manually

```bash
# Rotate keys, keeping some previous keys from the old file
mv session_tickets.keys session_tickets.keys.old
openssl rand 80 > session_tickets.keys
# Append truncated old file, without some oldest keys
head -c -80 session_tickets.keys.old >> session_tickets.keys

# Reload the server
sudo kill -HUP $(pidof ferron)
```

### File permissions

The key file contains secret material. Set restrictive permissions:

```bash
chmod 600 session_tickets.keys
chown ferron:ferron session_tickets.keys
```

## How rotation works

Ferron encrypts with the newest key. Older keys remain available for decryption only. At each `rotation_interval`, Ferron generates a key and discards the oldest key. `max_keys` sets how many keys the file keeps.

Ferron writes the keys to the file, so they survive a server restart.

With `rotation_interval` set to 12 hours and `max_keys` set to 3:

| Time after start | Keys    | Encryption key |
| ---------------- | ------- | -------------- |
| 0 hours          | A, B, C | A              |
| 12 hours         | D, A, B | D              |
| 24 hours         | E, D, A | E              |
| 36 hours         | F, E, D | F              |

A ticket encrypted with key A at 0 hours remains valid until 24 hours, when Ferron discards key A.

## Security considerations

- Enable `auto_rotate` in production. Regular rotation limits the effect of a compromised key.
- Rotate keys every 12-24 hours.
- Do not expose the key file. Anyone with a key can decrypt TLS sessions. Do not log keys, make the file world-readable, or commit it to version control.
- Do not use predictable key values.

## Hosts with client certificates

On a host with [`client_auth`](/docs/configuration/security/tls#client-certificate-authentication-mtls), Ferron never resumes sessions, also with `client_auth_required false`. It issues no session tickets and accepts none, also not those of hosts without `client_auth`. A resumed session would skip the check of the client certificate, so a client could stay connected after its certificate has expired.

Each new connection to such a host therefore does a full handshake. HTTP/2 and connections that stay open keep that cost low. `ticket_keys` has no effect there, and Ferron doesn't read or write its key file.

## See also

- [Security and TLS](/docs/configuration/security/tls): cipher suites, ECDH curves, mTLS
- [ACME automatic TLS](/docs/configuration/security/acme): session tickets with ACME-obtained certificates
- [OCSP stapling](/docs/configuration/security/ocsp)
