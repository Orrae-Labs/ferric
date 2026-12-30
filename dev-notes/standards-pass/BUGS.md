# Known behaviour bugs (standards pass)

Found while applying the Rust standards (rust-practices.md, doc-version 6) to the codebase. The entries below were still present after the fix commits from 409c0563 on: each one changes observable behaviour, so each needs its own `fix:` commit with docs/ and CHANGELOG.md updates and a test. Items marked FIXME also have a `// FIXME:` comment at the code.

The text comes from automated reviewers that read the code and, where a claim depends on a dependency, its source. Confidence is the reviewer's own. Verify each item before fixing it. Line numbers refer to the tree when the item was found and may have moved.

Fixed and refuted entries are deleted from this list, so the counts below only say what each batch found and fixed at first. Entries that need a security decision first are tracked outside this list. Some entries describe the same defect from different reviewers.

- Pilot: 23 found, 3 fixed.
- Batch 1: 179 found, 26 fixed.
- Batch 2: 181 found, 22 fixed.
- Batch 3: 163 found, 65 fixed.
- Batch 4: 144 found, 5 fixed.

## Batch 1

### FIXME left in code

### ferron-config-json

### ferron-doctest

### ferron-entrypoint

- `entrypoint/src/panic.rs:13` (low confidence): If location() were None, the fallback reports the location inside panic_hook as the crash site, a wrong value presented as the real one (also at lines 24-26).

### ferron-metrics-process

- `modules/metrics-process/src/linux.rs:88` (medium confidence): `std::thread::available_parallelism` replaces the `num_cpus` crate, and the rest of the workspace already uses it (core/src/runtime.rs:194, modules/http-proxy/src/connections/mod.rs:207). windows.rs:109 has the same call. This is the only use of `num_cpus` in these crates.

### ferron-passwd

### ferron-serve

## Batch 2

### FIXME left in code

- `modules/ocsp-stapler/src/fetch.rs:42`: Left in place with a FIXME. When rustls_native_certs::load_native_certs reports any error, every native certificate that did load is thrown away and only webpki-roots are used. Fixing this would change behaviour.

### ferron-admin-api

- `modules/admin-api/src/handlers/status.rs:35` (low confidence): An mtime before the epoch, which the clock cannot represent here, is reported as 0, and a client cannot tell it from a real value.

### ferron-observability-otlp

- `modules/observability-otlp/src/lib.rs:621` (medium confidence): `.ok()` discards the error. `event_sink` is the only channel through which `TracePipelineEntry::init`, `LogPipelineEntry::init` and `MetricPipelineEntry::init` report a failed transport (bad endpoint URI, bad authorization header, unsupported protocol). When this call fails, a misconfigured OTLP exporter drops all telemetry with no log line.
- `modules/observability-otlp/build.rs:38` (medium confidence): `main` already returns `BuildResult`. An expected failure (a missing submodule) is a panic instead of an error return.
- `modules/observability-otlp/src/pipeline/logs.rs:264` (medium confidence): The JoinHandle is dropped, which detaches the exporter task. A separate oneshot is hand-rolled to learn when it finishes, and wait_done's comment has to explain that an Err means 'panicked or was aborted', which the JoinHandle would report directly. Dropping a LogPipeline without cancelling the token leaves the task running with nothing able to abort it. The same pattern is in traces.rs:248 and metrics/mod.rs:857.
- `modules/observability-otlp/src/transport/http_client.rs:20` (high confidence): CertificateResult can hold loaded certs and errors at the same time. load_certs_from_paths_internal keeps going after a bad file and pushes the error, so both vectors can be non-empty (rustls-native-certs-0.8.5/src/lib.rs:159-187 pem_error/io_error push, :240-257 loop over file and dirs). The first guard arm takes any result with an error and drops every cert that did load. Failure scenario: SSL_CERT_DIR holds one unreadable or bad PEM file next to a private CA. Every native cert is discarded, only webpki-roots stay, and OTLP export to a collector signed by that private CA fails TLS verification. The only trace is a warn line.

### ferron-ocsp-stapler

- `modules/ocsp-stapler/src/fetch.rs:44` (high confidence): CertificateResult carries both certs and errors (rustls-native-certs-0.8.5/src/lib.rs:128-135; errors are per file). One unreadable file in the store throws away every native root that did load, and the code then logs 'no native root CAs available'. OCSP responders served under a private or OS-only root then fail TLS. The root_store.is_empty() error at line 75 can never fire after webpki roots are added.
- `modules/ocsp-stapler/src/fetch.rs:244` (medium confidence): A response with nextUpdate before thisUpdate is malformed (RFC 6960), but unwrap_or_default turns it into a zero validity window and the response is cached anyway.

### ferron-tls-acme

- `modules/tls-acme/src/config.rs:579` (high confidence): load_native_certs returns the certificates it loaded together with any errors (rustls-native-certs-0.8.5/src/lib.rs:130-135). This arm discards all loaded native roots when any error is present, for example one unreadable file in SSL_CERT_DIR. A private ACME CA that is trusted only through the system store then fails verification. found_any is a mut flag set inside the loop and read afterwards. `root_store.is_empty()` at line 609 can never be true because webpki roots are always added at line 603.
- `modules/tls-acme/src/resolver.rs:195` (high confidence): build_normal_config runs on every handshake (line 269) and in get_tls_config. ConfigBuilder::with_cert_resolver creates a new ServerSessionMemoryCache::new(256) for each ServerConfig (rustls-0.23.49/src/server/builder.rs:101-113). Every connection therefore gets an empty session cache, and stateful session resumption never succeeds. The builder is also cloned for each handshake.
- `modules/tls-acme/src/challenge_sync.rs:27` (medium confidence): Files shared between nodes have no version and no deny_unknown_fields. The same applies to TlsAlpn01ChallengeFile (line 34) and cache.rs:152 CertificateCacheData. A peer built against another layout decodes without error into the wrong shape. prune_expired_challenges (line 268) also relies on which shape happens to parse, and its comment calls the TLS shape a "superset", which it is not: it has no key_authorization.
- `modules/tls-acme/src/lib.rs:1052` (low confidence): GLOBAL_REGISTRY is a OnceLock (core/src/registry.rs:59). If register_modules runs again with a new registry, the set fails silently and DNS providers keep resolving against the first registry. Line 483 shows the same missing-owner pattern: `.unwrap_or_else(|| Arc::new(CompositeEventSink::new(vec![])))` silently replaces a missing event sink with a no-op.
- `modules/tls-acme/src/provision/dist_lock.rs:42` (medium confidence): The lockfile is a serialized blob shared between nodes, possibly running different versions. It has no version field and no deny_unknown_fields. A peer with another layout decodes into the wrong fields, or fails to parse and is treated as 'mid-write' and then broken after 30 s, instead of failing with a version error.
- `modules/tls-acme/src/provision/mod.rs:326` (medium confidence): When a non-last provider fails, `e` is dropped without a log. Many failure paths inside provision_certificate_inner do not log themselves: `auth?` in complete_authorizations, the `?`s in publish_challenge (challenge cert generation, DNS update_record, 'No DNS client configured'), the account-recreation `?`s in create_order, and store_and_install_certificate. When a fallback then succeeds, the primary's failure leaves no trace.
- `modules/tls-acme/src/provision/mod.rs:1016` (medium confidence): The log summary has a typo ('generatation'). At line 936 a poll_ready failure is logged as "ACME order finalization failed" / "Failed to finalize ACME order", but nothing has been finalized at that point. Both are log text that operators filter on.
- `modules/tls-acme/src/provision/cert_install.rs:144` (medium confidence): A non-zero exit status or a wait error is discarded without a log, while a spawn failure is logged. The wait has no timeout. A hung command blocks install_certified_key, so provision_certificate keeps the name locks and the heartbeating distributed lock for that certificate indefinitely. kill_on_drop is not set, so a cancelled order leaves the child running.
- `modules/tls-acme/src/provision/cert_install.rs:30` (medium confidence): The key is installed in memory before the save to save_paths. If that save fails, the function returns Err although the certificate is live. validity.rs:97 propagates the Err, so provision_certificate reports a failure for a cached certificate that was in fact installed. The function then takes the lock again (line 35-40) to read back the leaf it just wrote.
- `modules/tls-acme/src/provision/validity.rs:68` (medium confidence): The is-still-valid decision is written twice. For the loaded certificate a rasn parse failure propagates with `?`, so provision_certificate returns Err on every cycle and never renews. For the cached certificate (lines 83-91) the same failure is `unwrap_or(false)`, meaning 'renew'.
- `modules/tls-acme/src/provision/validity.rs:192` (medium confidence): When the serial cannot be read, cert_id_from_cert still builds a CertificateIdentifier with an empty serial and the ARI endpoint is queried for a bogus id. The test raw_serial_of_malformed_der_is_empty (line 271-279) pins this Default behaviour. cert_id_from_cert's `Result<_, String>` error is only consumed by `if let Ok`.

## Batch 3

### FIXME left in code

## Batch 4

### FIXME left in code

- `types/tls/src/config.rs:420`: Not in the audit list. `ocsp { enabled false }` is reported as disabled OCSP by the best-practice check, but OcspConfig::from_config ignores the nested directive and keeps stapling on. A fix would change behaviour, so it has a FIXME.

### ferron-observability

- `types/observability/src/sink_builder.rs:59` (medium confidence): A provider error is discarded with no log, and an unknown or non-string provider name is skipped silently at lines 45 to 51. If a provider fails here, that global backend simply receives no events. The five current providers always return Ok, so the error half is latent.
