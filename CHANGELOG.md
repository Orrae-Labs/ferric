# Ferric 3 change log

Ferric is the new name of this fork of Ferron 3. Entries from before the rename use the old names.

## Ferric UNRELEASED

**Not yet released**

### Added

#### Precompression utility

- **RFC 9842 dictionary deltas**: `ferron-precompress --dictionaries` writes `dcz` and `dcb` deltas of versioned assets, such as `app.3f9a1c2b.js`, against their earlier versions. `--previous <dir>` also looks in a copy of the previous build, `--max-dictionaries` limits how many versions are used, and `--check` fails on stale deltas or deltas whose header names another dictionary; it still fails when its output pipe closes early. A sidecar too large to measure on the platform is an error, not a size. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1050))

#### Static file serving

- **RFC 9842 dictionary delta serving**: the new `precompressed_dictionaries` directive serves the `dcz` and `dcb` deltas that `ferron-precompress --dictionaries` writes, over HTTPS, when the client's `Available-Dictionary` hash matches a delta. Ferron adds `Available-Dictionary`, `Sec-Fetch-Mode` and `Sec-Fetch-Site` to `Vary` and a `Use-As-Dictionary` header to versioned files, and logs why a request got no delta, such as a missing, stale or unreadable delta or a modification time that cannot be read. `If-None-Match` is compared with the selected delta's ETag, and the resulting `304` or `412` carries that ETag. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1050))

#### Dynamic compression

- **RFC 9842 dictionary compression for dynamic responses**: the new `compression_dictionary <file> <match>` directive serves a dictionary file over HTTPS with `Use-As-Dictionary`, adds a `Link: rel="compression-dictionary"` header to responses on paths the pattern matches, and compresses those responses with `dcz` or `dcb` when the client's `Available-Dictionary` hash matches. A delta's ETag carries the coding and the dictionary hash, for example `W/"v1-dynamic-dcz-<hash>"`, and is mapped back to the backend's ETag on revalidation, so a backend can answer `304 Not Modified`. Ferron logs why a request got no dictionary compression, refuses a configuration with a missing or oversized dictionary or a pattern starting with `//`, and `ferron doctor` reports a pattern that reaches outside its `location`. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1051))

#### HTTP server

- **Client certificates over HTTP/3**: hosts with `client_auth` are now served over HTTP/3, with the same settings, checks, variables and `421` answers as over TCP. Before, they got `421` there. So `http3_only` now also reaches a Ferric backend with `client_auth`. Ferric advertises HTTP/3 in the responses of these hosts, except with `client_auth_required false`, because a browser that can't send its certificate over HTTP/3 would silently lose its login. If a firewall must not let clients reach these hosts over UDP, leave `h3` out of `protocols`.
- **WebTransport**: with the new directive `h3_webtransport` in the `http` block, the reverse proxy passes WebTransport sessions of HTTP/3 clients on to backends with `http3_only`: streams in both directions, datagrams, resets and the close code. Ferric supports draft-ietf-webtrans-http3-17 and draft-ietf-webtrans-http3-02, the version of Chrome 158, and chooses the version for each side. The directive is off by default. The backend has to check the `Origin` header. A backend without WebTransport gives `405`.
- **WebSocket and `CONNECT` over HTTP/3**: with `h3_enable_connect_protocol`, the reverse proxy accepts WebSockets and other upgrades over HTTP/3 (RFC 9220), for HTTP/1.1 and HTTP/2 backends. The forward proxy accepts `CONNECT` over HTTP/3 without a directive. The same rules and limits apply as over HTTP/2. Each side can end on its own, and if the backend or the target breaks off, the client gets a stream reset with `H3_REQUEST_CANCELLED` for an upgrade and `H3_CONNECT_ERROR` for a `CONNECT`. If the client cancels a tunnel or its connection is lost, the connection to the backend ends at once, also if the tunnel is silent.
- **Configuration identity and listener port for modules**: `HttpContext` has the new fields `configuration_id`, which tells which host, `location`, `if` and `if_not` blocks matched a request, and `listener_port`, the port that accepted the connection whatever a PROXY header says. Modules can use them as part of a key for stored responses.
- **Background requests for modules**: a stage can answer the client and set `HttpContext::background`, and the HTTP server then runs the rest of the pipeline for that request without a client.
- **Reliable resets of HTTP/3 streams**: Ferric tells the other side of a QUIC connection that it understands the `RESET_STREAM_AT` frame (draft-ietf-quic-reliable-stream-reset). A client can then abandon a stream and still have the start of its data delivered.
- **WebTransport for modules**: for authors of Rust modules: with `h3_webtransport`, a request whose `:protocol` passes `zincio_http::is_webtransport()` has a `WebTransportOffer` in its extensions. A module that accepts the request takes the session from it, which opens and accepts streams and carries datagrams.
- **Reliable resets for modules**: for authors of Rust modules: `SendStream` of `quinn` and `quinn-proto` has the new method `reset_at()`, which abandons a stream but still delivers as many bytes from its start as it is told. The other side has to support it, which `Connection::peer_supports_reset_at()` tells.
- **Request priorities**: over HTTP/2 and HTTP/3, Ferric sends the responses of a connection in the order that the client asks for with the `Priority` header or the `PRIORITY_UPDATE` frame (RFC 9218). A `Priority` header in the response overrides it. Before, all responses shared the connection evenly.
- **Less HTTP/2 data in the kernel**: on Linux, Ferric keeps at most about 128 KiB of unsent data of an HTTP/2 connection in the kernel (`TCP_NOTSENT_LOWAT`), so that a more urgent response doesn't wait behind it.
- **More room for urgent HTTP/3 responses**: Ferric queues at most 256 KiB of each HTTP/3 response, and a connection holds up to 24 MiB of unconfirmed data instead of 10 MB. Many large downloads can then no longer hold up a more urgent response.
- **Stream priorities for modules**: for authors of Rust modules: `SendStream::set_priority()` of `quinn` and `quinn-proto` now also applies to data that is buffered already, and one in eight frames goes to the stream that has waited the longest, so that no stream stands still. The new `TransportConfig::stream_unsent_window()` limits how much unsent data a stream holds.
- **Encryption by the Linux kernel**: the kernel now encrypts what HTTP/1.1 connections over TLS send, so static files go to clients without a copy into Ferric. It needs Linux 6.14 or later with the `tls` module, which the systemd service of the packages loads. Without that, Ferric encrypts itself. The new directive `kernel_tls` in the `tcp` block logs a warning in that case, and `kernel_tls false` turns this off. HTTP/2 and HTTP/3 do not use it.

#### Reverse proxy

- **HTTP/3 to backends**: with the new `http3_only` directive of `proxy`, Ferric reaches the backends over HTTP/3 and nothing else. TLS, client certificates, connection pooling, retries, health checks, trailers, `103 Early Hints` and WebSockets work as with HTTP/2 or better. Ferric refuses `http3_only` with `http2`, `http2_only`, `proxy_header`, `unix` or a URL without `https://`. The firewalls have to let UDP through.
- **Support for configuring EWMA load balancing parameters**: added `alpha`, `decay_half_life`, `connection_penalty` and `default_ewma` nested directives to the `algorithm` directive inside the reverse proxy configuration.

#### HTTP basic authentication

- **`basic_auth false` turns the login off**: in a `location` or another inner block, `basic_auth false` turns off the `basic_auth` blocks of the outer scopes, like `auth_to false`. Before, it was rejected or had no effect.

#### HTTP cache

- **HTTP cache revalidation**: when a stored response has expired, Ferric asks the upstream with its `ETag` and `Last-Modified` whether it changed, and on `304 Not Modified` uses it for another lifetime. It fetched the whole response again before. Expired responses with one of these headers stay stored for up to an hour, and a full zone removes them before others.
- **Cache groups**: when the answer to a write has `Cache-Group-Invalidation` (RFC 9875), Ferric removes the stored responses that name one of these groups in `Cache-Groups`.
- **One cached response for several URLs**: with `No-Vary-Search`, the upstream says which query parameters don't matter, such as `utm_source`. Ferric then stores and fetches the page only once for all of them.

#### TLS

- **Revocation of client certificates**: the new `client_auth_crl <path>` directive names a PEM file with certificate revocation lists. Ferric refuses client certificates that a list revokes, that no list covers, or whose list has expired, and does the same for intermediate CA certificates. A changed file counts from the next handshake, without a reload.
- **Certificates for clients that request a trust anchor**: the new `negotiated_cert <certificates> <key>` directive of the `manual` provider adds certificates that Ferric sends only to clients that say they accept them, with the TLS extension of draft-ietf-tls-trust-anchor-ids-08. Merkle Tree Certificates need this. Other clients get the certificate of `cert`.
- **Encrypted Client Hello**: the new global directive `ech <public_name> { file <path> }` hides the name of the requested host from the network (RFC 9849), over TCP and HTTP/3. Ferric creates the key file with a post-quantum key (X-Wing) and an X25519 key for clients that have nothing else, and logs the value for the HTTPS record in the DNS. Handshakes with a hidden name get padding, so that the length of the certificates does not tell the host. FIPS builds refuse the directive.
- **Merkle Tree Certificates over ACME**: a `merkle_tree` block in the `tls` block of the `acme` provider orders a Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs-09) next to the ordinary one, with an ML-DSA-44 key by default. Clients that request the trust anchor of its CA get it. Ferric also fetches the smaller landmark-relative certificate once the CA has it. `ferric.tls.certificate_not_after` has the provider `acme_merkle_tree` for these certificates.
- **Merkle Tree Certificates of backends and clients**: `ca` of the reverse proxy and `client_auth_ca` accept the certificates of CAs that issue Merkle Tree Certificates. Ferric verifies the standalone form, with the signature of the CA, and the reverse proxy requests the trust anchors of these CAs from its backends.
- **Trust anchors for modules**: for authors of Rust modules: `ferric_tls::certification_path` reads PEM credential lists, and `ferric_tls::negotiation` chooses a certificate from them. A resolver that wraps another one has to forward the new method `ResolvesServerCert::resolve_path()` of Ferric's copy of rustls.

#### Stopping the server

- **Messages for systemd**: with `Type=notify` or `Type=notify-reload`, `ferric run` tells systemd when it is ready, reloads and stops, and how long it needs to stop.

#### Observability

- **Use of Encrypted Client Hello**: with `ech`, the metric `ferric.tls.handshake.total` has the new attribute `ferric.tls.ech`, which tells whether Ferric accepted the encrypted name of a client.
- **`SIGUSR1` reopens the log files**: after logrotate or another program has moved the log files, Ferric goes on in new files at the configured paths, without a lost line. Before, it wrote to the moved files until its next start, and `SIGUSR1` ended the process.

#### Rate limiting

- **TLS connections to Valkey**: a `rate_limit_backend` with a `valkeys://` URL uses TLS 1.3 with a post-quantum key exchange, and always checks the certificate of the server. The new directives `ca`, `cert` and `key` set the certificate authorities to trust and a client certificate.

### Changed

#### Stopping the server

- **`SIGTERM` and Ctrl+C let clients finish**: Ferric ended every connection at once, so a client could take a part of a response for all of it. Ferric now closes its listeners and idle connections, tells the other clients that their connection ends, and waits up to 5 seconds for requests, WebSockets and tunnels that are in progress. After that, it breaks them off with a reset. The new global directive `shutdown_timeout` sets the time. For a longer one, also raise the limit of what stops Ferric, such as `docker stop --time`. A cache with `persist` keeps what changes in that time.
- **`SIGQUIT` stops Ferric like `SIGTERM`**: before, the process ended at once, without its last logs and metrics and with its PID file left behind.
- **The packages run Ferric with `Type=notify`**: with the packages, the installer and the NixOS module, systemd now runs `ferric run` in the foreground and no longer `ferric daemon` with a PID file. `systemctl start` waits until Ferric serves clients, `systemctl status` shows a failed reload, and the messages of Ferric are in the journal.
- **A second signal to stop skips the waiting**: it ends the process within about 3 seconds. One signal is enough to end a server that is stuck, for example because nobody reads its console log or a reload does not end.

#### Name

- **Ferron is now Ferric**: the programs, packages, service, user, directories, metrics, headers, log targets and the `ferronconf` configuration adapter have new names, such as `ferric`, `/etc/ferric` and `ferric_*`. Ferric does not read the old directories and does not accept the old names. Move the files and update dashboards before you upgrade.

#### Configuration converter

- **Breaking: the converter for Ferron 2 configurations is gone**: `ferron-kdl2ferron` and its migration guide are no longer part of the project, the packages and the images. Ferric reads only its own configuration format, so write the configuration for Ferric by hand.

#### Installation

- **The Linux installer installs an archive that you built**: it downloaded packages and archives of the Ferron project, which has none of Ferric. `FERRIC_ARCHIVE_PATH` is the path to the archive. The variables `FERRON_VERSION` and `FERRON_INSTALL_METHOD` are gone, and so is the Nix package with prebuilt binaries.

#### CGI

- **CGI scripts no longer get the environment of Ferron**: a script got every environment variable of the Ferron process, including secrets that are meant for the configuration, such as an API token for ACME. It now gets only `PATH`, `TZ`, the library path (`LD_LIBRARY_PATH`, or `DYLD_LIBRARY_PATH` on macOS), on Windows also `SystemRoot`, `COMSPEC`, `PATHEXT` and `WINDIR`, then the CGI variables and what `environment` sets. Check your scripts before you update: a script that reads another variable, `HOME` and `LANG` included, needs a line such as `environment APP_SECRET "{{env.APP_SECRET}}"` in the `cgi` block.

#### TLS

- **Post-quantum key exchange only**: every TLS connection now uses ML-KEM (FIPS 203) key exchange. This covers connections clients make to Ferron and connections Ferron makes to backends, ACME servers, OCSP responders, OpenTelemetry collectors, forward authentication, cache purge targets and health checks. The groups are `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024`, `mlkem1024` and `mlkem768`. Classical-only key exchange (`x25519`, `secp256r1`, `secp384r1`) is no longer offered or accepted, and no directive restores it. Clients and servers without ML-KEM support fail the handshake.
- **Breaking: TLS 1.3 only, without `min_version` and `max_version`**: the ML-KEM groups exist only in TLS 1.3, so Ferric no longer negotiates TLS 1.2. With one version left, the two directives are gone too. Remove them from `tls` blocks: Ferric does not use them, and reports them as unknown directives.
- **Post-quantum key exchange for the APIs of DNS providers too**: connections to these APIs, which carry the API token, also accepted X25519, P-256 and P-384 without ML-KEM. An API that has no ML-KEM key exchange can no longer be reached, and the order of the certificate fails.
- **TLS 1.3 only for the APIs of DNS providers too**: the TLS library of Ferric no longer contains TLS 1.2. The connections to these APIs were the last that could use it. An API or a proxy in front of it that has no TLS 1.3 can no longer be reached, and the order of the certificate fails.
- **Classical TLS settings are configuration errors**: `ecdh_curve x25519`, `ecdh_curve secp256r1`, `ecdh_curve secp384r1`, and TLS 1.2 `cipher_suite` values now fail configuration validation. Previously, unknown `ecdh_curve` and `cipher_suite` values were ignored without a message.
- **`secp384r1mlkem1024` key exchange group**: the P-384 + ML-KEM-1024 hybrid is available, along with standalone `mlkem1024` and `secp256r1mlkem768`.
- **`client_auth` requires `client_auth_ca`**: with `client_auth` on and no `client_auth_ca`, Ferron trusted the `webpki` roots, so anyone with a client certificate from a public CA could connect. `ferron validate`, startup and reload now refuse such a configuration. Set `client_auth_ca` to the file of your CA, or to `webpki` or `system` to trust public CAs on purpose.
- **Faster downloads over HTTPS**: Ferric encrypts data straight from where it is, without a copy first. In a test with files of 1 MiB and 100 MiB over the loopback device, the server used 3% to 6% less of the processor.

#### Local TLS

- **ML-DSA certificates**: the `local` provider now signs its root CA with ML-DSA-87 and its leaf certificates with ML-DSA-65 (FIPS 204) instead of ECDSA P-256. Import the CA into the trust store of your clients. Browsers cannot yet verify ML-DSA certificates, so browser connections to a host with a `local` certificate fail.

#### HTTP server

- **`io_uring` by default**: on Linux 6.1 and later, Ferric now uses `io_uring` unless `io_uring false` is set in the `runtime` block. Older versions of Linux always get `epoll`. So do systems that forbid `io_uring`, such as containers with the default seccomp profile of Docker.
- **Less work for each read with `io_uring`**: the kernel now puts data that a connection waits for into a shared buffer, and reports what has finished in batches. On Linux 6.18 with 2 CPUs, the reverse proxy answered 12% more requests per second than with `epoll` for 64 connections, and 28% more for 1,000. This was measured on one machine without a network in between, so expect less over a real network.
- **Less work for each new connection on Linux**: connections now take their options from the listener, instead of five system calls each. In a test with a new connection for each request, this took 3% to 6% less processor time.
- **Files in memory are read directly with `io_uring`**: the size of a file and content that the system has in memory no longer go through a thread of the kernel. Small static files are now as fast as with `epoll`. Before, they were up to 37% slower over HTTP/2.
- **No more HTTP/3 draft 29**: Ferric offers HTTP/3 (`h3`) with version 1 of QUIC only. It no longer offers `h3-29`, in TLS or in `Alt-Svc`, nor accepts the draft versions of QUIC.
- **Timeouts have a status that fits**: when `timeout` was over, the response was always `408 Request Timeout`, after which clients may repeat the request. It is now `504 Gateway Timeout` if Ferric waited for a backend (of the reverse proxy, `auth_to`, CGI, FastCGI or SCGI), `408` if the client did not send the whole request body, and `503 Service Unavailable` otherwise. Check retry rules and alerts that name `408`.
- **Larger HTTP/3 packets from clients**: Ferric never announced that it takes UDP payloads of more than 1,472 bytes. It now takes up to 4,096 bytes, so uploads need fewer packets in networks that let larger ones through, such as those between containers.

#### Reverse proxy

- **Shorter TLS handshakes with `cert` or `ca`**: new connections to a backend with a client certificate or with its own `ca` now resume the TLS session of an earlier one, as other connections to backends already did. Each new connection needed a full handshake before.
- **Extended CONNECT support for HTTP/2 backends**: the reverse proxy now "upgrades" HTTP/2 requests via extended CONNECT, if the request specifies an HTTP upgrade.
- **Backends get a `Via` header**: Ferric now adds itself to `Via`, such as `Via: 1.1 ferric`, as HTTP requires of gateways. nginx backends do not compress responses to such requests unless `gzip_proxied` allows it. `request_header -Via` removes the header.
- **Breaking: `limit` counts the connections of all worker threads together**: each worker thread applied the `limit` of an `upstream` or `srv` on its own, so with `limit 100` on 8 CPUs, a backend could get 800 requests at once. It now gets at most 100. If you divided the limit by the number of CPUs, multiply it again, and check that a higher limit is not needed for your traffic and open WebSockets: requests above it wait for up to `connection_timeout` and then get a `503`. Idle connections still don't count. `proxy_concurrent_conns` stays divided among the threads.
- **`ferric doctor` warns if clients can choose the upstream**: it now also reports `request.host` in blocks that take more than one name, other request data such as cookies and the query, and `srv` names. It no longer reports variables that are only in the path of the URL.
- **One outage of a backend is not flapping**: with the defaults, the circuit breaker reported a backend as flapping after one outage of a few seconds and its recovery, and stopped to log its transitions. `flapping_transitions` now counts only how often the circuit opens or closes, and not the failed trials during an outage. The defaults are `5` changes within `60s`, which are three outages within a minute. They were `3` within `10s`.

#### Forwarded authentication

- **Forwarded auth method change**: Ferron now uses GET method by default instead of the original request method, with option to set a custom method using `method` subdirective. Use the `method {{request.method}}` subdirective to restore the previous behavior. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1029))
- **The auth backend gets its own `Host`**: Ferric sent the whole backend URL as the request target, together with the `Host` of the client, so different backends saw different hosts. With `auth_to http://auth:9000/check`, the backend now gets `GET /check` and `Host: auth:9000`. If your auth backend or a web server in front of it uses `Host` to choose a site or to find the requested host, change it to `auth:9000` or to `X-Forwarded-Host`, which has had the host of the client all along.

#### HTTP basic authentication

- **Argon2 verification in Rust**: Argon2 hashes are verified with the RustCrypto `argon2` crate instead of the vendored `phc-winner-argon2` C library, which is no longer a Git submodule. Accepted hash formats and cost limits are unchanged.

#### Observability

- **Breaking: `log_style` is gone**: the logs that an `otlp` block sends always have a short summary as their body and typed attributes, which was the default (`log_style modern`). Remove `log_style` from your configuration. Remove `format` from `otlp` blocks as well: it had an effect only with `log_style legacy`.
- **OTLP resources have `process.creation.time`**: it replaces `process.start_time`, which is not in the OpenTelemetry semantic conventions, and is an ISO 8601 text. It is now the start of the process. Before, it was the time of the first event for the endpoint, so the logs, metrics and traces of one process could have different values.
- **Prometheus endpoints check their settings**: an `endpoint_listen` that is not an IP address with a port, an `endpoint_format` other than `text` or `protobuf`, and `endpoint_native_histograms` with the text format are configuration errors. Before, Ferric listened on `127.0.0.1:8889` or used the text format without a message. The documented form `":8889"` never worked; use `"0.0.0.0:8889"` or `"[::]:8889"`.
- **A Prometheus address that is in use refuses the configuration**: Ferric does not start, and a reload keeps the previous configuration. Before, it only logged a warning and ran without the endpoint.
- **Prometheus blocks with one address need the same format**: blocks with the same `endpoint_listen` and a different `endpoint_format` or `endpoint_native_histograms` competed for the port, and are now a configuration error. Each block now applies its own `baggage` to its metrics.
- **Prometheus metric names have their unit**: `http.server.request.duration` is now `http_server_request_duration_seconds`, as the documentation and the Grafana dashboard say, and `process.memory.usage` is `process_memory_usage_bytes`. The names follow the OpenTelemetry rules for Prometheus: `_seconds`, `_bytes`, and `_ratio` for a gauge without a unit such as `process_cpu_utilization_ratio`. Counters end with one `_total`; before, `ferric.tls.handshake.total` was `ferric_tls_handshake_total_total`.
- **StatsD gets absolute gauges**: `http.server.active_requests`, the memory and file descriptor metrics of the process, active TLS connections and the circuit counts were signed changes (`+3|g`), which a restart of either side made wrong. Ferric now sends their value every 10 seconds, and `0` once when a value is gone.
- **Metrics that go up and down have no promoted baggage**: the start and the end of something could come from requests with different baggage, which left wrong values behind. This applies to the same metrics in all backends. They also have no exemplars.

#### Module API

- **`DnsContext` owns its configuration block**: `ferron_dns::DnsContext` no longer has a lifetime parameter, and `config` is a `ServerConfigurationBlock` instead of a reference. DNS providers implement `Provider<DnsContext>`. This removes an unsafe `'static` cast in the ACME module.
- **`TlsContext` owns its configuration block**: `ferron_tls::TlsContext` no longer has a lifetime parameter, and `config` is a `ServerConfigurationBlock` instead of a reference. TLS providers implement `Provider<TlsContext>`. This removes an unsafe `'static` transmute in the HTTP server module.
- **`TicketKeyRotator::new` takes `max_keys`**: the number of keys to keep, current key included.
- **`SessionResumption` replaces `build_ticketer`**: `ferron_tls::builder::SessionResumption::from_config(&config)?.apply_to(&mut server_config)` sets up session tickets, and turns resumption off with `client_auth`.
- **Post-quantum TLS builders in `ferron_tls::builder`**: `post_quantum_provider()`, `client_config_builder()` and `server_config_builder()` return the aws-lc-rs provider restricted to ML-KEM groups and TLS 1.3. Modules that open TLS connections should start from them. `TlsKxGroup` loses `Secp256r1`, `Secp384r1` and `X25519` and gains `Secp256r1Mlkem768`, `Secp384r1Mlkem1024` and `Mlkem1024`. `TlsCipherSuite` loses its TLS 1.2 variants, and `TlsVersion` and `resolve_protocol_versions()` are gone.
- **`ModuleLoader` requires `Send`**: the Windows service moves the loader list to its service thread. All loaders in this repository already are `Send`. This removes an unsafe raw-pointer hand-off in the entrypoint.
- **`ModuleLoader::prepare_configuration`**: a new step for work that can fail, such as reading files. It runs for every module before the first `register_modules`, so that a refused reload changes nothing.
- **Configuration adapters return a `ConfigurationSource`**: Ferric calls its `watch` once it uses the configuration, so an adapter starts no thread before `ferric daemon` forks. `ConfigurationMetadata::config_files` holds the time of each file, `ConfigurationMetadata::modified()` replaces `config_mtime`, and `ferric_core::config::file_source` reads and watches files.
- **`validate_directive!` and `validate_nested!` agree**: `optional args(1)` accepts a directive without a value only if its pattern accepts `true`. The forms `optional` and `optional args(?)`, which checked little or nothing, are gone, and `validate_nested!` has `no_args`. A diagnostic of the kind `InvalidConfiguration` refuses the configuration.
- **Modules that do not fit together are an error at the start**: a cycle in the constraints of pipeline stages crashed the server, and of two stages or providers with the same name, one was ignored. `StageRegistry` now returns a `RegistryError`, and `Registry::check` looks at all of them.
- **`ModuleLoader::listen_addresses`**: a module that listens on TCP ports returns its addresses here, so that Ferric finds listeners that need the same port. `register_per_protocol_configuration_blocks` takes a `BTreeMap`.

#### OCSP stapling

- **SHA-256 in OCSP requests**: Ferric asked responders with SHA-1 hashes first, as the replaced RFC 5019 required. It now uses SHA-256 (RFC 9919), and SHA-1 only when the responder does not know the certificate by its SHA-256 hash. FIPS builds still never use SHA-1. When all requests fail, the log has the error of the SHA-256 request.
- **OCSP requests use `GET`**: Ferric sent every OCSP request with `POST`, so HTTP caches and CDNs in front of a responder could not answer it. It now uses `GET` when the whole URL has at most 255 characters (RFC 9919 section 6), and `POST` for longer ones and when the responder refuses `GET` or does not answer it within 5 seconds.

#### Automatic TLS

- **P-384 keys by default**: certificates from ACME servers now have ECDSA P-384 keys instead of P-256, and `ECDSA` as the value of `key_algo` means P-384 too. RSA keys without a `key_size` have 3072 bits instead of 2048. NIST has deprecated P-256 and Ed25519, and disallows them for new signatures after 2027. `key_algo PKCS_ECDSA_P256_SHA256` still selects P-256. Ferric orders new certificates after the update.
- **P-384 account keys**: Ferric signs ACME requests with ECDSA P-384 (`ES384`) instead of P-256 (`ES256`). An account saved with a P-256 key is refused, and the log says why. Remove its `account_<hash>` file from the ACME cache to register a new account.
- **Renewals are spread over the window that the ACME server suggests**: Ferric renewed every certificate at the start of the window in the renewal information (ARI), so all servers asked at the same time. It now uses a random point in the window for each certificate, as RFC 9773 recommends. An expired certificate is renewed at once, without asking for renewal information first.
- **Failed orders are repeated less often**: after a failed order, Ferric tried again every 10 to 12 seconds, which uses up the rate limits of an ACME server. It now waits 30 seconds, then four times as long after every failure, up to 4 hours. Reload the configuration to try again at once. The log message about the failure says when the next order follows. The same delays apply when each new certificate is due for renewal at once, for example because of a wrong clock.
- **Breaking: `HMAC-MD5` is refused for RFC 2136 DNS updates**: Ferric no longer loads a configuration with `key_algorithm "HMAC-MD5"`, which RFC 8945 forbids because MD5 is insecure. Create a new TSIG key for `HMAC-SHA256` on the DNS server and use it with `key_algorithm "HMAC-SHA256"`. Ferric also warns about `HMAC-SHA1`, which still works.

#### HTTP cache

- **Breaking: caches on disk start empty after a change of their format**: with `persist`, Ferric no longer reads files that another version wrote in another format. It logs a warning for the zone, starts with an empty cache and writes new files. All zones start empty once after this update.
- **`stale-while-revalidate` in the background**: the first client in the window gets the stale response at once too, and Ferric refreshes it afterwards. It had to wait for the upstream before. When the upstream then answers with a response that can't be stored, Ferric removes the stale one. An answer that can be about that one client, such as a `403`, does not remove a public page. Each refresh ends after `timeout`, and at most 64 run at once.
- **`ttl` in `Cache-Status`**: it says in how many seconds the stored response expires, and is negative for a stale one. It replaces `age`, which RFC 9211 doesn't have. The `Age` header still has the age.

#### Rate limiting

- **Valkey instead of Redis**: the shared backend of `rate_limit_backend` is now `type valkey` with a `valkey://` URL, and needs Valkey 7.2.5 or later. `type redis` and `redis://` URLs are configuration errors. The metrics and logs name the backend `valkey`. Ferric has its own client for Valkey, which doesn't need SHA-1. A URL with a user but no password, or with a query, is an error. While a server is down, requests get their answer at once instead of after the `timeout`. The Valkey user must be allowed to run `TIME`.

#### CGI, FastCGI and SCGI

- **Applications no longer get the password that `basic_auth` has checked**: with `basic_auth` in front of `cgi`, `fcgi`, `fcgi_php` or `scgi`, the application got the username and the password of the client in `HTTP_AUTHORIZATION`. It now gets only `REMOTE_USER` and `AUTH_TYPE`. Without `basic_auth`, it still gets `Authorization`. If an application needs both, for example PHP code that reads `PHP_AUTH_USER`, set the new `pass_authorization` in the block of the gateway. Applications never get `Proxy-Authorization` any more.

#### Forward proxy

- **Breaking: `basic_auth` reads `Proxy-Authorization` for the forward proxy**: a client such as `curl -x http://user:password@proxy.example.com` could not log in, because `basic_auth` read only `Authorization`. For a request with a full URL, only `Proxy-Authorization` counts now, and a failed login gets a 407 instead of a 401. Such a request can now carry `Authorization` for the origin, and Ferric passes it on. A client that sent the credentials for the proxy in `Authorization` now gets a 407 and has to send them in `Proxy-Authorization`. For CONNECT requests, both headers work.

#### Variable mapping

- **Breaking: `$` in the result of a `map` regex works as in `rewrite`**: `$name`, `${name}` and `${1}` refer to groups, and `$$` is the character `$`, so that a result can have the text `$1`. In `$1a`, the group is now `1a`. A reference to a group that the pattern does not have is a configuration error. It stayed in the result as text before.

### Fixed

- **Local certificates work with strict clients**: the CA certificate of `provider local` did not say what its key is for, and the certificates that it signs did not name its key, as RFC 5280 requires. Clients that check this, such as Python 3.13, refused the connection. To get a new CA, delete the `cache` directory and import the new `ca.crt`.
- **A TLS client with early data does not use a nonce twice**: after a retry request and a resumed session, a client that closed the connection during the handshake encrypted two records with the same key and nonce. Ferric does not send early data, so its own connections were not affected.
- **Clear error for a certificate revocation list with the wrong kind of key**: the TLS library reported an unspecified error when the signature algorithm of a list did not match the key of its issuer.
- **No TLS alert after a connection was closed**: after Ferric closed a connection, a broken record from the peer made it send one more alert, which RFC 8446 does not allow.
- **The TLS library reports settings that it cannot use**: a protocol name for ALPN that is empty or longer than 255 bytes, and an encryption suite that cannot encrypt, gave a broken message or a panic.
- **Long cookies and session tickets do not break the TLS handshake**: a server could send so long a cookie in a retry request, or so long a session ticket, that the next message of the client had a wrong length. Ferric refuses cookies over 8 KiB as a client, and does not keep tickets over 16 KiB.
- **TLS exporters refuse labels that are too long**: a label of 250 bytes or more gave wrong keying material without an error.
- **HPKE contexts stop before they use a nonce again**: the limit on the number of messages of one context, about 4 billion, was never applied. Encrypted Client Hello uses HPKE.
- **Copies of TLS secrets are wiped from memory**: some temporary copies of traffic secrets and of the key for session tickets stayed in memory after use.
- **Stricter checks of the first answer of a TLS server**: Ferric refuses a backend or another server that does not return the session ID that Ferric sent, that selects TLS 1.3 without the `supported_versions` extension, or that puts an extension in the wrong message, as RFC 8446 requires.
- **The right TLS alert for a client hello with a repeated extension**: Ferric sent `decode_error`, but RFC 8446 asks for `illegal_parameter`.
- **Smaller TLS hellos to other servers**: Ferric sent two key shares, for `x25519mlkem768` and `secp384r1mlkem1024`, in the first message of each connection to a backend or another server. The second one took about 1.7 kB and one more key generation, and was meant only for a classical group.
- **Nix package without the Argon2 sources**: the Nix package no longer downloads the C sources of Argon2, which Ferric does not use any more. The command that sets the pins of the Git submodules works again. It is now `cargo xtask nix-pins`.

#### ACME

- **A renewal order keeps the certificate that it replaces after a network error**: when the request for the order failed to reach the ACME server, Ferric placed the order again without the `replaces` field of RFC 9773, and could lose the rate limit exemption of a renewal.
- **An order is polled for the whole 30 seconds**: Ferric stopped after 8 seconds, then waited 8 more without asking again. An ACME server that was still validating or issuing by then made the order fail.
- **Responses of an ACME server are limited to 1 MiB**: Ferric kept a response of any size in memory.

#### Installation

- **The Linux installer can uninstall and update what it installed**: it did not record its installations, so it offered only an update, and `FERRIC_INSTALL_MODE=uninstall` ended with an error. It also asked for the version with an option that does not exist. The uninstallation keeps the websites in `/var/www/ferric`, and removes the configuration, the logs and the state.

#### Static file serving

- **`HEAD` for a compressed file has no `Content-Length: 0`**: for a file that Ferron compresses on the fly, and for several ranges, a `HEAD` response said that the body of a `GET` is empty. It now has no `Content-Length`, as the `GET` response doesn't have one either (RFC 9110 section 9.3.2).
- **`If-None-Match` together with `Range`**: a `GET` with `Range` whose `If-None-Match` matched got `412 Precondition Failed`. It now gets `304 Not Modified` (RFC 9110 section 13.1.2).
- **Ranges only for `GET`**: a static file answered `HEAD` and `POST` with a `Range` header with `206 Partial Content` or `416 Range Not Satisfiable`. Only `GET` defines ranges, so both now ignore `Range` (RFC 9110 section 14.2).
- **`If-Modified-Since` on `POST`**: a `POST` to a static file with a later `If-Modified-Since` got `304 Not Modified`. The header now counts only for `GET` and `HEAD` (RFC 9110 section 13.1.3).
- **`If-Range` is always evaluated**: next to `If-Match` or `If-Unmodified-Since`, and with the value `*`, a static file got `206 Partial Content` although `If-Range` did not match. A client could join the range to an older version of the file. It now gets the whole file (RFC 9110 section 13.1.5).
- **Date conditions with a file time that has fractions of a second**: `Last-Modified` has whole seconds, but the conditions were compared with the exact file time. For most files, `If-Modified-Since` never gave `304 Not Modified`, `If-Unmodified-Since` gave `412 Precondition Failed` for an unchanged file, and `If-Range` never matched, so an interrupted download always started again. All three now compare with the date that was sent. `If-Range` does not match in the second in which the file was modified, because the file can change again (RFC 9110 section 8.8.2.2).
- **`Last-Modified` in the future or before 1970**: a file with a time in the future was served with that date. `Last-Modified` is now at most the current time (RFC 9110 section 8.8.2.1). A file with a time before 1970, which could not be served, has the date `Thu, 01 Jan 1970 00:00:00 GMT`.
- **`304 Not Modified` for a compressed file**: `If-None-Match` matched the ETag of any coding, so a client could get `304` for content in a coding that it no longer accepts, and the `304` for a pre-compressed file had a different ETag than the `200`. Now only the ETag that the `200` would have matches, and the `304` repeats it (RFC 9110 sections 13.1.2 and 15.4.5). All `If-None-Match` lines are read.
- **`If-Match` and `If-None-Match` with `etag false`**: Ferric ignored both, and used `If-Unmodified-Since` or `If-Modified-Since` instead when the request had them. A `POST` with an `If-Match` that could not match was answered with the file. Now only `*` matches, and the date conditions do not count next to them (RFC 9110 sections 13.1.1 to 13.1.4).
- **`ETag` on `206` and `304` responses**: a `206 Partial Content` and a `304 Not Modified` for `If-Modified-Since` had no `ETag`, although the `200 OK` has one. Both have it now (RFC 9110 sections 15.3.7 and 15.4.5).
- **`Range` with one part outside the file**: a request such as `bytes=0-9,5000-` for a shorter file got `416 Range Not Satisfiable`. The part outside the file is now left out, and `416` is sent only when no part is inside (RFC 9110 section 14.1.2).
- **Order of several ranges**: the parts of a `multipart/byteranges` response were sorted by position in the file. They are now in the order in which the client asked for them (RFC 9110 section 15.3.7.2).
- **Unknown request methods**: static files and directory listings answered every method that they do not support with `405 Method Not Allowed`. A method that Ferric does not know, such as `FOO`, now gets `501 Not Implemented` (RFC 9110 section 9.1). The metric `ferric.static.responses` has the outcome `not_implemented` for it.
- **The log has the reason of a `500`**: when Ferric could not build the response for a static file or a directory listing, the client got `500 Internal Server Error` and the log had nothing about it. The log now has an error with the path of the file and the reason.
- **`error_page` that cannot work is an error**: an `error_page` without a status code or without a path, or with a status code that is not a number from 100 to 599, was accepted and had no effect. It is now a configuration error.
- **Unreadable error pages are logged**: when an `error_page` file was missing or could not be read, clients got the built-in page and the log had nothing about it. The log now has an error with the path and the reason.
- **Trace placeholders in error pages of any encoding**: `error_page_placeholders` had no effect in a page that is not valid UTF-8. It now works in every encoding that contains ASCII.
- **`file_cache_control` with a variable**: a value with a variable, such as `{{env.NAME}}`, was accepted and never sent. It is now sent with the variable filled in. A value that a header cannot have is no longer sent as an empty `Cache-Control`.
- **`If-Match` with a tag named `*`**: the entity tag `"*"`, with quotes, counted like `*`, and Ferric read only the first of several `If-Match` lines. Only `*` as the whole value now passes (RFC 9110 section 13.1.1). An `If-Match` that is not valid gets `412 Precondition Failed`, not `400 Bad Request`.
- **`Range` follows the grammar**: positions with a `+`, such as `bytes=+0-+5`, and with spaces are now ignored. A list with empty elements, such as `bytes=0-1,`, and a position with more digits than Ferric can count are now accepted (RFC 9110 section 14.1.1).
- **Directory listings have no broken links**: the link of a file whose name is not valid UTF-8 led to an error, because Ferric cannot serve such a file. The listing now has the name without a link. Entries that cannot be read give a warning in the log.
- **Unreadable pre-compressed files are logged**: a pre-compressed file that exists but cannot be opened, for example because of a refused symbolic link, was skipped without a message. The log now has a warning.
- **A variable without a value stays visible in `error_page`**: in the path of an `error_page`, Ferric replaced a variable that is not set with its own name, so that `/srv/{{page}}.html` became `/srv/page.html`. The variable now stays as it is, and the log shows it. A built-in variable such as `{{request.host}}`, which never had a value there, is a configuration error.

#### Dynamic compression

- **Dynamic compression ETag fix**: the `-dynamic-<coding>` suffix was added after the closing quote, so a backend's `"v1"` became `"v1"-dynamic-gzip`, which is not a valid entity tag. The suffix now goes inside the quotes (`"v1-dynamic-gzip"`). A backend ETag that is not a valid entity tag, such as one without quotes or with a space inside them, is removed from the compressed response. Bytes from 0x80 up (`obs-text`), which RFC 9110 allows in an entity tag, are kept.
- **Partial responses are no longer compressed**: a `206 Partial Content` response, for example from a proxied backend that handled a `Range` request, was compressed while its `Content-Range` still counted uncompressed bytes. Dynamic compression now passes `206` responses through unchanged.
- **Weak ETags for dynamically compressed responses**: a strong backend ETag stayed strong after Ferron compressed the response, so `"v1"` became `"v1-dynamic-gzip"`. A strong ETag promises identical bytes (RFC 9110 section 8.8.1), which compression on the fly can't keep across Ferron versions and settings. It now becomes weak (`W/"v1-dynamic-gzip"`), as the documentation already showed and as static files already were. `If-Range` needs a strong ETag, so a range request with `If-Range` against a compressed ETag gets the full response.
- **Revalidation of dynamically compressed responses**: a client revalidating a compressed response sent Ferron's ETag, such as `W/"v1-dynamic-gzip"`, in `If-None-Match`, and Ferron forwarded it unchanged. The backend never sent that tag, so it never answered `304 Not Modified` and every revalidation fetched the full response. Ferron now maps each compressed ETag back to the backend's ETag (`W/"v1"`; `If-None-Match` uses weak comparison, RFC 9110 section 13.1.2), and gives the backend's `304` the compressed ETag and `Vary: Accept-Encoding` a `200` would have had (RFC 9110 section 15.4.5).
- **`Cache-Control: no-transform` is honored**: dynamic compression encoded responses marked `no-transform`, which RFC 9111 section 5.2.2.6 forbids an intermediary to transform. Such responses now pass through unchanged. `Cache-Control` is read with the RFC 9111 grammar, so `no-transform` inside a quoted string doesn't count and a non-ASCII byte elsewhere on the line doesn't hide it. A `Cache-Control` field with a malformed element is also passed through, since the unreadable element may have been `no-transform`.
- **`Vary: Accept-Encoding` on uncompressed dynamic responses**: when `dynamic_compressed` chose no coding because the client accepts none, the response had no `Vary`, so a shared cache could store it and give the uncompressed body to every client. It now varies on `Accept-Encoding` like a compressed one. `Vary` is also read as a token list on every line, so an existing `Vary` that isn't valid UTF-8 no longer stops Ferron from adding `Accept-Encoding`, and a name on a second line is no longer added twice. `Accept-Encoding` is still joined to the last `Vary` line, as before.
- **An `Accept-Encoding` item without a weight counts as 1**: an item without `q` took the weight of the next item that has one, so for `Accept-Encoding: br, gzip;q=0.8, deflate;q=0.9` Ferron chose `deflate`, although `br` has the default weight 1. This also affected static file compression.
- **`Accept-Encoding` weights are read as RFC 9110 defines them**: an item whose first parameter is not `q`, such as `br;x=1;q=0.9`, and one with `Q=0.5` had the weight 0, and values such as `q=5` ranked above 1. Ferron now looks for `q` among all parameters, in upper or lower case. A weight that is not a number from 0 to 1 with at most three decimals counts as 0. This also affects static file compression.
- **`q=0` refuses a compression algorithm**: with `Accept-Encoding: gzip;q=0`, Ferron still compressed dynamic responses and static files with gzip, or sent a pre-compressed file, although the weight 0 means that the client doesn't accept it. Such an algorithm is no longer used.
- **No dictionary pattern for `//` paths**: with `url_sanitize false`, a versioned file requested with a path such as `//js/app.3f9a1c2b.js` got a `Use-As-Dictionary` pattern that starts with `//`, which a browser can read as another host. Such a response has no pattern now, as a configured one is refused, too.
- **`deflate` responses use the zlib format**: Ferron sent raw DEFLATE data with `Content-Encoding: deflate`, for dynamic responses and static files, and `ferron-precompress` wrote it to `.deflate` files. RFC 9110 section 8.4.1.2 defines the coding as the zlib format, so a strict client could not read the response. All three now use the zlib format. Run `ferron-precompress` again, because Ferron sends existing `.deflate` files as they are.
- **`304 Not Modified` only for the coding a client gets now**: `If-None-Match` with the ETag of another coding or dictionary than the request would get could give `304`, so a client kept content that it may no longer be able to decode. The backend now gets such an ETag as sent and answers with the full response (RFC 9110 section 13.1.2).
- **The whole `Accept-Encoding` field counts**: for dynamic responses and static files, only the first `Accept-Encoding` line was read, `*` counted only when it was the whole value, and names in upper case were ignored. All lines are now one list, and `*` stands for every coding that the list does not name, so `identity;q=0, *` gets a compressed response (RFC 9110 section 12.5.3).
- **No compression of `204` and `205` responses**: with `dynamic_compressed`, a `204 No Content` from a backend or the static file server got `Content-Encoding` and, over HTTP/2 and HTTP/3, about 20 bytes of content. Such a response has no content and now stays as it is (RFC 9110 section 15.3.5).
- **`Vary` on `206` and `304` responses**: with `dynamic_compressed`, a `206 Partial Content`, and a `304 Not Modified` for an uncompressed response, did not name `Accept-Encoding` in `Vary`, although the `200 OK` does. A cache could then give a response to a client that asked for another coding. Both name it now (RFC 9110 sections 15.3.7 and 15.4.5), a `304` only when it has a `Content-Type` or is about a compressed response.
- **No digests of other content**: a dynamic response that Ferric compressed kept the backend's `Content-Digest` and `Repr-Digest`, which did not match the compressed content, so a client that checks them refused the response. They are now removed (RFC 9530).
- **`x-gzip` is another name of `gzip`**: a client that sends `Accept-Encoding: x-gzip` got uncompressed dynamic responses and static files. It now gets gzip, and `x-gzip;q=0` refuses it (RFC 9110 section 8.4.1.3).
- **`Content-Type` is read in any case, and next to a non-ASCII parameter**: `Image/PNG` and `image/png; name="é"` were compressed though the format is already compressed, and the exceptions of old browsers for HTML missed `Text/HTML`.
- **Event streams work with a compression dictionary**: with `dcz` and `dcb`, the events of a `text/event-stream` or the parts of a slow response stayed in the encoder until enough came together or the response ended. Ferric now sends what it has whenever the backend pauses, as with the other codings.
- **Compressed responses keep the trailers of the backend**: they were dropped. A `Content-Digest` or `Repr-Digest` among them is still removed, since it is of the bytes before the compression.
- **A reload doesn't take the compression dictionaries from requests that are running**: they looked up the files that the new configuration had read, and could get other content or none.
- **A FIFO in place of a compression dictionary never blocks**: when the file became one just while Ferric opened it, the start, a reload or `ferric doctor` waited for a program to write to it.
- **More offers of a compression dictionary are understood**: Ferric ignored an `Available-Dictionary` whose Base64 has unused bits that aren't zero, and every `dcz` and `dcb` in an `Accept-Encoding` line with a non-ASCII byte. This also applies to `precompressed_dictionaries`.
- **`dcb` can use the whole dictionary for a few more sizes**: when the dictionary and the response together had a size within 16 bytes below a power of two, the first bytes of the dictionary were out of reach. The files of `ferric-precompress` had the same problem.
- **A `compression_dictionary` pattern that can match no request is a configuration error**: a pattern with `<`, `>`, `^` or a backtick, which browsers percent-encode, or with a `.` or `..` segment, which they remove, was accepted and had no effect.

#### HTTP response control

- **`status` content needs the login**: with `basic_auth` or `auth_to`, a client without a login got the `body` of a `status` rule, because Ferron looked at `status` first. A `2xx` status, and any status with a `body`, now comes after authentication. Redirects, denials without a `body`, `block` and `abort` still come before it. If a health check or another public page is a `status` rule on a protected host, put it in a `location` with `basic_auth false` or `auth_to false`.
- **`status` content passes bans, rate limits and compression**: the same rules now also come after `abuse_protection` and `rate_limit`, on hosts without a login too. A banned client gets a `403` instead of the content, and a health check can get a `429`. If a monitoring system polls a health check, allow for that in `rate_limit`, and list its address in the `allowlist` of `abuse_protection`. `dynamic_compressed` now applies to the content.
- **A warning for error pages that open a host**: `basic_auth false` or `auth_to false` in a `handle_error` block runs the request again without a login, so a `status` for one `url` left all other paths public. `ferron validate`, `ferron doctor` and every load now report this unless a `status` answers every path.
- **Early hints come after the login**: with `basic_auth` or `auth_to`, a client without a login could get the `103` response with the `Link` headers of `early_hints` before the `401`. Ferron now sends it only after authentication.
- **`early_hints false` turns early hints off**: Ferric sent the links of the outer blocks, and those in a block of `early_hints false` itself, which is now a configuration error.
- **Mistakes in `status` and `early_hints` are reported**: a wrong name in a `status` block, such as `boby`, had no effect and gave no warning. A `location` without a `3xx` status, a `body` with `204`, `205` or `304`, a second value, a `1xx` status, a `location` or `link` that a header cannot hold, and an `early_hints` without a `link` are now configuration errors.
- **`$1` in a request is plain text**: in a `status` with `regex` and a `location` such as `"https://example.com{{request.uri}}"`, a `$1` in the URL of the client was replaced by the first group.

#### Precompression utility

- **`ferron-precompress` with overlapping arguments**: arguments such as `dist dist/app.js` listed a file twice, and two threads truncated and wrote its `.gz`, `.deflate`, `.br` and `.zst` sidecars at the same time, which could leave a corrupt sidecar. Each file is now compressed once, keyed by where its sidecars go, so a symbolic link to a file still gets sidecars of its own. A file whose directory cannot be resolved stops the run with an error instead of being keyed as spelled.
- **`ferron-precompress` with a closed standard output**: when standard output was closed, for example `ferron-precompress dist | head -1` after `head` exits, the first progress line panicked with "failed printing to stdout" and exited with status 101 before any asset was compressed. The progress lines now stop and the assets are still compressed.
- **`ferric-precompress` never leaves half of a sidecar**: the `.gz`, `.deflate`, `.br` and `.zst` files were written in place, so a server could send a part of one, and an interrupted run or a failure of another file left it so. Each now gets its name when it is complete, and an error keeps the one of the last run. After a file that can't be compressed, the utility goes on with the others and exits with status 1 at the end.
- **A file with an extension that isn't UTF-8 gets sidecars with the right name**: `ferric-precompress` replaced the extension, so the sidecars of `app.<0xFF>` were those of `app`.
- **`ferric-precompress` stops at a file that it can't look at**: a file without permission or a link to a missing file was left out in silence, and the exit status was 0. The error names the file. A directory whose name ends like a compressed file, such as `v1.doc`, is no longer left out.
- **A `--previous` directory that doesn't exist is an error**: `ferric-precompress` built no deltas against the previous build and said nothing, for example after a typing mistake.
- **`--max-dictionaries` counts only versions that differ from the file**: an earlier version with the same content took a place, so `ferric-precompress` built fewer deltas than asked for.
- **`--threads` given twice is an error**: `ferric-precompress` used the first value and ignored the other one.

#### HTTP cache

- **Authorized requests follow RFC 9111 section 3.5**: `proxy-revalidate` no longer permits a shared cache to store a response to a request with `Authorization`. Only `must-revalidate`, `public` and `s-maxage` do. The rule now also applies when reading the cache: a stored public response answers a request with `Authorization` only when it has one of those directives. Before, a response that a request without `Authorization` stored, such as one with only `max-age`, was served to requests with `Authorization` too. With `persist`, every entry stored by an earlier release is dropped at startup and refetched, since a stored record doesn't say whether the request carried `Authorization`. Downgrading with a newer persistence directory stops the replay with a corruption warning; delete the directory first.
- **`no-cache` naming a content field**: `no-cache="Content-Encoding"` stored the encoded body without its `Content-Encoding`, so a cache hit served compressed bytes labeled as identity. When the list names `Content-Encoding`, `Content-Type`, `Content-Range` or `Vary`, the directive now counts as plain `no-cache`, which RFC 9111 section 5.2.2.4 allows.
- **Spec-compliant conditional requests from the cache**: `If-None-Match` split entity tags on every comma, although a tag may contain one, and read only the first line. A malformed field could still match. `If-None-Match: *` counted even when repeated or combined with tags. Now the field is parsed as RFC 9110 section 13.1.2 defines it, an invalid one never produces a `304`, and `*` counts only on its own. `If-Modified-Since` with several values is now ignored (section 13.1.3).
- **Spec-compliant `Vary` parsing in the cache**: a `Vary` line with a non-UTF-8 byte was skipped, so the response was keyed on too few headers, and an element that is not a header name failed the request. `Vary` is now read as a list of field names on every line (RFC 9110 section 12.5.5), and a response whose `Vary` names something that is not a header name is not stored.
- **`Connection` options are always stripped from stored responses**: a `Connection` line with a non-UTF-8 byte was skipped, so the hop-by-hop fields it named were stored and replayed from the cache. `Connection` is now read as a token list on every line (RFC 9110 section 7.6.1), so one bad element can't hide the others.
- **LiteSpeed header parsing**: one non-UTF-8 element no longer hides the rest of an `X-LiteSpeed-*` line. `X-LiteSpeed-Cache-Control` names are case-insensitive, as in LiteSpeed. `max-age=+60` and `max-age=120abc` are now rejected rather than accepted or misread. Under `litespeed_override_cache_control`, only an `X-LiteSpeed-Cache-Control` field that sets scope, storage or lifetime replaces the standard rules. An unreadable field, or one with only unknown directives or `no-vary`, leaves the origin's `private` and `no-store` in force, where before it let a private response be stored as public. `no-vary` counts only without an argument, so `no-vary=0` no longer drops the vary cookies from the cache key.
- **Spec-compliant `Cache-Control` parsing**: the cache split `Cache-Control` on every comma and skipped a whole line that held a non-ASCII byte. A directive inside a quoted string, such as `no-store` in `ext="a, no-store, b"`, counted as a directive, and a valid `no-store` next to `obs-text` was missed. Ferron now parses the field as RFC 9111 section 5.2 defines it. Request headers are read on every line, not only the first. `no-cache=Set-Cookie` (token form) and `private="Set-Cookie"` are now honored, where they were ignored before. Quoted `max-age="60"` is accepted, `max-age=+60` is rejected, the first of duplicate directives wins, and an invalid `max-age` makes the response stale. Request `max-age=00` now asks for revalidation like `max-age=0`. A malformed `public`, `must-revalidate` or `s-maxage` still restricts caching but never permits storing a response to an authorized request (RFC 9111 section 3.5). A quoted string that is never closed hides the rest of its line, so a response with one is not stored, and a request with one revalidates and stores nothing: the hidden part may have been `private` or `no-store`.
- **No lock held while a persistent zone loads**: the first request for a cache zone with persistence held a lock on part of the zone table while it read the zone from disk. Another request on the same worker thread that needed that part of the table could block the thread. Zones are now loaded without that lock, and each zone is loaded once.
- **Long URLs with non-ASCII characters no longer crash the server**: a request whose path held raw UTF-8 could stop the whole process, when a multi-byte character crossed byte 48 of the cache key that Ferron shortens for its logs. The key is now cut at a character boundary.
- **Cache settings of a `location` apply reliably**: Ferron parsed the `cache` settings once per hostname, so the first request after a start or reload decided them for the whole host. A `location` with `cache false` was cached when another page was requested first, and when the `location` was requested first the whole host stopped caching. The same applied to `vary`, `purge_method` and every other nested directive. Each `location` and `if` block now gets its own settings.
- **Non-ASCII, empty and absent values have separate cache entries**: a request header with a non-ASCII byte was left out of the cache key, so a response stored for `X-V: é` answered requests without `X-V`. One non-ASCII cookie hid every cookie on its line, so a response stored for `logged_in=alice; n=José` answered a client with no cookies. An absent header or `vary_cookies` cookie also shared its entry with an empty one. All of these now have different keys. With `persist`, entries stored by an earlier version are dropped at startup and refetched, since their keys can match the wrong request.
- **`206`, `304`, `412` and `416` responses are never stored**: when a client sent `If-None-Match` for a page that was not cached and the origin answered `304` with `Cache-Control: public`, that empty `304` was stored and served to every other client until it expired. `206`, `412` and `416` responses could be stored in the same way. These statuses answer one request's precondition or range, so they now always pass through.
- **A `304` can end the storage of an entry**: when the origin answered a revalidation with `304` and now said `private`, `no-store` or `no-cache`, the cache updated the lifetime but kept serving the public entry to every client. The caching rules are now applied to the updated headers, and an entry they no longer allow is dropped. With `litespeed_override_cache_control`, an `X-LiteSpeed-Cache-Control` header on the `304` now counts, where it was ignored before.
- **`Cache-Control: only-if-cached` no longer delays other requests**: when such a request found an expired entry, it got its `504` but stayed registered as the request that refreshes the entry. Later requests for the page waited for it, up to `coalesce_timeout` each, or kept getting the stale entry for its whole `stale-while-revalidate` window. The registration now ends with the request.
- **Revalidation asks only about the cached copy**: when the stored entry had no `ETag` or no `Last-Modified`, the client's own `If-None-Match` or `If-Modified-Since` went to the origin with the revalidation. A `304` about the client's copy then renewed the entry, which could be outdated. Ferron now sends only the validators of the stored entry.
- **An empty purge `shared_secret` is a configuration error**: with `shared_secret ""` in `purge_propagation`, any client could purge the cache by sending `X-Purge-Source: propagation` and an empty `X-Purge-Secret`. An empty or blank secret now fails configuration validation, and no purge request can match one.
- **The global `cache` block no longer enables caching**: a global block with `zone`, `persist` or any directive other than `max_entries` turned the cache on for every host, including hosts without `cache`. It now only sets up zones and persistence, as documented, and each host needs its own `cache`, or one in a `*` host, which named hosts inherit. A host block with only `max_entries`, which did not enable caching before, now does. Check that hosts you want cached have a `cache` directive.
- **Persisted cache files are private to the server's user**: the snapshot file and the persistence directory were created with the default permissions, usually readable by every local user, although they can hold private responses. On Unix, new snapshot files now have mode `0600` and new directories mode `0700`. Existing directories keep their permissions, so consider `chmod 700` on the directory in `persist`.
- **A private purge only touches the client's own entries**: `X-LiteSpeed-Purge: private, ...` on a response to a request without a username or private cookie removed the matching private entries of every user, so an anonymous visitor could empty the private cache through a page that sends this header. Such a purge now matches nothing. An authorized `PURGE` request still removes the public and private entries of its URL for all users.
- **A shared vary cookie no longer shares `private` responses**: a cookie in `vary_cookies`, or an automatic `_lscache_vary` cookie, counted as the identity of a client. With `vary_cookies logged_in`, a `Cache-Control: private` page of one user was stored and served to every user with the same `logged_in=1`. Ferron now stores private responses only for an authenticated user or a recognized session cookie, such as `phpsessid`. Vary cookies still separate stored responses. Sites that relied on them to cache private pages get those pages from the origin instead.
- **Long session cookies no longer share private responses**: the key of a `private` response used only the first 256 characters of a session cookie and only 8 session cookies, so two users whose cookies differed after that got each other's stored responses. A request over these limits now counts as having no client identity, and its private responses are not stored.
- **Repeated cookies are part of the cache key in full**: for `Cookie: a=1; a=2`, the key used only the last value, while many applications, such as PHP, read the first. A client could then store the response for `a=1` as the one for `a=2`, or reach another variant or session through the last value. All values are now used, in order. A cookie name without `=` counts as an empty value instead of being ignored. With `persist`, entries that an earlier version stored are dropped at startup.
- **The `Host` header can't stand for a part of the path**: the cache key joined the host and the path without a separator. On a `*` host with `cache`, a request for `/secret` with `Host: example.com/admin` got the stored response of `example.com/admin/secret` without passing the authentication of `/admin`, and could store a response for that URL. The two parts are now separate. With `persist`, entries that an earlier version stored are dropped at startup and refetched.
- **Listeners and forward proxy targets have separate cache entries**: the cache key held the `Host` header but not the listener, so a request to `a.test:8080` with `Host: a.test:8443` got the page that `a.test:8443` had stored for an authenticated user, even though only that block had `auth_to` or `basic_auth`. Host blocks for different IP addresses had the same problem when they shared a zone. With `cache` and `forward_proxy` in one block, a request for `http://evil.test/page` with `Host: good.test` stored the page of `evil.test` for everyone who asked for `http://good.test/page`. The key now also holds the port of the listener, the host block that applies, and an absolute request target. Behind `protocol_proxy`, the port is the one that Ferron listens on, not the one in the PROXY header. HTTP/1.1, HTTP/2 and HTTP/3 on one port still share entries.
- **`if` and `if_not` blocks have separate cache entries**: the cache key did not hold which of these blocks a request matched. With `cache` and a block such as `if mobile { root /srv/mobile }`, the first client decided which page every client got until the entry expired, and a page meant only for some clients could reach others. Clients now share a response only if they match the same blocks. A host with many `if` blocks can store more responses for one URL than before, which lowers its hit rate. `vary` settings that only served to separate these responses are no longer needed. The key fingerprint in access logs has a new part, `c=`, for the matched blocks.
- **Client certificates have separate cache entries**: on a host with `client_auth` and `cache`, a response that the backend made for one client certificate, for example from `request_header X-Client-CN "{{mtls.cn}}"`, was stored and served to clients with other certificates. `Vary` on that header and the `vary` directive didn't help, because the client doesn't send the header. The cache key now holds the SHA-256 of the verified client certificate, for public and private responses. A load balancer with one certificate still shares entries between all visitors, and hosts without `client_auth` are not affected. Clients with their own certificates no longer share entries, so the hit rate can be lower. A purge removes the entries of all certificates. The access log shows the start of the digest as `i=` in `ferron.cache.key_fingerprint`. Entries persisted by an older version are dropped once after the upgrade.
- **Requests with an unclear host bypass the cache**: a request without a usable `Host`, or with a `Host` that differs from an absolute request target, is now answered without the cache and reported as `ambiguous-host`. A `PURGE` whose `Host` differs from its target gets `400 Bad Request`, and an `X-LiteSpeed-Purge` in the response to such a request is ignored. Without a `Host`, a purge applies to the name of the matched host block instead of the whole zone.
- **A purge finds responses whose path Ferron changed**: a `location` removes its prefix from the path, and `rewrite` can replace it. Ferron remembered only the changed path, so `X-LiteSpeed-Purge: url=/blog/post` from an application under `location /blog` removed nothing, and neither did `PURGE` when `rewrite` had given the stored response another path. A purge now finds a stored response by the URL that the client requested, and as before by the changed one. The control plane now gets both paths for a `PURGE` when they differ.
- **A purge reaches every port of a host**: `PURGE` and `X-LiteSpeed-Purge` compared the `Host` header with its port, so a purge for `example.com` left the entries stored for `example.com:8443` in place. The port no longer counts. A purge through any listener now removes the entries of the hostname on all listeners that share the zone.
- **`handle_error` blocks don't use the cache**: with `auth_to` in a location and `handle_error 401 { auth_to false ... }`, a client without credentials got the protected page from the cache instead of the login page, once a logged-in user had loaded it. When the client without credentials came first, the login page was stored and served to logged-in users. A `handle_error` block now neither reads nor stores cache entries.
- **A `Vary` header that first appears on a `304` counts**: when a stored response had no `Vary` and the origin answered a revalidation with `304` and `Vary: X-User`, the entry stayed and answered every user. An entry is now dropped when the `304` says that the response varies on something that the stored key doesn't hold, or on `*`. This includes `X-LiteSpeed-Vary` with `litespeed_override_cache_control`.
- **Cookie names that PHP rewrites can't poison the cache**: with `vary_cookies logged_in` and a PHP application, a client could send `Cookie: logged.in=1`, which PHP reads as `logged_in`. Ferron stored the response as the one for clients without the cookie. A response is no longer stored when the request has such a cookie for a name in `vary_cookies`, `X-LiteSpeed-Vary` or the automatic `_lscache_vary` cookies. If your application uses both `a.b` and `a_b` as cookie names, and one of them is a vary cookie, responses to clients that send the other one are not cached.
- **An invalid `Expires` means already expired**: a response with `Expires: 0`, `Expires: -1` or another value that is not an HTTP date was treated as if it had no `Expires`. With a `Last-Modified` header, Ferron then stored it for a tenth of its age, although the origin asked for no caching. Such a response is now stale as soon as it is stored, as RFC 9111 section 5.3 requires.
- **`vary_cookies` without usable names is a configuration error**: `vary_cookies` with no names, or with a value that is not a string, was accepted and the name was dropped. A name that no cookie can have, such as `lang=en`, was accepted too. The cookie was then not part of the cache key, so clients with different values got the same response. The error names the directive.
- **Warnings for purging no longer miss cases**: `ferron doctor` gave no warning for a `control_plane_url` with `http://`, although it sends the shared secret in clear text, and none for a `purge_allowed_ips` with another spelling of the whole address space, such as `::0/0`. Both are now reported.
- **Persisted zones have their own directories**: a zone called `..` wrote its files outside the `persist` directory, and zones such as `a b` and `a_b`, or a named zone and a host with the same name, shared one directory and lost each other's entries. The global zone is now stored in `@global`, and a named zone in `zone@` and its name. These zones start empty once, and their old directories can be deleted. Names that are too long for a file system are shortened and end with a hash. Most hosts keep their directory.
- **`max_entries` is a real limit**: the cache splits its entries over several parts and gave each part at least one, so a small `max_entries` was exceeded. With `max_entries 1`, a zone could hold a response per part, for example 16 on a machine with 4 CPUs. The limit now holds, also after a reload that lowers it.
- **IPv4-mapped ranges work in `purge_allowed_ips`**: an address or range such as `::ffff:192.0.2.0/120` matched no client, so Ferron refused their `PURGE` requests. It now counts as the IPv4 range.
- **Rate-limit answers are never stored**: a `429 Too Many Requests` with `Cache-Control: public` or `s-maxage` was stored, so one client's rate limit was served to every other client until it expired. `428`, `429`, `431` and `511` responses now always pass through uncached, as RFC 6585 requires. With `persist`, the stored responses of earlier versions are dropped once at startup.
- **`Proxy-Authentication-Info` is not stored**: with a proxy that asks for a login in front of the origin, the cache stored this header of one client's response and sent it to other clients. It is now left out of stored responses, like `Proxy-Authenticate` and `Proxy-Authorization` (RFC 9111 section 3.1).
- **A failed write is reported as failed**: when a page was stored with `stale-if-error` and a `POST`, `PUT`, `DELETE` or WebSocket request for the same URL got a 5xx error from the backend, the client got `200` with the stored page, as if the write had worked. `stale-if-error` now answers only `GET` and `HEAD` requests.
- **`stale-if-error` covers `500`, `502`, `503` and `504` only**: any 5xx status, such as `501 Not Implemented` or `505`, was replaced by the stored page. Statuses that RFC 5861 does not list as an error now reach the client.
- **A `304` no longer changes the `Content-Length` of a stored page**: when a backend sent `Content-Length: 0` or another size with `304 Not Modified`, clients got the stored page with that wrong length, so it was cut off or the connection failed. The stored length is now kept.
- **A `304` for another version no longer refreshes an old page**: when a backend answered a revalidation with `304 Not Modified` and the `ETag` or `Last-Modified` of a different version, Ferric gave the old page the new `ETag` or `Last-Modified` and kept serving it as current. The page is no longer updated then. With another `ETag` it is also removed, and the next request fetches the current one.
- **The order of repeated `Vary` headers counts**: when a request repeated a header that `Vary` names, the cache sorted its lines, and it ignored extra spaces inside every value. A client could so make its own response answer other clients that sent the same lines in another order. The cache key now has the lines in their order, and only `Accept-Encoding` and `Accept-Language` ignore inner spaces.
- **A write removes the stored page**: after a successful `POST`, `PUT`, `PATCH`, `DELETE` or unknown method, `GET` requests for the same URL still got the stored page until it expired. Such a request now removes every stored response for its URL on that host, and a `GET` that was already on its way doesn't bring the old page back. URLs in `Location` or `Content-Location` are not touched.
- **The age of a page from another cache counts**: when the backend is a CDN or another cache, Ferric ignored its `Age` header and served the page for its whole `max-age` once more, with `Age: 0`. The reported age and the time that the backend took to answer now count toward the lifetime, also after a `304`. Requests that waited while the backend made the page still share it when its lifetime is shorter than that. Responses that Ferric doesn't answer from the cache keep the `Age` of the backend.
- **Conditional requests get the right answer from the cache**: a stored `404` or redirect was answered with `304 Not Modified` when the request had a matching `If-None-Match` or `If-Modified-Since`, so the browser showed its old copy. The stored status is now sent. In turn, a browser that has the current page gets a `304` also when Ferric just revalidated the page or serves it stale, and `If-Modified-Since` works for pages without `Last-Modified`.
- **The newest of several matching pages is served**: after an upstream started to send another `Vary` for a page, the cache kept serving the first response it had stored until that one expired, even when it had a newer one. It now picks the most recent by `Date`.
- **`Cache-Status` follows RFC 9211**: parsers read a stale answer as two caches, because of an unquoted comma in `detail`, and rejected `stored=true` and `fwd=hit`. The value now looks like `FerricCache; fwd=uri-miss; stored; detail=storable`, with `stored=?0` for a response that was not stored and `fwd=stale; fwd-status=304` for a revalidated one. `fwd` names the reason, such as `method`, `uri-miss`, `vary-miss`, `request` or `stale`. The `Cache-Status` of a CDN or another cache in front of the backend is kept, and the local `504` for `only-if-cached` no longer has one. Check scripts that search for `fwd=miss` or `stored=true`.
- **A `no-store` request leaves the cache as it is**: when a request with `Cache-Control: no-store` caused a revalidation, the header fields of the `304` were written to the stored page, and to disk with `persist`. Only that client gets them now.
- **A `HEAD` request that finds a new version refreshes the cache**: when the backend answered `HEAD` with another `ETag`, `Last-Modified` or `Content-Length` than the stored page has, `GET` requests still got the old page until it expired. The stored page is now stale from then on, and an answer with the same values updates its headers and lifetime. An answer with `Set-Cookie`, or to a request with `Authorization` that doesn't permit shared use, updates nothing.
- **`must-understand` is followed**: a response with this `Cache-Control` directive and a status that HTTP doesn't define, such as `299`, was stored. It now passes through uncached.
- **`stale-if-error` works for its whole window**: with `max-age=300, stale-if-error=3600` and no `stale-while-revalidate`, the stored page was removed right after it expired, so an error of the backend reached the client from second 301 on. The page is now kept and used for the documented time, unless `must-revalidate` or a similar directive forbids it.
- **Two writes at the same time no longer let an old page into the cache**: when two requests such as `POST` for one URL ended at the same moment, Ferric could remember the earlier time, and store a response that the backend had made before the later write.
- **The check of the purge secret no longer shows its length**: a client could learn from the time of a `403` to a `PURGE` with `X-Purge-Source: propagation` whether its `X-Purge-Secret` was as long as `shared_secret`. A `shared_secret` with characters outside ASCII also works now. It was always refused.
- **Evicted entries stay away after a restart**: with `persist`, an entry that `max_entries` evicted was not removed from the journal, so it could come back after a restart, and take the place of one that was still in use. A stored response that was too old to restore could also bring an even older one for the same key back.
- **Concurrent requests, purges and expiries keep the cache consistent**: a response that was stored while the last entry for its URL was removed could become unreachable, and take up space until it expired. The cleanup of expired entries could remove a response that had just replaced one, and a `304 Not Modified` could bring back an entry that was purged at the same moment. Lowering `max_entries`, and restoring more entries than fit, left some memory in use for every entry that was dropped.
- **A purge also counts for responses on their way**: a page that the backend made before a `PURGE` or an `X-LiteSpeed-Purge`, but that arrived after it, was stored, so the old page stayed in the cache until it expired. It now goes only to the client that asked for it, with `purged-meanwhile` in `Cache-Status`. A `304 Not Modified` on its way no longer makes an entry fresh again after a `stale` purge.
- **A `304 Not Modified` can purge and set cookies**: when a `304` confirmed a stored response, Ferric ignored its `X-LiteSpeed-Purge`, `Set-Cookie` and `LSC-Cookie`. The purge now runs, and the client gets the cookies, which are not stored. `X-LiteSpeed-Purge` also counts in an error that `stale-if-error` replaces with a stored response.
- **A public purge reaches private responses with a `public:` tag**: `X-LiteSpeed-Purge: tag=prices` left a private response with `X-LiteSpeed-Tag: public:prices` in the cache.
- **A purge is sent to the other instances also when nothing matches here**: with `purge_propagation`, an instance sent the webhook only when it had an entry to purge itself, so the others kept the page. A `private` purge of one client is no longer sent. The other instances would have purged the path for every client.
- **A purge counts after a restart also when the disk is slow**: with `persist`, Ferric dropped the oldest waiting records when it could not write them fast enough. If one of them was the removal of a purged entry, the entry came back after a restart. Ferric now writes a new snapshot in this case.
- **A write error can't bring purged responses back**: after an error, Ferric stopped persisting the zone, but kept the files, and restored them at the next start without the purges since the error. It now removes them.
- **A failed cache snapshot is retried after five minutes**: Ferric tried again several times per second, with a warning each time.
- **Cache snapshots work on Windows**: Ferric tried to sync the directory, which Windows can't do, so each snapshot was reported as failed.
- **A host joins a named zone only with `zone`**: when the global `cache` block defined zones, every host without its own `zone` used the last one, against the documented order. It now gets a zone of its own, with the global `max_entries`. A `max_entries` in the `cache` block of a wildcard host no longer turns that into a global zone for all hosts, or changes the size of the global zone.
- **A waiting request notices a response that is ready at once**: when the leader of a coalesced fetch completed just before another request started to wait for it, that request waited for the whole `coalesce_timeout`.
- **`enable_stale_while_revalidate "false"` is a configuration error**: a value in quotes is not a boolean, and turned `enable_stale_while_revalidate` and `enable_stale_if_error` on whatever it said.
- **`ferric doctor` warns about `persist_private` in a `zone` block too**: it did so only for the `cache` block.
- **`ferric directives` lists `persist`, `persist_interval` and `persist_private`**: it also no longer says that `purge_propagation` takes a boolean.
- **`X-LiteSpeed-Purge: *~s` marks everything as stale**: it was read as a tag with the name `*`, so nothing was purged. An empty tag or URL, as in `tag=`, is now ignored.
- **`Cache-Control: no-cache, no-store` on a request asks the backend**: `no-store` hid the `no-cache` next to it, and a `Pragma: no-cache`, so a forced reload of a browser that sends both could get the stored page. The page is now revalidated, and the answer isn't stored.
- **`Cache-Status` and the logs name the reason for a bypass and for a refused `Vary`**: a request with another method, `Range` or `Upgrade` was reported as `eligible`, and a response with `Vary: *` or an invalid `Vary` as `storable`, though nothing was stored. The reasons are now `request-method`, `request-range`, `request-upgrade`, `vary-any` and `vary-invalid`.
- **A response with an unreadable `Last-Modified` and no lifetime isn't stored**: it was stored as already expired, and took a place that nothing used. An absent `Last-Modified` was already handled this way.
- **A response with an unreadable `Last-Modified` and no lifetime isn't stored**: it was stored as already expired. An absent `Last-Modified` was already handled this way.
- **`Proxy-Connection` isn't stored**: this old field is about one connection, and was sent again with each cached response.
- **Trailers reach the client when the response is stored**: the cache dropped them, for example a checksum. They aren't stored: a response from the cache has none.
- **`Cache-Status` no longer says `stored` in a zone with `max_entries 0`**: such a zone stores nothing. Ferric now sends `stored=?0` with `zone-without-capacity` in `detail`, and doesn't count the response as stored in the metrics.
- **Cache zones that a reload removes free their memory**: Ferric kept the responses of a host or zone that is no longer in the configuration until the process ended. With `persist`, waiting changes are written first, and a later configuration with the same zone restores them.
- **Responses that wait to be written to disk use a limited amount of memory**: with `persist`, up to 8192 of them could wait for a slow disk, whatever their length. Now at most 64 MiB wait for each zone. Above that, Ferric writes a new snapshot instead, as it did before at 8192.
- **Empty responses stay empty after a restart**: with `persist`, a stored response without content, such as an empty `200`, came back from the disk as the built-in error page of its status.
- **A request with `no-cache` or `no-store` during a fetch**: it isn't answered with the response that another request fetches at the same time.
- **`enable_stale_while_revalidate false` with concurrent requests**: a request that waited for another one never gets the expired response.
- **`Date` of a stored response**: when the upstream sends no `Date`, a stored response has the time when Ferric received it. Each answer from the cache had the current time before, next to an `Age` that said otherwise.

#### HTTP server core

- **Many HTTP correctness improvements**: improved overall HTTP protocol correctness (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-0416)).
- **Proper extended CONNECT support**: previously, extended CONNECT requests for HTTP/2 and HTTP/3 were not handled correctly, which could lead to connection stalls or dropped connections. This has been fixed.
- **`mtls.cn` variable fix**: fixed `mtls.cn` resolving to an empty string due to improper parsing of the common name (CN) of the client certificate. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1027))
- **Requests for missing files no longer use up memory**: the error of opening a file was cached for each path and never removed, so a client that requested many different missing paths made memory use grow without a bound. The cache now holds at most 256 paths per thread and removes expired errors.
- **Silent clients are disconnected**: a client that connected to a TLS or PROXY protocol listener, on TCP or a Unix socket, and then sent nothing stayed connected for as long as it wanted, so a few clients could use up all file descriptors. A client now has 15 seconds to send the PROXY header and finish the TLS handshake, or 60 seconds on a listener where a host has `client_auth`, because the user may have to choose a certificate or enter a PIN. Shutting down a listener also closes connections that are still in this phase.
- **HTTP/3 endpoints no longer use more memory over time**: each time an HTTP/3 endpoint waited for data it stored another waker, which was removed only when another thread passed it a datagram. The queue of passed datagrams had no limit either, so a client could fill it faster than the endpoint read it. An endpoint now stores one waker and queues at most 1024 datagrams.
- **Requests with an invalid host get `400 Bad Request`**: Ferron accepted any visible text in `Host`, such as `example.com/admin`. A client could use this to make a request for one path look like a request for another where Ferron or a backend joins the host and the path, and read or replace cached responses of protected pages. The host must now be a name or an IP address with an optional port, on every HTTP version.
- **A refused reload keeps the whole previous configuration**: when a certificate, key, `ca` or `compression_dictionary` file could not be read, the HTTP server had already switched to the new configuration, or some of its ports had. With a mistyped upstream `cert`, every request then got `502 Bad Gateway`. Ferron now checks everything that can fail before it changes anything, and logs an error when it refuses a reload.
- **Unsupported wildcard hostnames are refused**: an HTTP host block for a name such as `www.*.example.com` or `*.*.example.com` was accepted, but matched other names than it says, and when two such blocks matched the same names, the one that applied could change with each start. `ferron validate`, startup and reload now report an error for a `*` that is not the whole name or the whole first label, as in `*.example.com`.
- **Reused HTTP/1.1 connections survive a reload better**: a response in progress during a reload or a stop had no `Connection: close`, although Ferron closed the connection after it, so a client or load balancer could send its next request into a closed connection. The response now has the header. A request that has already arrived on an idle connection is answered instead of dropped.
- **Bans, limits and redirects come first in every build**: in a build without some of the optional modules, such as one without `basic_auth`, `auth_to` and the cache, `forward_proxy`, `scgi`, `fcgi`, `proxy`, `early_hints` or the content of a `status` could come before `abuse_protection`, `rate_limit` or the redirect to HTTPS. The order no longer depends on which modules a build has. The default build is not affected.
- **Global directives are not applied twice without a matching host**: for a request that no host block matches, Ferric read the entries of the last global block twice for directives that can repeat and are not inherited.

#### Reverse proxy

- **The body of a `GET` reaches HTTP/1.1 backends**: a `GET` or `HEAD` request over HTTP/2 or HTTP/3 that had a body without a `Content-Length` arrived without it, and with no error.
- **Expired backend certificates are noticed**: new TLS connections to a backend continued an earlier session, which does not check the certificate again, and each of them made the next one possible. A busy proxy could therefore use an expired certificate until the next reload. For new connections, Ferron now checks the certificate of each backend at least once an hour.
- **Cookie affinity fix**: the reverse proxy no longer sets an affinity cookie when using cookie-based affinity and it is already set.
- **Reverse proxy stall fix**: after some closed idle connections get evicted from the connection pool, the idle connection count did not decrease. This would cause the reverse proxy pool selection to hang, because the pool was wrongfully marked as at capacity. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1028))
- **EWMA correctness fix**: previously, the reverse proxy incorrectly calculated decayed EWMA based on time elapsed since last measurement alone, by calculating an exponent of Euler's number (_e_) instead of 2. This lead to possibly incorrect conclusions for `p2c_ewma` load balancing algorithm.
- **`default_ewma` is applied**: in a `p2c_ewma` load balancer block, `default_ewma` overwrote the decay half-life instead of setting the default EWMA, so the default stayed at 100 ms and `decay_half_life` could be replaced. It now sets the default EWMA only.
- **Out-of-range `priority` is rejected**: a backend or SRV `priority` below 0 or above 65535 was silently clamped. Configuration validation now reports it.
- **PROXY protocol with mixed address families**: when the client and local addresses were one IPv4 and one IPv6, a `v2` header failed and the upstream connection was not made, and a `v1` header sent `TCP6` with an IPv4 address. Both versions now send the IPv4 address as an IPv4-mapped IPv6 address, and IPv4-mapped addresses on both sides are sent as IPv4.
- **`ferron.proxy.pool.outstanding` no longer drifts up**: each idle connection found dead or not ready on reuse was dropped without being counted as returned, so the gauge grew by one each time. It now goes back down.
- **`X-Forwarded-For` and `Forwarded` chains on several lines are kept**: when a trusted proxy sent one of these headers on more than one line, only the first line was sent on, with the client address added, and the rest was lost. A backend that reads the client address from the end of the chain could then use the wrong one. All lines are now joined into one.
- **Active health checks work again**: the first `active_check` probe hit a panic while Ferron set up its TLS client. A release build ended the whole server process on the first request to such an upstream. Probes of `https://` upstreams could not work either. Both now work, and probes present the client certificate of the upstream (`cert` and `key`).
- **A client certificate that cannot be used is an error**: with `cert` and `key` on an upstream, Ferron connected without a client certificate if the key did not belong to the certificate or had an unsupported type, or if only one of the two was set. Startup and reload now fail with the name of the file, also for files that are missing, unreadable or empty. `cert` on an `http://` upstream is an error as well. Before you upgrade, run `ferron doctor`.
- **A `ca` bundle that cannot be used is an error**: a `ca` value that was not a string was ignored, and Ferron trusted the public certificate authorities instead of the private one. A bundle that was missing or had no certificate was only noticed when requests failed. Startup and reload now fail in these cases. `ferron validate` also no longer reports `ca` as an unused directive.
- **A `proxy` block that fails for a request answers `502 Bad Gateway`**: if a setting could only be checked during a request and was invalid, such as a `cert` path with a variable, Ferron skipped the reverse proxy and let the rest of the host answer, for example with static files. It now answers `502` and logs the reason as before.
- **`no_verification` and `ca` no longer affect other hosts**: when two `proxy` blocks used the same upstream URL and only one set `no_verification` or trusted another `ca`, the other could reuse a pooled connection whose certificate it would have refused. The same applied to `http2` and `http2_only`. Such connections are now kept apart.
- **Upstreams with the same hostname keep their own settings**: when several `upstream` or `srv` entries used the same hostname, port and DNS servers, the first one to resolve it also set the scheme, path, client certificate, weight, limits and timeouts of the others, until the DNS record expired. A backend could get the client certificate of another block or a plain `http://` request, and a replaced certificate was not used after a reload. Ferron now caches only the DNS answer.
- **`srv _https._tcp...` uses TLS**: Ferron connected to the backends of every SRV record over plain HTTP, also for the `_https` service and when `cert` and `key` were set, as in the mTLS documentation. Names that start with `_https.` now use TLS with certificate checks. `cert` on any other SRV name is a configuration error. If your `_https` backends speak plain HTTP, rename the record before you upgrade.
- **Upstreams with an IPv6 address work**: a URL such as `http://[2001:db8::1]:8080` was taken for a hostname that needs a DNS lookup, and every request failed. With `https://`, the TLS handshake also failed because of the brackets. The certificate is now checked for the address.
- **The log says why a backend refused a connection**: when a backend refused the client certificate, the log showed only `connection error` or `operation was canceled`. It now names the TLS alert, such as `CertificateRequired` or `UnknownCA`. Messages about failed health checks also have the reason.
- **A reload replaces upstream connections**: after a reload, idle connections that were opened with the old client certificate or trusted authorities stayed open until the backend or the idle timeout closed them. A reload now retires every pooled upstream connection. Requests in progress finish on theirs.
- **Clients cannot forge a header that `request_header` sets**: with `request_header X-User "{{mtls.cn}}"`, a client could also send `X_User`, and a CGI, WSGI or similar backend could read that one as the verified user. Ferron now drops client headers that differ only in hyphens and underscores from a header that it replaces or removes, and from `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Real-IP`.
- **One broken system certificate does not disable the others**: if any system CA certificate could not be loaded, Ferron silently ignored all of them for HTTPS upstreams, and backends with a certificate from a private system CA got `502 Bad Gateway`. It now skips only the broken ones and logs a warning. The system certificates are read once per configuration load, also for upstreams with a client certificate.
- **Active health checks use the Unix socket**: for an upstream with `unix`, probes connected to the TCP address in the URL. A healthy backend was marked unhealthy and answered `503`, or a service on that address was checked instead. Probes now connect to the socket.
- **DNS lookups of upstreams recover from failures and respect the TTL**: after one failed lookup, all requests for that hostname or SRV name could hang for up to a minute. After a successful one, an address could be used for up to a minute past its TTL. Ferron now looks a name up again as soon as its TTL ends, with one lookup for all waiting requests. If the DNS server does not answer, it keeps the last known addresses for up to 24 hours and logs a warning.
- **One host's TLS or probe settings no longer take a backend down for others**: hosts that named the same backend shared its circuit breaker and its health, even with a different `ca`, `no_verification`, HTTP version or `active_check`. A wrong `ca` on one host gave the others `503 Service Unavailable`. The state, and the count for `limit`, is now shared only between hosts with the same settings.
- **A reload stops all health checks of the old configuration**: a request that was in progress during the reload could start the old checks again. They went on until the next reload, and could mark a healthy backend as unhealthy if `active_check` had changed.
- **An upstream with a client certificate is never used without TLS**: Ferron sent requests in cleartext and without the certificate if the URL of the upstream had no scheme, such as `backend:8443`, or if a variable in the URL gave an `http://` URL. The first is now a configuration error, and for the second the request gets a `502 Bad Gateway`.
- **More spellings of a controlled header are dropped**: a client could still send `X.User` or `X~User` next to an `X-User` that `request_header` sets, and some backends read those as the verified header. Ferron now drops client headers that differ from it only in characters other than letters and digits.
- **`request_header -X_User` keeps `X-User`**: a removal of the underscore spelling, a common defence against forged headers, also removed the header with hyphens, so a backend behind two proxies lost the verified identity. This affected only unreleased versions.
- **Idle connections no longer block requests**: when the connection pool was full of idle connections to other backends, or of idle connections for other clients with `proxy_header`, a request waited for its own connection until its `timeout` ended. Ferron now closes an idle connection to make room: a closed or expired one first, else the least recently used one. Requests that wait for a connection are now also served in order by the thread that they run on, so that a freed connection can't go unnoticed.
- **A request waits only briefly for a free connection**: when other requests used every connection that `limit` or `proxy_concurrent_conns` allows, a request waited until its `timeout` ended, by default for minutes. It now waits for at most the `connection_timeout` of the upstream (2 seconds by default), then goes to another backend or gets a `503 Service Unavailable`. If you use `limit` to queue requests for a slow backend, raise `connection_timeout`.
- **Connections that are not reused count until they end**: with `keepalive false`, or with a full connection pool, a connection to a backend stopped counting toward `limit` and `proxy_concurrent_conns` once the response headers were there. If clients read responses slowly, Ferric could have more connections open than these limits allow.
- **Active health checks connect the way requests do**: probes sent no PROXY protocol header with `proxy_header`, and used HTTP/1.1 for a cleartext backend with `http2` or `http2_only`. A backend that needs either was marked unhealthy although requests worked. Probes over TLS now also offer HTTP/2 only if `http2` or `http2_only` is set.
- **Health checks: `consecutive_fails` counts failures in a row.** A probe that passed did not reset the count while the backend was healthy, so isolated failures added up, even days apart, and took a working backend out of rotation. With a single backend, clients then got `503`.
- **A DNS failure no longer hides behind another answer**: for one upstream hostname, Ferron asks for A and AAAA records, and tries the search domains of `/etc/resolv.conf`. If the DNS server failed for the real records but one of the other questions had the answer "no such record", often from a cache, Ferron took the name for gone, dropped the last known addresses and answered with `502`. This hit backends with only an A record, and `srv` names on hosts with a search domain. A name now counts as gone only if every answer says so.
- **Hosts with the same upstream share its health probes**: hosts whose `proxy` blocks had the same upstream with the same settings each sent their own probes, but counted the results together. The backend got a multiple of the configured probes, and `consecutive_fails` and `consecutive_passes` were reached that much faster. One probe per `interval` is now sent.
- **Session affinity follows a change of the backends**: when a DNS change replaced one backend with another of the same weight, `affinity` kept its old table. Clients were then sent to backends that did not match their key, and moved again later. Ferron now updates the table whenever the backends change, and only the clients that consistent hashing has to move go to another backend.
- **Session affinity uses every address of a hostname**: with `affinity` and an `upstream` hostname that has several addresses, all clients went to one of them. The same happened with several `unix` sockets that have the same URL. Clients are now spread over all backends. Clients of such upstreams can move to another backend once when you upgrade.
- **Session affinity works with several `priority` tiers**: a client whose key belonged to a backend of another tier was balanced like a client without affinity, so each request could reach another backend. The key now selects among the backends of the tier in use. If a tier fails, clients stick to a backend of the next one, and return to their earlier backend afterwards. When you upgrade, only the clients that were not sticky settle on one backend. Clients of a `proxy` block with a single tier keep their backend.
- **`affinity` is no longer reported as unused**: Ferron logged the warning "`affinity` is unused in the block" at each start and reload, and in `ferron validate`, although session affinity worked. In turn, an `affinity` with an unknown type, a missing or invalid header name, a missing `variable` or an unknown `samesite` value is now a configuration error. It passed validation before, and the host answered every proxied request with `502`.
- **The affinity cookie no longer removes cookies of the backend**: each response that set the cookie of `affinity cookie` lost the `Set-Cookie` headers of the backend. If the first request of a visitor was a login, the session cookie was lost.
- **Session affinity stays cheap with a variable in an upstream**: with `affinity` and a request variable in the URL or `unix` path of an upstream, or in the name in `srv`, Ferron now uses rendezvous hashing instead of a hash ring. Otherwise a client that chooses the value could make Ferron build a new ring for every request. Clients of such blocks can move to another backend once when you upgrade.
- **The circuit breaker no longer blocks a backend for good**: when a failure reopened the circuit at the same moment as another request started a half-open trial, the backend could be refused until a restart. The same happened when the retry budget ran out during a trial.
- **A half-open circuit has exactly one trial at a time**: simultaneous requests could all become trials and reach a backend that had just failed. A slow request from before the circuit opened could also free the trial slot of another request, or count as a passed or failed trial. A result now counts only in the state that the request was sent in.
- **`ferron.proxy.circuit.open_total` and `partial_state` no longer drift**: `open_total` fell by one with each recovery and became negative, and `partial_state` went to `-1` for the `closed` state when a circuit opened. They now match the documentation, also when requests arrive together.
- **A stalled probe no longer stops the health checks**: `timeout` of `active_check` ended when the response headers arrived. With `body_match`, a backend that then stopped sending stopped the checks of all backends in the `proxy` block, so a failed backend stayed in rotation. The timeout now covers the whole probe.
- **Health checks read at most 1 MiB of a response**: with `body_match`, Ferron kept the whole body in memory, however large. It now searches the first 1 MiB, so text after that no longer matches.
- **Old health probes end with a reload**: a probe that was in progress during a reload kept running, and its result could mark a backend of the new configuration as unhealthy.
- **`Connection` works as specified**: Ferron ignored the headers that a client names in `Connection`, so `Connection: X-Foo` still sent `X-Foo` to the backend. In a response, only the first `Connection` line counted, and headers of the backend that the second line named reached the client. Ferron now removes all named headers in both directions, before it adds its own. A client cannot remove `Host`, `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, or a header that `request_header` or `auth_to` sets.
- **WebSocket upgrades with two `Connection` lines work**: `Connection: keep-alive` followed by `Connection: Upgrade` lost the upgrade, and a header such as `Connection: x-upgrade` was treated as one. An `Upgrade` header without `Connection: upgrade` is no longer forwarded.
- **`intercept_errors` no longer keeps connections of a stalled backend**: Ferron read the body of a replaced error response to its end, however long that took. A backend that stalled or sent an endless body kept the connection and its place in `limit` and `proxy_concurrent_conns` for good. Ferron now closes the connection when the body has not ended after 1 second or 256 KiB.
- **Pool statistics no longer grow with every backend URL**: with a request variable in an `upstream` URL, Ferron kept the pool counters and the limit of every URL that a client made it use, until it restarted. It now forgets a backend without connections after it has reported `ferron.proxy.pool.idle` and `ferron.proxy.pool.outstanding` as `0` once, and reports `ferron.proxy.pool.local_limit` only for backends that have connections.
- **Certificate paths with a request variable no longer fill the memory**: with a variable such as `{{request.host}}` in `cert`, `key` or `ca` of a `proxy` block, Ferron kept every file that a client made it read until the next reload, once per spelling of the path. It now keeps the 1024 that requests used last. Files that the configuration names directly stay in memory as before.
- **The backend streams of the reverse proxy are private**: `SendTcpStreamPoll`, `SendUnixStreamPoll` and their drop guard, which could use the state of another thread, are gone. Only programs that use the crate are affected.
- **`proxy_concurrent_conns` follows the configuration**: a reload without the directive kept the old limit until a restart, and now restores the default of 16384. Ferron ignored `proxy_concurrent_conns 0` without a message, and now refuses the configuration. The limit must be at least 1.
- **An invalid entry in `dns_servers` is a configuration error**: Ferron left out entries that are not IP addresses, such as a hostname or an address with a port, without a message. If none was left, it asked the DNS servers of the system instead of the configured ones.
- **Connections are kept after chunked responses**: Ferron closed the HTTP/1.1 connection to a backend after each response with `Transfer-Encoding: chunked`, so every request needed a new connection, and with TLS a new handshake. It now uses the connection again after the last chunk and the trailers. It still closes one whose response was not read to its end or had an error, and now also one that cannot take another request yet.
- **Clients cannot open the circuit of a healthy backend**: Ferron counted an upload that the client broke off as a failure of the backend. After `max_fails` of them, every client got a `503 Service Unavailable` until the circuit closed again. A request that fails because of the client, or before Ferron could ask the backend, no longer counts for the circuit breaker, and Ferron does not retry it. A client that breaks off an upload and still listens now gets a `400 Bad Request` instead of a `502 Bad Gateway`.
- **A slow request cannot hold the half-open trial forever**: a half-open circuit waits for the result of one trial request. If that request did not end, such as a slow upload, every other client got a `503 Service Unavailable` until the pipeline `timeout`, or forever with `timeout false`. After `open_duration` (at least one second), another request now becomes the trial. The earlier one still counts if it succeeds, so a backend that answers more slowly than `open_duration` can recover too. If it fails, the count of `consecutive_passes` starts again. `ferron.proxy.circuit.half_open_timeouts` counts these trials too.
- **Unused backends no longer fill the memory**: if the URL of a backend contained a request variable such as `{{request.host}}`, Ferron kept the circuit breaker state, the connection count and the response times of every backend that a request had ever named, until it stopped. Clients could use up the memory with made-up names. Once Ferron knows more than 1024 backends, it now forgets those that no request used for a minute, except ones with recent failures or active connections. One request looks at no more than 10,000 backends, so that a cleanup does not hold up others. Ferron forgets an open or half-open circuit if no request came for 10 minutes after the end of `open_duration`.
- **Clients cannot open an HTTP/2 tunnel to a backend**: Ferron forwarded `Upgrade: h2c`. If a backend accepted it, the client could send requests through the tunnel that no access rule, authentication or log of Ferron covered. Ferron now drops upgrades to other versions of HTTP and the `HTTP2-Settings` header, and forwards the request itself as normal HTTP. Upgrades to other protocols, such as `websocket`, work as before.
- **HTTP/2 backends get `TE: trailers`**: Ferron dropped the `TE` header of every request. gRPC clients send `TE: trailers`, and some gRPC servers refuse requests without it. Ferron now sends exactly `te: trailers` to an HTTP/2 backend if the client sent that value, and nothing else of `TE`.
- **`dns_servers` accepts a comma at the end**: Ferron refused a value such as `"192.0.2.1,"`, because of the empty entry after the comma. It now skips empty entries. It still refuses a value with commas but no address.
- **A reload always replaces the certificate files of requests**: if the path of `cert`, `key` or `ca` contained a request variable, and a request read the files while a reload took place, Ferron could keep the old files and use them after the reload. It now keeps only files that were read after it.
- **More headers with the client address are safe from `Connection`**: behind a proxy that passes on the `Connection` header of its client, a client could name `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP` or `Fastly-Client-IP` there, and Ferron removed the header that the proxy had set. Ferron now ignores these names in `Connection`, like `X-Forwarded-For`.
- **Slow uploads no longer count as latency of the backend**: Ferron measured the response time of a backend from the start of the request, so it included the time that the client took to send its body. With `latency_threshold`, slow uploads could open the circuit of a fast backend for everyone, and `p2c_ewma` sent fewer requests to it. Both now use the time from the end of the request. If a backend answers before that, Ferron records no latency. With `latency_threshold`, such a response does not close a half-open circuit.
- **Closed idle connections no longer fail requests or open the circuit**: a backend may close an idle connection at any time. If Ferron had just chosen it for a request with a method such as `POST`, the client got a `502 Bad Gateway`, and the failure counted for the circuit breaker, so `max_fails` of them took a healthy backend away from everyone. If Ferron had not sent the request yet, or an HTTP/2 backend refused the stream, Ferron now sends it on a new connection. Failures on reused connections no longer count for the circuit breaker. Ferron still never repeats such a request if the backend might have received it.
- **Circuits stay right in the metrics after a reload and across hosts**: when a circuit changed its state, Ferron took it out of `ferron.proxy.circuit.open_total` and `partial_state` for the host of the current request. If another host or the configuration before a reload had counted it, the values became negative there, and stayed too high at the other host. Forgotten backends also stayed in these metrics. Each circuit now counts once, at the host that used it last, in the state that it has.
- **Responses without a body are complete**: for a `HEAD` request, or with the status `304 Not Modified`, a backend can send the `Content-Length` that the body of a `GET` request would have. Ferron took the missing body for a truncated one, logged a warning, counted it in `ferron.proxy.upstream.response_truncated` and closed the connection to the backend. It now uses the connection again.
- **A second `proxy` in a block is reported**: Ferron uses one `proxy` directive of a block, now the last one. `ferron doctor` warns if there are more, because several backends belong in one `proxy` block, each as an `upstream`.
- **The settings of `p2c_ewma` are checked**: Ferron accepted any value for `decay_half_life` and `default_ewma` in the block of `algorithm` and used the default for one it could not read. Such a value is now an error. The warnings about unused directives in this block also named directives of the `proxy` block.
- **Backends can only switch to a protocol they were offered**: when a backend answered any request with `101`, Ferric opened a tunnel between the client and the backend, even if the client had asked for no upgrade or the backend named another protocol, such as `h2c`. The rules of Ferric do not apply inside a tunnel. Such a response is now a `502`.
- **PROXY protocol connections belong to one client connection**: with `proxy_header`, Ferric reused a connection to the backend for every request from the same client IP address. The backend then saw the source port, and the address and port that the client had connected to, of an earlier connection. Ferric now reuses such a connection only if all of them are the same. Expect more connections to backends with `proxy_header`. Nothing changes without it.
- **HTTP/1.0 requests without `Host` reach strict backends**: Ferric forwarded them as HTTP/1.1 without a `Host`, which many backends refuse with `400`. The backend now gets the host and port of the upstream URL, also if `request_header -Host` removed the one of the client.
- **HTTP/2 backends get `:authority` and the right `:scheme`**: with `http2` or `http2_only`, requests had no `:authority`, only a `Host`, and their `:scheme` was `http` even over TLS. Some backends refuse such requests or build wrong links and redirects. `:authority` now replaces the `Host` of the request, also if `request_header` changes it, and `:scheme` is that of the upstream URL. Requests without an authority, such as `OPTIONS *`, keep their `Host` and the `:scheme` `http`.
- **Backends no longer offer upgrades to clients of Ferric**: some servers, such as Apache, add `Upgrade: h2,h2c` to ordinary responses. That is only for the connection between Ferric and the backend, but clients got it, too. Ferric now removes `Upgrade` unless the status is `101` or `426`, and also `TE`.
- **WebSocket answers of HTTP/1.1 backends are checked in full**: for a WebSocket client over HTTP/2, Ferric does the handshake with an HTTP/1.1 backend itself, but it only checked `Sec-WebSocket-Accept`. A `101` without `Upgrade: websocket` or `Connection: Upgrade` is now a `502`, as browsers would refuse it, too.
- **`Early-Data` always reaches the backend**: a client could name `Early-Data` in `Connection`, so that Ferric removed it. A backend then could not see that the request may be a replayed one, and answer `425 Too Early`.
- **`Max-Forwards` is respected**: Ferric forwarded `OPTIONS` and `TRACE` requests without a look at this header. It now lowers the number by one, and answers a request with `0` itself instead of asking the backend.
- **Interim responses of backends reach the client**: Ferric dropped `103 Early Hints`, `102 Processing` and other `1xx` responses of backends. It now passes them on before the final response, to HTTP/1.1, HTTP/2 and HTTP/3 clients, up to 32 for one request.
- **Broken tunnels to HTTP/2 backends**: when an upgraded connection, such as a WebSocket, breaks off on one side, the other now gets a reset. Before, an HTTP/2 backend took it for a regular end, and Ferric took a `CANCEL` from the backend for one.

- **Requests without a body are sent again after a refused HTTP/2 stream**: when an HTTP/2 backend refused a stream, a `GET`, `DELETE` or empty `POST` got `502 Bad Gateway`, although the backend had done nothing with it and `retry_connection` or `max_retries_per_upstream` allowed another attempt. Ferron took the end of an empty body for a part of the body that it had already sent. It now sends such a request on a new connection, or to another backend. A request that declares no body now also ends with its headers: HTTP/2 backends see the end of the stream there, and HTTP/1.1 backends no longer get an empty chunked body for methods such as `DELETE`.

- **Circuits stay in the metrics after a reload**: `ferron.proxy.circuit.partial_state` and `ferron.proxy.circuit.open_total` left out a circuit after a reload until it changed its state, so a circuit that stayed open was not counted as open. It now stays in the metrics, and moves to those of the new configuration with the first request that could use the backend. Circuits that no request needs after a reload, such as those of removed backends, leave the metrics about a minute after it.

- **`max_retry_rate` also holds when requests fail together**: the `retry_budget` compared the rate before it counted the retry, so requests that failed at the same moment could all get a retry although only one was left. Ferron now does both in one step, which keeps the retries within the configured share when a backend goes down under load.

- **Unused upgraded backend connections are closed**: when a backend had accepted an HTTP upgrade but nothing used the connection any more, for example because the client was already gone, Ferron kept its socket open until the process ended. Such sockets could use up the limit of open files. Ferron now closes them.

- **The affinity cookie is checked when the configuration loads**: a `;` in the `name`, `path` or `domain` of `affinity cookie` added other attributes to the cookie. With a control character or a character that is not ASCII, Ferron never set the cookie, and browsers refuse `samesite none` without `secure`, so clients lost their backend with each request. All of these are now configuration errors. So is a name with the prefix `__Secure-` or `__Host-` without what browsers require for it. `name`, `path`, `domain` and `samesite` with a variable such as `{{env.NAME}}`, which had no effect, are errors as well. If you use `samesite none`, add `secure`.
- **WebSocket works with HTTP/2 backends**: with `http2` or `http2_only`, an HTTP/1.1 client that asked for a WebSocket got `200` instead of `101`, and no data passed through in either direction. Upgrades to HTTP/2 backends now work for HTTP/1.1 and HTTP/2 clients, including `Sec-WebSocket-Accept`, large messages and the end of one direction. If the backend does not offer extended CONNECT (RFC 8441), Ferron uses HTTP/1.1 for the upgrade if it can, and otherwise answers `502` and logs the reason
- **WebSocket over HTTP/2 works with HTTP/1.1 backends**: with `h2_enable_connect_protocol`, a backend got the upgrade of an HTTP/2 client without a `Sec-WebSocket-Key` and refused it, the client got `101` instead of `200`, and the end of a long message could stay in Ferron. Ferron now sends a key of its own, checks the answer of the backend, and passes on every message in full
- **The backend gets the body length that Ferron counted**: Ferron passed the `Content-Length` of a request on as text, whether it could read the number or not. It now sends the number that it checks the body against, and answers `400` if there is none. A body over HTTP/3 that is longer than its `Content-Length` also gets `400`.
- **A request without its body does not affect the next one**: if a request declared a body that was not there, Ferron sent only its header and used the connection to the backend again. Ferron now ends that connection, and answers with `400`.
- **Tunnels do not hold up other requests to an HTTP/2 backend**: open WebSocket tunnels and long responses count toward the number of streams that the backend allows on a connection. Requests beyond that number waited until a stream ended. Ferron now sends them on another connection.
- **A failed upgrade keeps the connection to an HTTP/2 backend**: if a client asked for a WebSocket with a wrong key, or the backend did not accept the upgrade, Ferron closed the connection that other requests share. It now stays open.
- **An upgrade does not wait forever for an HTTP/2 backend**: with `connection_timeout false`, a WebSocket request waited without a limit for the settings of the backend. Each attempt now waits at most 10 seconds.
- **`connection_timeout` works as documented**: Ferron refused `connection_timeout false`, and warned that it does not know the directive in an `srv` block. Both are now accepted.
- **Open tunnels count toward the limits**: a WebSocket or other upgraded connection now counts toward `limit`, `proxy_concurrent_conns` and the load balancing algorithms, such as `least_conn`, until it ends. Before, it stopped counting as soon as the backend had accepted it. If you set `limit`, make sure that it leaves room for the tunnels.
- **A wrong `ttl` of the affinity cookie is refused**: Ferron ignored a value that is not a duration, and the cookie then ended with the browser session. It is now a configuration error.
- **Broken WebSocket tunnels do not look complete over HTTP/2**: if the connection to the backend broke off, or Ferric closed a silent tunnel, an HTTP/2 client got a regular end of the stream. It now gets a stream reset with `CANCEL`.
- **Abandoned tunnels no longer hold a connection of the `limit`**: when the client or the backend of a WebSocket or another tunnel vanished, or one side ended and the other ignored that, the tunnel stayed open forever. With `limit`, later requests got `503`, also after a reload. A tunnel now ends after `tunnel_timeout` without a byte in either direction, by default 1 hour, and `false` turns that off. Once one side has ended, 60 seconds of silence are enough. Ferron also uses TCP keepalive for the connections to clients and backends.
- **WebSockets over HTTP/2 end at once**: when the backend ended a WebSocket first, as servers usually do, and the client used HTTP/2, the tunnel kept its connection of the `limit` although both sides had ended.
- **`idle_timeout false` is refused**: Ferron accepted it in an `upstream` block, but still closed idle connections after 60 seconds. It is now a configuration error, as in an `srv` block. Set a duration instead.
- **Durations of zero that break the proxy are refused**: with `connection_timeout "0s"` every connection failed, with `active_check` a zero `interval` probed without a pause, a zero `timeout` or `response_time_threshold` failed every probe, and in `circuit_breaker` a zero `latency_threshold` counted every response as a failure, while a zero `window` or `flapping_window` turned the check off. These are now configuration errors, also for `tunnel_timeout`. To turn off `connection_timeout` or `tunnel_timeout`, use `false`. Instead of a zero `window`, use `circuit_breaker false`, and instead of a zero `flapping_window`, use `flapping_transitions 0`. The error says so, too.
- **`flapping_transitions 0` turns flapping detection off**: the documentation said so, but Ferron refused the value at startup. It is now valid.
- **Responses that clients do not read take less memory**: Ferron read up to 2 MB of each response ahead from an HTTP/2 backend, and pieces of up to 512 KiB from an HTTP/1.1 backend, although the client did not read them. One client connection with many such requests could take more than 500 MB. Ferron now reads at most 512 KiB ahead from an HTTP/2 backend, and pieces of up to 64 KiB from an HTTP/1.1 backend. A single download from a distant HTTP/2 backend gets slower by that: 18 MB/s with a latency of 20 ms in a test, and 50 MB/s before. See [connection pooling](/docs/configuration/proxy/reverse-proxy#connection-pooling).
- **Clients that do not read no longer stop other responses**: about three clients that did not read their responses were enough to stop all other responses on the same HTTP/2 connection to a backend. Each response now has room of its own on the connection. Ferron opens another connection after 1,024 requests, even if the backend allows more.
- **The log names the right side of a broken tunnel**: when the backend of a WebSocket or another tunnel, or the target of a forward proxy `CONNECT`, took no more data without an error of its own, the log said that the client connection had failed.
- **Reverse proxy settings are checked before they are used**: `ferric validate` now reports an unknown `algorithm`, `proxy_header`, `active_check` `method` or `expect_status`, a `limit` or `weight` below 1, and `p2c_ewma` settings outside their range. Before, these made every request fail with 502, or Ferric used another value without telling you. `flapping_transitions` can be at most 1000. A very large value stopped Ferric at the first change of a circuit.
- **`expect_status` takes the values from its documentation**: `3xx` and lists with spaces such as `2xx, 3xx` work, and a list can combine classes, codes and ranges.
- **Valid reverse proxy settings pass validation**: durations in whole seconds without quotes, request variables in the name of an `srv` upstream, `active_check` in an `srv` block and `metrics_resolved_ip` are no longer refused or reported as unused.
- **Health checks cover backends that depend on the request**: with a request variable in the URL, the `unix` path or the `srv` name, `active_check` probed only the backends of the first request. All others always counted as healthy.
- **The log says why a health check failed**: a response that was too slow or did not contain `body_match` was logged as `Status 200 (expected ...)`.
- **A change of the system clock doesn't fail health checks**: the response time of a probe no longer depends on it.
- **`ferric.proxy.upstream.consecutive_failures` counts only consecutive failures**: a health check that passes starts the count of an unhealthy backend anew.
- **Hosts with `http2_only` share their backends**: hosts whose settings differed only in `http2`, which has no effect with `http2_only`, had their own connections, connection limit and health for the same backend.
- **Unix sockets report `static` as `ferric.proxy.dns_status`**: with `logical_dns` set, they reported `logical_dns`, although Ferric looks up no name for them.
- **An upstream URL is used as it is written, or refused**: Ferric had no backend for `backend:8080` and `HTTPS://backend`, without a log entry, and looked up names such as `user@backend`. The scheme no longer depends on the case. `ferric validate` refuses a URL without `http://` or `https://`, and one with a user name, a query, a fragment or an invalid port. Requests get an error if a request variable makes the URL invalid.
- **Metrics name a backend by its configured URL**: the URL of a backend with a hostname had the default port added, for example `http://backend:80` for `http://backend`.
- **A DNS server that doesn't answer delays requests less**: without records from an earlier lookup, a request waited about 15 seconds for each name that Ferric tried. The whole lookup now ends after 5 seconds.
- **The log says why Ferric can't look up names**: it now gives the cause, for example an `/etc/resolv.conf` that is missing or names no DNS server. Before, Ferric went on without any DNS server in that case.
- **An SRV record with the target `.` is no backend**: it means that the service is not available, but Ferric sent requests to a URL without a host.
- **Session affinity is the same on every machine**: Ferric instances on other CPU models or of other versions could send a client to different backends, because the hash of `affinity` was not the same everywhere. The update to this version moves some clients to another backend once.
- **`ferric.proxy.retry.final` reports failures**: it was always `1`, also if no backend answered after the retries. The gauge no longer has an attribute with its own name.
- **Responses that break off are reported**: `ferric.proxy.upstream.response_truncated` and its warning were missing if an HTTP/1 backend closed the connection before the end of the response.
- **Reloads don't multiply the pool metrics**: each reload started one more task that sent the pool and DNS cache metrics, also to the observability settings of earlier configurations.
- **Reverse proxy errors have the log target of the other messages**: configuration and proxy errors had the target `ferric-proxy` instead of `ferric-http-proxy`.
- **An upstream stops flapping when its circuit is stable**: `ferric.proxy.circuit.flapping` and the span attribute stayed at flapping until the circuit changed again, and never went back with `flapping_transitions 1`. The log says when it ends and in which state the circuit is.
- **A flapping upstream doesn't flood the log**: the single changes of its circuit were logged in spite of the documentation.
- **Hosts that share a backend each get their own `max_fails`**: a host with a low `max_fails` could keep the circuit of a host with a higher one from opening.
- **`body_match` with `method HEAD` is a configuration error**: Ferric ignored `body_match`, because a response to `HEAD` has no body, so the check passed without a look at the text.
- **Extended CONNECT for another version of HTTP gets `501`**: if an HTTP/2 or HTTP/3 client asked for a tunnel with the protocol `h2c`, `h2` or `HTTP`, Ferric sent its request to the backend as a `GET`. It now answers `501`, and the backend gets nothing.
- **A request body that is too short never looks complete**: if the body of a request ended before its `Content-Length` and without an error, an HTTP/2 or HTTP/3 backend saw a regular end. Ferric now resets the stream.
- **Idle connections to backends close in time**: Ferric closed them only when the same worker thread handled another proxied request, so they could stay open long after `idle_timeout`, or after a reload that removed the backend. They now close within about a second.
- **An upload that a backend does not read ends**: if a backend answered before it had read the whole body and the client left, the rest of the upload stayed open for as long as the backend kept the connection, and a stop waited for it until `shutdown_timeout`. Such an upload now ends at most 10 seconds after the response, and does not delay a stop.

#### Forward proxy

- **More addresses are denied by default**: without `deny_ips`, clients could reach IPv6 link-local (`fe80::/10`) and `fc00::/8` addresses, multicast, broadcast and other addresses that are not public. The built-in list now covers them, as listed in the forward proxy documentation. A deny list also applies to the IPv4 address inside a NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`) address, which could reach a denied IPv4 address, and an IPv4-mapped range such as `::ffff:10.0.0.0/104` now works. If your clients need one of these ranges, set your own `deny_ips`.
- **The origin gets the `Host` that was checked**: for `GET http://allowed.example/` with `Host: denied.example`, Ferron checked `allowed.example` but sent the client's `Host`, so a client could reach another virtual host on the same address, one that `allow_domains` doesn't list. `Host` is now always taken from the request URI. Headers named in a `Connection` header, as well as `Proxy-Connection` and `Upgrade`, are no longer forwarded.
- **Proxy credentials no longer reach the origin**: with `basic_auth` on a forward proxy, the client's `Authorization` header, which holds the username and password for the proxy, was sent on to the origin of every plain HTTP request. Ferron now removes it. Consider changing passwords that were used through such a proxy.
- **`deny_ips "::/0"` denies IPv6 only**: Ferron also compared the IPv4-mapped form of an IPv4 address with every IPv6 range, so `::/0` or `::/64` denied all IPv4 destinations. Only a range inside `::ffff:0:0/96` now applies to IPv4 addresses. To deny all IPv4 destinations, add `0.0.0.0/0`.
- **More ranges are denied by default**: without `deny_ips`, the forward proxy now also denies the Azure platform address `168.63.129.16`, `192.88.99.0/24`, `2001::/23` (including Teredo), `3fff::/20` and `5f00::/16`. The deny list, built-in or your own, also applies to the IPv4 address in `::a.b.c.d` and `::ffff:0:a.b.c.d`, so `::10.0.0.1` is denied as `10.0.0.1`.
- **Responses that clients do not read take less memory**: Ferron read pieces of up to 512 KiB ahead from the target, although the client did not read them. The pieces are now at most 64 KiB.
- **`CONNECT` succeeds only with a connection to the target**: Ferric answered `200` first and connected then, so that a client took a target that is down for an open tunnel that breaks. It now connects first, and answers `502` if that fails, or `504` after 10 seconds. The limit of 10 seconds also applies to plain HTTP requests, which waited for as long as the operating system tries. A target that takes longer than the [`timeout`](/docs/configuration/server/host) of the request to respond now gives `504` instead of `503`.
- **Silent `CONNECT` tunnels are closed**: a tunnel stayed open for as long as one side did not close its connection, also after the other side was gone, so that forgotten tunnels piled up. Ferric now closes a tunnel after 60 seconds without a byte once one side has ended, and after an hour without a byte in either direction while both are open. The new `tunnel_timeout` directive in `forward_proxy` changes the hour, and `tunnel_timeout false` turns that limit off. If connections through your proxy are silent for longer, such as SSH sessions, raise it or turn on their keepalive.
- **A `CONNECT` tunnel that breaks off does not look complete**: if the connection to the target broke off, an HTTP/2 client got a regular end of the data, so that a transfer that was cut short looked whole. It now gets a stream reset with `CONNECT_ERROR`, also when Ferric closes a silent tunnel. If this happens, or the connection of the client breaks off, before the client has ended its data, the target gets a connection reset.
- **A `CONNECT` without a port gets `400`**: Ferric connected to port 443 if the port was missing, empty or not a valid number, such as in `CONNECT example.com` or `CONNECT example.com:`. HTTP has no default port for `CONNECT`.
- **Headers for the connection to the target stay there**: Ferric passed `Keep-Alive`, `Proxy-Connection`, `Upgrade` and every header that `Connection` names in the response on to the client. It now removes them. `Upgrade` stays in a `426` response. A target that answers `101 Switching Protocols`, although Ferric does not forward the `Upgrade` header of the client, now gives `502`.
- **Interim responses reach the client**: Ferric dropped the interim responses of targets, such as `103 Early Hints`. It now passes them on to HTTP/1.1 and HTTP/2 clients.
- **The forward proxy adds a `Via` header**: Ferric now adds itself to the `Via` of the HTTP requests and responses that it forwards, such as `Via: 1.1 ferric`, as HTTP requires of proxies. Targets can see from it that a request comes through a proxy. It is not added inside `CONNECT` tunnels.
- **`Max-Forwards` is respected**: the forward proxy passed `OPTIONS` and `TRACE` requests on without a look at this header. It now lowers the number by one, and answers a request with `0` itself.
- **Connections of HTTP/1.0 clients end after one request**: Ferric kept them open if the client asked for `Connection: keep-alive`, which a proxy must not do. An older proxy in between can pass that header on without knowing it, and then wait forever for the end of the connection.
- **`OPTIONS` for a whole server reaches it**: Ferric forwarded an `OPTIONS` request for a URI without a path, such as `http://example.com`, as one for the page `/`. For HTTP/1.x clients, it now sends `OPTIONS *`, which asks about the server. Over HTTP/2 and HTTP/3, Ferric still answers such a request itself.
- **`allow_domains` matches every form of a name**: `Example.com` in the configuration or in a request, and a name with a dot at the end, such as `example.com.`, did not match `example.com` and were denied. IPv6 addresses match in every form, with and without brackets.
- **Breaking: `allow_domains` rejects patterns that match nothing**: `*example.com` allowed only `example.com`, and patterns such as `api.*.com` or `example.com:443` allowed nothing. They are now configuration errors. Write `*.example.com` for the domains below `example.com`, and `example.com` for itself.
- **Failed requests are counted and logged by what failed**: `ferric.forward_proxy.requests` has `error.type` for every failed request, and its result is the same. A resolved address that `deny_ips` denies counts as `dns_denied_ip` instead of `acl_denied`. A tunnel counts once, when it opens, instead of again at its end. A lookup that could not run gets `503` instead of `403`. Failures of a name lookup are logged once, with the name in `dns.name`, and failures of a request to the target have its address in `upstream.address`.
- **Error pages for targets that fail**: if the target broke off before it answered, the client got a `502` without content. It now gets the error page, like for a target that cannot be reached.
- **The content of `GET` and `HEAD` requests reaches the target**: if a client sent content in chunks, or over HTTP/2 without a `Content-Length`, the target got the request without it.
- **`http_version "1.0"` no longer drops content**: a request with content and no `Content-Length`, which HTTP/1.0 cannot carry, reached the target without the content. It now gets `411 Length Required`.
- **A name that does not resolve gives `502`**: Ferric answered `403`, as if the destination was denied. RFC 9209 recommends `502` for a failed DNS lookup. A name that resolves to a denied address still gets `403`.

#### Forwarded authentication

- **Expired backend certificates are noticed**: new TLS connections of `auth_to` continued an earlier session, which does not check the certificate again. For new connections, Ferron now checks the certificate of each backend at least once an hour.
- **Forwarded auth `Content-*` header fix**: when the original requests specifies a content header (for example, `Content-Length`), it got passed through to the authentication backend, interfering with the request. This has been fix to strip away `Content-*` headers by default. ([GitHub issue](https://github.com/ferronweb/ferron/issues/1029))
- **Forwarded authentication runs before the cache**: on a host with both `auth_to` and `cache`, the cache answered first, so a client without credentials got any stored public response that an authenticated client had requested before. `auth_to` now runs first, as documented, and headers set by `copy` take part in `Vary`. A cache hit now costs one request to the authentication backend, and a `PURGE` request must pass `auth_to` as well. A public response is still shared by all authenticated users: the forwarded authentication documentation says what to set for responses that depend on the user.
- **A client can no longer set the headers that `copy` lists**: when the auth response left out a header listed in `copy`, the client's own value reached the upstream, so a client could send for example `Remote-Groups: admins` and be trusted. Ferron now always removes the client's value first. If you list a header such as `Authorization` in `copy` and the auth backend doesn't return it, the upstream no longer gets it. An invalid header name in `copy`, which was ignored, is now a configuration error.
- **An outer `auth_to false` no longer disables an inner `auth_to`**: with `auth_to false` in the global configuration or a host, an `auth_to` backend in a host or `location` below it was ignored and requests were let through without authentication. `false` now only turns off the backends of outer scopes.
- **The auth backend gets every value of a repeated header**: only the last value of a repeated request header was sent to the auth backend, while the upstream got all of them, so the two could decide on different credentials, cookies or roles. Several `Cookie` headers, which HTTP/2 clients can send, are now joined into one. A trusted `X-Forwarded-For` or `Forwarded` chain that spans several header lines is now kept in full.
- **The auth backend no longer gets forwarding headers from the client**: a client could send its own `X-Forwarded-Host` to the auth backend, which could then apply the rules of another host. On Unix socket listeners, its `X-Forwarded-For`, `X-Real-IP` and `Forwarded` headers got through too. Ferron now sets `X-Forwarded-Host` from the request's host, and removes the client's values of the forwarding and client address headers, including `CF-Connecting-IP` and `True-Client-IP`. If a proxy in front of Ferron changes the host and your auth backend needs the original one, set it with `request_header X-Forwarded-Host`.
- **`no_verification` no longer affects other `auth_to` blocks**: when two blocks used the same backend URL and only one set `no_verification`, the other could reuse a pooled connection whose certificate was never checked. Such connections are now kept apart.
- **`X-Forwarded-Uri` holds the URI that the client asked for**: with `auth_to` on a host and a `location /admin`, a request for `/admin/users` reached the auth backend with `X-Forwarded-Uri: /users`, so a stricter rule for `/admin` didn't apply. Rewrites changed it too. The header and `append_uri` now use the path before prefix stripping and rewrites. If your auth backend has rules for the shortened paths, add the `location` prefix to them.
- **A client can't send `X-Original-URL` to the auth backend**: some auth backends prefer `X-Original-URL`, `X-Original-URI`, `X-Original-Method` or `X-Rewrite-URL` over `X-Forwarded-Uri`, and Ferron passed these on from the client, who could name a public URL there. Ferron now removes them from the auth request. If your auth backend reads one that a proxy in front of Ferron sets, set it with `request_header`, for example `request_header X-Original-URI "{{request.uri}}"`.
- **Headers listed in `copy` are removed where `auth_to` is off, too**: with `auth_to { copy X-Auth-User }` on a host and `auth_to false` in a `location` or `handle_error` block, or an earlier `auth_to` with `last`, the client's own `X-Auth-User` still reached the upstream, which could take the client for that user. Ferron now removes the client's values of every header that an `auth_to` in scope lists in `copy`. If you list a header such as `Authorization`, requests to those places no longer pass it on.
- **Aliases of trusted headers are removed**: a client could send `X_Auth_User: admin` next to the `X-Auth-User` that `copy` sets. WSGI, Rack and PHP servers can read both as one header. The same applied to `X_Forwarded_Uri` and similar names in the auth request. Ferron now removes the client's headers whose names differ from a header in `copy`, or from a forwarding header in the auth request, only in characters such as `_` and `.`.
- **Bans and rate limits always run before `auth_to`**: in a custom build without `http-basicauth`, forwarded authentication ran before `client_ip_from_header`, the HTTPS redirect, bans and rate limits, so blocked clients still reached the auth backend, and it got the address of the proxy. The order no longer depends on which modules are built in. The default build already used this order.
- **`auth_to_concurrent_conns` takes effect**: the limit was checked but never used, so Ferron always allowed 16384 connections in use at a time, whatever the directive said, `false` included. The configured limit now applies, also after a reload. A changed `limit` in `auth_to` takes effect at a reload too; it needed a restart before. If you set a low value, requests can now wait for a connection where they did not before.
- **Slow clients no longer block authentication**: Ferron reused the connection to the auth backend while a client was still reading a refusal from it. Another request then waited for that client, for up to the request timeout, although a new connection was possible. A connection is now reused only once the whole answer was read. With all connections of `limit` or `auth_to_concurrent_conns` in use, a request waits up to 5 seconds and then gets a `503`. Connecting to the auth backend also ends after 5 seconds. Connections that were idle for longer than 60 seconds are closed instead of reused.
- **HTTPS backends can use a CA of the operating system**: `auth_to` trusted only the public CAs of Mozilla, so a backend with a certificate from a private CA in the system store refused every request, unless `no_verification` was set. Ferron now trusts the CAs of the system store, as for other connections, and those of Mozilla only when the system has no store. If you removed a public CA from the store, a backend with a certificate from it no longer works.
- **The authentication request no longer sends `Expect`**: it has no body, but took over `Expect: 100-continue` from the request of the client.
- **`last` no longer turns off the backends of outer scopes**: an `auth_to` with `last` in a `location` also ended the chain for the `auth_to` blocks of the host and the global configuration, so a request there passed with fewer checks than elsewhere. `last` now ends only the list of its own scope. If a `location` should not use the outer backends, add `auth_to false` next to its own `auth_to`. An `auth_to` that follows `auth_to false` in the same block is no longer ignored.
- **`handle_error` does not ask the auth backend twice**: with `intercept_errors` and a `handle_error` block for the error, Ferron handles the request again and sent it to the auth backend again. A backend that counts failed logins counted two. Ferron now uses the first answer.
- **`auth_to false` with a block is a configuration error**: Ferron accepted the block and ignored it, so a backend `url` in it was never asked. Remove `false` to use the backend, or the block to turn authentication off.
- **A reload uses new system certificates**: for HTTPS backends of `auth_to`, Ferron read the CA certificates of the operating system with the first request and kept them until a restart. If none could be used, every request read them again and waited for the others. Ferron now reads them when it loads a configuration, so a reload picks up a new CA.
- **A reload drops all connections with old certificates**: a request during a reload could connect to an HTTPS backend with the old CA certificates and leave its connection to the new configuration. Ferron went on using that connection, even if its CA was no longer trusted. A new configuration now only has connections that were made with its own certificates.
- **Responses that clients do not read take less memory**: when a client did not read the refusal of an authentication backend, Ferron read up to 2 MB of it ahead over HTTP/2, and pieces of up to 512 KiB over HTTP/1.1. This is now at most 512 KiB over HTTP/2, and pieces of up to 64 KiB over HTTP/1.1.
- **A refusal contains no headers for the connection to the auth backend**: when the auth backend rejected a request, the client also got `Connection`, `Keep-Alive` and every header that `Connection` names. `Connection: close` from the auth backend thus closed the connection of the client. Ferric now removes them.
- **`intercept_errors` keeps the login prompt**: with `intercept_errors` in `auth_to`, a 401 from the auth backend reached the client without `WWW-Authenticate`, so a browser showed no login prompt. The error page now keeps `WWW-Authenticate`, `Proxy-Authenticate` and `Retry-After` of the auth backend.
- **`idle_timeout` in `auth_to` works**: Ferric used 60 seconds for every backend, whatever the configuration said. A value that is no duration, and `false`, are now errors in the configuration.
- **An invalid `method` in `auth_to` is an error**: Ferric used `GET` instead, without a message. `CONNECT` is refused as well.
- **Each `limit` in `auth_to` applies**: the first limit that Ferric met for a backend URL counted for all other blocks with this URL, also for those without a limit or with another Unix socket.
- **An invalid backend URL is in the log**: the message was only `Failed to get headers for auth request`.

#### Stopping the server

- **A signal during the start is not lost**: if `SIGTERM` or Ctrl+C came while Ferric loaded its first configuration, it could run on as if nothing had happened.
- **`/health` answers `503` while Ferric stops**: it never did, although the documentation said so. The admin API now stays available until the last client is done. `POST /reload` answers `503` during that time.
- **Windows lets Ferric stop in order**: Ctrl+C, Ctrl+Break, the end of the console, a logoff and the shutdown of the system ended the process at once, without its last logs and metrics. They now stop Ferric as on Unix. The Windows service also reports that it is stopping, and reacts to the shutdown of the system.
- **`ferric-serve` removes its temporary file on Windows**: after Ctrl+C, the generated configuration stayed in the temporary directory.
- **The OpenRC and SysV services wait for Ferric to stop**: OpenRC did not know the PID file, so `stop` and `reload` did not reach Ferric, and SysV gave it 10 seconds. Both now wait up to 90 seconds. The OpenRC service has the new command `reopen` for the log files, and its PID file is now `/run/ferric.pid`, which only root can change.
- **The SysV service runs as the user `ferric`**: the script of the installer started Ferric as root. It now changes to `ferric`, sends signals only to a Ferric process of this user, and has the new command `reopen` for the log files. Files that Ferric has created as root, such as logs and ACME certificates, have to belong to `ferric` after the update.
- **A stop also ends CGI scripts**: a script whose response was not complete could go on running after Ferric had ended. It now gets `SIGTERM`, and `SIGKILL` after 3 seconds, as when a client disconnects.
- **A stop ends HTTP/2 connections that never sent a request**: over HTTP/2 without TLS, a client that had only connected could hold its connection for 10 seconds.

#### Daemon mode

- **Standard streams stay open in daemon mode**: when Ferron detached into the background, it pointed stdin, stdout and stderr at `/dev/null` and then closed them by mistake, so the daemon ran with no standard streams and a file it opened later could take descriptor 0, 1 or 2. They now stay open on `/dev/null`.
- **One reload for each `SIGHUP`**: `ferron daemon` handled each signal twice, so one `SIGHUP` could reload the configuration two times in a row. It now reloads once, like `ferron run`.
- **The PID file is always removed**: `ferric daemon` could leave it behind when it ended, and always did when the server failed to start.
- **A PID file with `0` or a negative number is an error**: Ferric took it for a running daemon. If the process in the PID file belongs to another user, Ferric now says that the daemon is running, not that it cannot check it.
- **`ferric daemon` keeps the umask**: it set it to 0, so every user could write to its new log files, its PID file and its Unix sockets without a `mode`. New files now have the permissions that they have with `ferric run`.

#### HTTP server

- **Connections that clients reset at once no longer use up the open files**: when a client reset its connection before Ferron accepted it, Ferron kept the file descriptor of that connection until it was restarted. Clients could use up all file descriptors this way, without a login, and Ferron then accepted no more connections. It now closes these connections.
- **Clients can't fill the error log with reset connections**: each connection that the client reset before Ferron accepted it wrote a "Failed to get remote address" error. Ferron now closes these connections without a message.
- **Many operations at once with io_uring**: with the io_uring driver on Linux before 5.19, more finished operations than the queue has room for could make new ones fail.
- **Busy connections held up others with io_uring**: with the io_uring driver, a task that always had something to do could keep all other connections of its thread waiting. Their input is now noticed in between.
- **Closed connections stayed open with io_uring**: with the io_uring driver, a connection that Ferron closed while it waited to both read and write could stay open for the client. It is closed at once now.
- **Connections and memory with io_uring**: with the io_uring driver, giving up an operation, for example after a timeout, could send data to another client's connection, corrupt or leak memory, leak a file descriptor, or leave a new client without an answer. The driver now keeps what the kernel still uses, and the next accept serves a client that arrived for one that was given up.
- **A listener survives a connection that cannot be registered**: when the system refused to watch a new connection or file, for example because the limit of `fs.epoll.max_user_watches` was reached, Ferron could stop watching the first listener of the worker instead, which then accepted no more connections. Only the refused connection fails now.
- **Stopping a worker cannot write to a foreign connection**: with `io_uring`, another thread that woke a worker while the worker stopped could write 8 bytes to a file or connection that had been opened just then. The descriptor for the wakeup now stays open until nobody can use it any more.
- **Signals are no longer missed**: a `SIGHUP`, `SIGTERM` or `Ctrl`+`C` that arrived just while Ferron began to wait for it had no effect until the next one. Ferron now notices it at once.
- **Modules cannot give the server unsafe buffers by accident**: for authors of Rust modules: the buffer traits of `zincio` are now `unsafe` to implement, with documented rules. A `String` can no longer be read into, because the data may not be UTF-8, and lists of raw `iovec` pointers are replaced by a `Vec` of buffers. Safe code could corrupt memory with both. Ferron itself used neither.
- **QUIC connections on another thread are safe**: for authors of Rust modules: with `zincio-quinn`, a `quinn` connection or endpoint that was used or dropped on another thread than that of its runtime could corrupt memory. Sending from there now fails with an error. A last handle that is dropped there leaks its socket and logs an error.
- **A canceled wait for handshake data can start again**: for authors of Rust modules: when a call of `handshake_data()` on a QUIC connection attempt was canceled, for example by a timeout, the next call could panic. It now waits for the data.
- **QUIC handshake messages stay in one encryption level**: Ferric accepted a TLS message over QUIC of which one part came in packets with one kind of keys and the rest with another, which RFC 9001 does not allow. It now closes such a connection with an `unexpected_message` alert.
- **HTTP/3 replies on macOS come from the address that was asked**: with more than one IPv4 address, macOS could send them from another one.
- **HTTP/3 clients that wait while Ferric stops get an answer**: a connection attempt that Ferric had not accepted yet was dropped without a word, so the client waited for its timeout. It is now refused.
- **HTTP/3 on Windows does not stall when it waits to send**: a connection that waited to send could take the place of the endpoint that waited for packets, and neither went on.
- **HTTP/3 connections share the threads fairly**: all threads receive the packets of a port and pass them on. A thread that received many packets of connections of other threads took no turn for its own work until they ended. It now does its other work in between.
- **HTTP/3 connections no longer wait for each other to send**: when the socket could take no more data for a moment, only the last of the HTTP/3 connections of a thread that waited for it went on right after. The others stalled until they received something or a timer ran out.
- **`stopped()` ends after a reset**: for authors of Rust modules: a future of `stopped()` on a `quinn` stream that the same side reset waited until the end of the connection. It now gives `None` at once.
- **A reset stream never looks complete**: for authors of Rust modules: after a read of a `quinn` stream had failed because the peer reset it, the next read gave the regular end of the stream. After `received_reset()` had given the code of the reset, the next call gave `None`. Both now report the reset each time.
- **Streams of refused 0-RTT no longer affect new ones**: for authors of Rust modules: after a server refused the 0-RTT data of a `quinn` client, `finish()`, `set_priority()` or the drop of an old stream could end or stall the new stream with the same number. They now do nothing to it, and the calls return an error.
- **QUIC futures end when the socket is gone**: for authors of Rust modules: when a `quinn` connection could not send, for example on another thread than that of its runtime, futures that waited for it never ended, and neither did `wait_idle()` after an endpoint had ended with an error. They now end, the former with the error of the connection.
- **HTTP/3 goes on after an error of its socket**: one failed call to receive, for example because the system was out of memory, ended all HTTP/3 connections of a thread, and it accepted no new ones until a restart. Ferric now gives up only after many failures in a row.
- **HTTP/3 on Windows survives errors about single packets**: when the system reported that a packet to a client expired on the way, or that one from a client was too long, the HTTP/3 listener stopped until a restart. Ferric now goes on with the next packet.
- **HTTP/3 keeps its speed after a failed send**: when the system refused to send a packet over HTTP/3, for example because of its address, Ferric stopped to use segmentation offload and explicit congestion notification (ECN) over IPv4 for all connections of that listener until a restart. It now does so only if the packet gets out without them, which shows that the system does not support them. The packets of a batch that the system cannot split are sent one by one and no longer lost.
- **Very long durations no longer stop the server**: a timeout or interval that is longer than the clock can express made Ferron panic when it was first used, which ended the whole process. Such a duration now means that the time never runs out.
- **No zombie processes with `epoll`**: Ferron did not wait for its child processes, such as CGI programs, when it used `epoll`. Each one stayed in the process table as a zombie after its exit, until Ferron stopped, and waiting for it failed at once. Ferron now waits until the process has exited.
- **A canceled file read leaves the memory of the server alone**: when a request ended while a thread was still reading or writing a file for it, the thread went on with a buffer that was already free. It could overwrite data of other requests or crash the server. The buffer now stays until the thread is done. This affected file access with `epoll`.
- **Clients that never read can no longer hold a request open**: the write timeout did not apply to `100 Continue` and `103 Early Hints`. A client that asked for them without reading could keep its connection, and the request in it, open without limit. Such a connection now ends after the same time as one whose response nobody reads. If an early hint could be sent only in part, no response follows it any more.
- **Requests are always cleaned up on their own thread**: when the last thing that a request waited for ended on another thread, for example in a file read or a lookup, that thread could drop the request with its sockets and timers while the worker used the same data. This could corrupt memory or crash the server. The worker now always does this itself.
- **Wakeups between threads are no longer lost**: when another thread told a sleeping worker that work was ready, for example a finished file read, the worker could miss it in rare cases. The request then hung until something else happened on the same worker. This affected both `epoll` and `io_uring`.
- **`q=nan` in a request header no longer stops the server**: an `Accept-Encoding` header with more than about 20 values, some of them with the weight `q=nan`, could make the sorting of the values panic, which ended the whole process. One request was enough, on any host that serves static files or compresses responses. Such a weight now counts as 0, like other weights that are not numbers.
- **Client address in TCP connection errors**: the "TLS connection did not negotiate a supported HTTP protocol" and "Plain TCP listener requires HTTP/1.x or h2c support" errors logged the literal text `{client_ip}:{client_port}` instead of the client's address and port.
- **Host blocks sharing a port are all served**: when a host block with an explicit port (such as `*:80`) and a host block without a port (such as `example.com`) used the same port, only one block's hosts were served and the others got 404. Both are now served, and a host defined in both blocks gets the directives of both.
- **Nested `location` blocks now apply**: a `location` with a leading slash inside another `location` never matched, so its directives, including `basic_auth` and other access rules, were silently ignored. A nested path is now relative to its parent: `location /admin` inside `location /api` applies to `/api/admin`. Review nested blocks before upgrading, because they now take effect and their prefix is stripped too. A full path written inside the parent (`location /api/admin` inside `location /api`) matches `/api/api/admin`. A `location` without a leading slash at the host level, which never matched before, now matches as well.
- **The longest path decides between nested and top-level locations**: with `location /a { location /b/c { ... } }` and `location /a/b { ... }`, a request for `/a/b/c` used the settings of `/a/b`, although the nested block is more specific. An access rule or `root` in the nested block could be replaced that way. The location with the longest whole path now wins, however it is nested.
- **`handle_error` no longer strips the location prefix twice**: when a `handle_error` block applied inside a `location`, Ferron removed the prefix a second time before it handled the error. `/a/nope/admin/file` in `location /a` was then served as `/admin/file`, even if `location /a/admin` protects that file. The error handling run now starts from the original request path, so rewrites are not applied on top of each other either.
- **Invalid regex in a matcher is a configuration error**: an `if` or `if_not` block whose matcher had a regex that does not compile was dropped without a message, along with any `basic_auth` or `status` rule in it. `ferron validate`, startup and reload now fail and name the matcher and the pattern.
- **Block arguments that cannot be used are configuration errors**: `location`, `if` and `if_not` blocks whose argument was missing or not a plain string, such as `location 123`, were dropped without a message, along with the access rules in them. Extra arguments, as in `location /a /b`, were ignored. A `handle_error` block with an argument that is not a number applied to all errors. `ferron validate`, startup and reload now refuse them; quote a path that is a number (`location "123"`). `handle_error 403 404` now applies to every code it lists instead of the first one.
- **`location /admin` and `location /admin/` are merged**: with both spellings of a path in one block, the later one replaced the earlier one, so a `basic_auth` in the first was lost. Both now apply, like two blocks with the same spelling.
- **Host blocks with and without a port are merged in full**: when `example.com` and `example.com:80` described the same host, the `location` and `basic_auth` blocks of the later one replaced those of the first. Both blocks now apply. Where only one value counts, as for `root`, `proxy` and `tls`, the block with the port wins, and `http` settings are taken one by one. `tls` directives that disagree on `client_auth` are refused. Directives that add up, such as `header` and the `users` of `basic_auth`, come from both blocks. With `unix` listeners, blocks for one host with different ports are merged the same way, and the highest port wins.
- **Encoded slashes next to dot segments are rejected**: `/public/..%2Fadmin` matched the configuration of `/public`, not that of `location /admin`, but was forwarded as written. A backend that decodes `%2F` could then serve `/admin` without the access rules of that location. Ferron now answers 400 for a `.` or `..` next to `%2F`, `%5C` or a backslash. Encoded dot segments (`%2e%2e`) are resolved before the path is forwarded, and `..` removes a whole segment that contains `%2F`, so the forwarded path is always the one that was matched.
- **Encoded slashes after a `location` prefix**: when Ferron stripped the prefix of `location /a` from `/a%2Fx/admin`, it removed `/a%2Fx` and handled the request as `/admin`, past the rules of a `location` for `/a/admin`. It now removes only the matched segments, which leaves `/x/admin`. With `url_sanitize false`, the prefix is also removed correctly from paths with duplicate slashes or dot segments.
- **`location` blocks match encoded characters**: `location "/a+b"` did not match `/a%2Bb`, although both name the same file, so its access rules could be skipped. The same applied to `@`, spaces, `%` and non-ASCII characters. Ferron now compares decoded paths, and accepts either spelling in the configuration. The `url` option of `status` also sees characters such as `+` and `@` decoded.
- **Conditions on `request.uri.path` resolve dot segments with `url_sanitize false`**: an `if` block for paths such as `^/admin` did not apply to `/x/../admin` or `/./admin`, although Ferron forwarded these paths to a backend that can open `/admin`. The variable now has the path that `location` blocks are matched with. A backslash in it, possible with `url_reject_backslash false`, is now a `/`.
- **`status` rules see one spelling of every path**: with `status 403 { url "/%C5%BC" }`, a client that sent the character `ż` unescaped skipped the rule. The same applied to characters such as `{` and `"`, and to `regex`. Both now see these characters escaped, and `url` accepts either spelling. A `regex` that contains such a character as it is, for example `^/ż`, no longer matches and must use the escaped form, `^/%C5%BC`.
- **`request.uri.path` has no duplicate slashes**: `/%2Fadmin` reached the same files as `/admin`, but a matcher saw `//admin`, so a guard such as `request.uri.path ~ "^/admin"` did not apply. The variable now has one slash there. A path with an escape that is not valid UTF-8 is decoded too, with U+FFFD for the invalid bytes, instead of staying encoded as a whole.
- **Wildcard host settings apply to every subdomain**: with `*.example.com`, `a.sub.example.com` and `b.sub.example.com`, a request for `sub.example.com` was routed to the wildcard host, but its TLS (certificate and `client_auth`), connection, trace and observability settings were not used. They now are.
- **Connection settings follow the host that serves the request**: with a host block for an IP address and one for a hostname, requests for the hostname on that address were routed to the hostname's block but used the TLS (certificate and `client_auth`), connection, trace and observability settings of the IP block. They now use those of the hostname's block. A block for one loopback address also applies its settings to the other loopback addresses, as routing does.
- **`client_auth` cannot be bypassed with another server name**: a client could name a public host in the TLS handshake (SNI) and then request a host with `client_auth` on that connection, without a client certificate. Over HTTP/3, no host asked for a client certificate at all. Ferron now answers `421 Misdirected Request` when the requested host has `client_auth` and the connection's handshake used other client authentication settings. Hosts without `client_auth` are served on every connection, so a load balancer can reuse one that it authenticated for another host. For these hosts, `mtls.cn` is empty. Hosts with `client_auth` are therefore not served over HTTP/3, and their responses do not advertise it.
- **A `*` in the request host does not bypass `client_auth`**: a request for a host such as `*.example.com`, sent literally, was served by the block without a hostname (or the block for the IP address), but Ferron checked the `client_auth` settings of the `*.example.com` block. If only the former had `client_auth`, a client without a certificate reached it instead of getting `421`. Routing and all other lookups by hostname now use the same rules, and a `*` in a request is an ordinary character.
- **Host blocks with uppercase letters apply**: a block such as `Admin.Example.com { ... }` never matched a request, because Ferron looks up hostnames in lowercase. Requests got the block without a hostname instead, without the access rules and TLS settings of the intended one. Hostnames in host blocks are now case-insensitive, and blocks that differ only in case are merged.
- **`client_auth` hosts are not served without TLS**: a host with `client_auth` and no port also has the plain HTTP listener. A client that sent `X-Forwarded-Proto: https` there was not redirected and got the content without a certificate, and with `https_redirect false` every client did. Some handlers, such as `forward_proxy` and CGI, could also answer before the redirect. Ferron now only redirects such requests or answers `421 Misdirected Request`. If a proxy in front of Ferron ends TLS for such a host, let it connect to Ferron over HTTPS with a client certificate of its own or pass the TLS connection through. You can also check client certificates in the proxy and remove `client_auth`.
- **`client_auth` applies wherever a host is reachable**: three setups still served content of a host with `client_auth` without a client certificate. A host without a port was open on the default HTTP port when another host had TLS there, such as `other.example:80 { tls ... }`. A host whose TLS came from another block, such as `*:443 { tls { client_auth } }` or `example.com:443`, was open over plain HTTP with `https_redirect false` or behind a trusted proxy. A named host next to `* { tls { client_auth } }` got an automatic certificate that asked for none. Ferron now works out the client authentication of each host from the whole configuration and compares it with the connection for every request, in one place for TCP, Unix sockets and HTTP/3. Before you upgrade, give hosts that should stay public their own `tls` directive without `client_auth`, or `tls false` on plain HTTP. `client_auth_ca` files with the same certificates now count as equal, and the error log says why a request got `421`.
- **Merged host blocks must agree on `client_auth`**: with `example.com { tls { client_auth } }` and `example.com:443 { tls ... }`, the `tls` of the block with the port silently won, so the content of the first block was served without a client certificate. Startup, reload and `ferron validate` now refuse blocks of one host that Ferron merges when their `tls` directives have different `client_auth` settings, or when one of them is `tls false` and another has `client_auth`. The error names both blocks. Blocks with different ports may still differ when the host has no block without a port, except with `unix` listeners.
- **A block for an IP address does not remove `client_auth` from other hosts**: with `*:443 { tls { client_auth } }`, `app.example { ... }` and a block such as `192.0.2.2:443 { tls { ... } }` for a health check, the block for the address supplied the TLS settings of `app.example` there, so its content was served without a client certificate on `192.0.2.2`, or with one of another CA. Content of a `*` block without a port was open over plain HTTP on that address in the same way. The same happened with a wildcard hostname or a global `tls` directive that differed from `*`. When a host without a `tls` directive would lose the `client_auth` of a block that covers it on any address or port, Ferron now refuses the configuration, and names all such hosts and the blocks. Give each host a `tls` directive of its own, such as `tls { provider acme }` or one with `client_auth`. Two blocks for IP addresses with different settings are refused too if a host depends on them. Blocks for `127.0.0.1` and `[::1]` on one port, which Ferron can't tell apart, also need the same settings: before, a block without `tls` could remove the `client_auth` of the other one.
- **A public hostname does not open the content of another block**: with `*:443 { tls { client_auth } }`, a `*` block with content and a public `www.example:443 { tls { ... } }`, plain HTTP requests for `www.example` got the content of the `*` block without a client certificate, if `https_redirect` was off or a trusted proxy sent `X-Forwarded-Proto: https`. The same happened with a wildcard hostname instead of `*`, and with a global `tls` directive with `client_auth`. A request must now satisfy the `client_auth` settings of the block that answers it as well as those of its hostname. Otherwise it is redirected or gets `421`, and the log names the answering block. `mtls.cn` and the cache only use the client certificate if both have the same settings. To serve the public host over plain HTTP, give it a block there, such as `www.example:80 { tls false }`.
- **`client_auth` that would not protect content is refused**: two configurations stated `client_auth`, but served content without it and without an error. The global `tls` directive doesn't apply to a host block with a port, so with `{ tls { client_auth } }`, a block such as `example.com:443`, `*:80` or `*:8080` without a `tls` directive was open. With `example.com { ... }` and `example.com:80 { tls { client_auth } }`, the content of the first block was also served on the HTTPS port, where an automatic certificate asked for no client certificate. Startup, reload and `ferron validate` now refuse both, and the error names the blocks. Before you upgrade, give each block with a port next to a global `client_auth` a `tls` directive: `tls { ... client_auth }`, or `tls false` or `tls { provider acme }` if it is public. Put the `tls` directive of a host in its block without a port, if it has one. Configurations without `client_auth` are not affected.
- **`tls` in `location`, `if`, `if_not` and `handle_error` is refused**: Ferron accepted a `tls` directive there but never applied it, because TLS starts before the path of a request is known. With `location /admin { tls { client_auth } }`, `/admin` was served without a client certificate. Startup, reload and `ferron validate` now refuse a `tls` directive in these blocks at any depth, also one from a snippet or an included file, and the error says where it is. Before you upgrade, remove such directives, and give content that needs a client certificate a host block of its own, such as `admin.example.com { tls { client_auth } }`.
- **A nested `tls` directive does not turn off automatic TLS**: a directive with the name `tls` in any block inside a host block, or inside the global block, counted as the `tls` directive of the host. The host then got no automatic certificate, and if no other host had TLS on the HTTPS port, the port served plain HTTP. Only a `tls` directive directly in the block counts now.
- **Client certificate settings that ask for no certificate are refused**: `client_auth_ca` or `client_auth_required true` without `client_auth`, and `client_auth` inside `tls false { ... }`, had no effect, so the host was public without a message. The same happened with `client_auth` after `client_auth false`, `client_auth_required` after `client_auth_required false`, and `client_auth` in a global `tls` directive that another one follows. Startup, reload and `ferron validate` now refuse all of them. `client_auth false` still turns client certificates off and can keep the other settings.
- **`client_auth` of a hostname also protects a block for one address**: this concerns JSON configurations only, where a host block can have a hostname and an IP address. With a global `tls` directive without `client_auth` and a block for `*.example.com` with it, a block without `tls` for `*.example.com` on `192.0.2.1` had the settings of the global directive, so its content was served there without a client certificate. Exact hostnames were affected too, for example with `client_auth` for `a.example.com`, a block without `tls` for it on `192.0.2.1`, and public TLS for `*.example.com` on port 443 of that address. Ferron now refuses the configuration and names the blocks. Give the block for the address a `tls` directive of its own.
- **A second, different value of a TLS setting is refused**: of several `client_auth_ca` values in a `tls` block, only the first one counted, without a message. With `client_auth_ca webpki` in a shared snippet and a private CA after it, the host accepted a certificate from any WebPKI CA. Startup, reload and `ferron validate` now refuse this, and also a second, different `provider`, `cert`, `key`, `client_auth`, `client_auth_required`, `ocsp`, `ticket_keys`, `no_verification`, `on_demand` or `on_demand_ask*` setting, or one in `ticket_keys`. Identical values are still accepted. A `tls` block can therefore no longer override a value from a snippet, in either order. Before, a value before `use` won, and one after it was ignored. To upgrade, keep only the value that you want, and take a value that differs between hosts out of the snippet. To trust several private CAs, put their certificates in one file.
- **Warnings about `client_auth` and IP addresses**: Ferron now warns when the `client_auth` of a block for an IP address doesn't protect a host on that address, for example because the host has an automatic certificate, as such a host is public. It also warns when a block for an IP address lets clients in without the certificate that the `*` block asks for, because it answers for every hostname without a block, with directives such as `status` that it inherits from `*`. The warnings name the blocks and appear on start, on reload, and in `ferron validate` and `ferron doctor`, as the new diagnostic kind `Security warning`.
- **`ferron validate` refuses `tls` without a provider**: a `tls` directive without `provider`, such as a bare `tls` or `tls { client_auth }`, passed validation, but Ferron then failed to start with "TLS provider not specified". It is now a configuration error, also in places where Ferron ignored the directive, such as a host without an HTTPS port. `tls false` and the short form `tls <cert> <key>` need no provider.
- **Hosts with an explicit port are never redirected to HTTPS**: with `protocol_proxy`, Ferron compared the destination port in the PROXY header with its own port. Requests for `example.com:8080` through a load balancer on port 443 were redirected to `https://example.com:8080/`, which has no TLS. A host block with a port now has no redirect, whatever the PROXY header says. The port that Ferron advertises for HTTP/3 (`Alt-Svc`) is always that of the listener.
- **`remote.ip` in conditions is the client's address behind a proxy**: with `client_ip_from_header`, `if` and `if_not` blocks still saw the address of the proxy in `remote.ip`. A rule such as `if_not internal { status 403 }`, with `remote.ip == "127.0.0.1"` in the matcher, then let every client of a proxy on the same machine in. Ferron now finds the client IP before it evaluates conditions. Check conditions on `remote.ip` that name the proxy before you upgrade. `client_ip_from_header` inside `if`, `if_not` or `handle_error` is now a configuration error, because the client IP must not depend on a condition.
- **`mtls.cn` finds the common name of ordinary certificates**: Ferron only looked at the first part of the certificate's subject, so `mtls.cn` was empty for a subject such as `C=US, O=Example, CN=client`. For one with several common names, it was the least specific one. It is now the last common name, wherever it is. A name with control characters, such as a line break, gives an empty value. Check rules that use `mtls.cn` before you upgrade, because they can match now.
- **The host in an absolute request URL replaces the `Host` header**: for `GET http://a.example/ HTTP/1.1` with `Host: b.example`, Ferron used the host block of `b.example`, although RFC 9112 says that the URL names the host. A server or proxy next to Ferron that follows it applied its rules to another host than Ferron did. Ferron now uses the host in the URL to choose the host block, for `client_auth` and `request.host`, and as the `Host` header for backends. `CONNECT` requests are routed by their target in the same way.
- **HTTP/2 and HTTP/3 requests are routed by `:authority`**: a request with `:authority: admin.example.com` and `host: example.com` was handled by the `example.com` host block, but backends got `Host: admin.example.com`. `:authority` now selects the host block too.
- **`cipher_suite`, `ecdh_curve` and `ticket_keys` apply to HTTP/3**: over HTTP/3, Ferric ignored these settings and used its defaults. It now uses those of the host, as over TCP.
- **No early data over HTTP/3**: Ferric told HTTP/3 clients that it accepts 0-RTT data, which an attacker can record and send again. No request ran before the end of the handshake. Ferric now refuses such data, and clients send it again after the handshake.
- **Slow HTTP/3 handshakes end**: a client could keep an HTTP/3 connection open without finishing the handshake for as long as it sent packets. It now has 15 seconds, or 60 seconds on a listener where a host has `client_auth`, as over TCP.
- **HTTP/3 handshake errors have the client address**: the error log said that Ferric failed to accept an HTTP/3 connection, but not from which client. It now has the address, and the error is also in the log of the host that the client asked for, for example when its certificate was refused.
- **HTTP/3 uses the certificate of the local IP address**: with the default listen address, Ferron ignored `tls` in host blocks for an IP address when it chose the HTTP/3 certificate, so the handshake failed or used the certificate of another host. It now chooses by the address that the client connected to and the server name, as for TCP.
- **Permissions of Unix sockets are applied or refused**: Ferron could listen on a `unix` socket that more users could connect to than its configuration allowed. A `mode` with a variable, such as `"{{env.MODE}}"`, always became `0666`, an `owner` or `group` given as a number was ignored, and a failed ownership change was only logged. Variables and numbers now work, and Ferron doesn't start when it can't apply one of these directives. Check with `ferron validate` before you upgrade.
- **One host with `:80` no longer turns off HTTPS redirects for the others**: a host block such as `other.example:80` or `*:80` stopped the redirect from HTTP to HTTPS for every host on that port, so hosts that expected it served their pages without encryption. In the same way, a block with `:443` stopped automatic TLS for the hosts without a port. Each host now decides for itself, and a certificate of a block with `:443`, such as `*:443`, still covers the hosts without a port that it matches. A host with a block without a port and one with `:80` is redirected; set `https_redirect false` to serve it over HTTP.
- **`allow` applies to Unix sockets**: clients of a `unix` listener have no IP address, and an `allow` list let all of them in. It now denies them with `403`. If you use `allow` with `unix`, remove it before you upgrade and check IP addresses in the proxy in front of Ferron.
- **Clients can no longer choose their own IP address behind a proxy**: with `client_ip_from_header`, Ferron took the first address of `X-Forwarded-For` or `Forwarded`. Most proxies append to the header that the client sent, so a client could forge its address and get past IP rules, rate limits and bans. Ferron now reads all lines of the header from the right and takes the first address that is not a `trusted_proxy`. Before you upgrade, make sure that `trusted_proxy` lists every proxy between the client and Ferron. If one is missing, its address becomes the client IP. Addresses with a port, such as `203.0.113.5:4711`, are now accepted.
- **Only trusted proxies can turn off the HTTPS redirect**: any client that sent `X-Forwarded-Proto: https` got the page over plain HTTP instead of a redirect to HTTPS. Ferron now uses the header only when the connecting peer is a `trusted_proxy` of `client_ip_from_header`. If a proxy in front of Ferron ends TLS and connects over plain HTTP, add its address to `trusted_proxy` before you upgrade. Otherwise browsers get an endless redirect loop ("too many redirects").
- **A reload no longer changes Unix sockets**: after a reload, Ferron redirected requests on a `unix` listener to HTTPS, and could turn on automatic TLS for the socket, so the proxy in front of it stopped working until a restart. Unix sockets now keep the settings that they have at start: no redirect, and TLS only for hosts with a `tls` directive.
- **A refused reload keeps the global `unix` listener**: when Ferron refused a new configuration, for example because of a missing certificate file, it closed the Unix socket and removed the socket file, although the log said that the previous configuration stays in use. This also happened when the refused configuration switched from `unix` to TCP. The socket now stays open until a new configuration is accepted.
- **Reloads with a `unix` listener no longer leak file descriptors**: each reload opened the Unix socket again and left the old one open, which cost one descriptor per CPU thread. A server with frequent reloads could run out of them. A socket whose settings are the same now stays open across reloads. If `mode`, `owner`, `group` or `backlog` changes, the new socket replaces the old one without a gap.
- **Signals during a configuration load are no longer lost**: a reload or shutdown requested while Ferron was still loading a configuration was ignored. A certificate or configuration that changed during a reload stayed unused until the next reload, `POST /reload` of the admin API could wait for that long, and a service manager had to kill the process. Ferron now acts on the request once the load ends.
- **A port that cannot be used no longer stops the server on a reload**: if the new configuration had a port that another program uses, or a `unix` socket that cannot be created, the whole process ended. Ferron now listens on new ports and sockets before it applies anything, and refuses the reload if that fails. A port that moves between an HTTP host, the admin API and the Prometheus endpoint in one reload now works, where before the reload ended the process or the endpoint stayed off.
- **A `unix` path no longer takes the socket of another program**: if another program was listening on the socket file, Ferron removed the file, even when it then refused the configuration. Clients could not reach that program any more. Ferron now replaces a socket file only if no program listens on it. Otherwise it doesn't start, or refuses the reload. A second Ferron with the same `unix` path can therefore start only after the first one has stopped.
- **Requests during startup no longer fail with 502**: the HTTP server let clients in before the reverse proxy had started. For a moment, `upstream` hostnames and `srv` names were not resolved, so requests got `502 Bad Gateway`, and active health checks started only with a later request. The HTTP server now starts last.
- **A `unix` socket can be reached by several names**: a reload now recognizes Ferron's own socket by its file, so a relative path, or the same directory under another name such as `/run` for `/var/run`, no longer matters. Relative paths are made absolute at the first start, not only at a reload. Ferron refuses an absolute path of 108 bytes or more, and two `unix` directives that name the same socket file.
- **Clear error for a `unix` socket that Ferron may not check**: if an existing socket file belongs to another user, for example after a run as `root`, Ferron cannot connect to it and so cannot tell whether it is in use. It leaves the file alone and doesn't start, or refuses the reload. The error now says this and asks you to remove the file if no program uses it.
- **A pattern that can't be evaluated no longer meets `!~`**: a condition such as `request.uri.path !~ "{{request.header.x_pattern}}"` counted as true when the variable was unset or was not a valid regular expression, so a client could meet it by sending a broken pattern. Such a condition is now not met, with `!~` as with `~`. An `if` block with it doesn't apply, and an `if_not` block does, so guard content with `if_not` and a matcher for what is allowed. Ferron logs a warning for each `!~` with a pattern from a variable.
- **`in` compares whole items**: any list with a comma was read as an `Accept-Language` header, so `api` was found in `api-v2,web`, and an item after `;q=` was cut off. Empty items such as in `a,,b` no longer match an empty value. Only `request.header.accept_language` is matched by language now. There, `en` also matches a header with the single range `en-US`, and a language with `q=0`, which the client refuses, no longer matches. In `Accept`, `Accept-Encoding`, `Accept-Charset` and `TE`, the parameters of an item are ignored, and an item with `q=0` counts as not listed.
- **`tls false` no longer serves clear text on the HTTPS port**: a host such as `example.com { tls false }` was served without encryption on `default_https_port` as well, when no other host had TLS there, and plain HTTP requests were redirected to that port. Ferron now serves such a host on `default_http_port` only, without a redirect. The same goes for a global `tls false`. The redirect stays if another block, such as `*.example.com`, `*:443` or one for the IP address, still serves the host over TLS, so that content behind `client_auth` doesn't become readable over plain HTTP. A block that names the port, such as `example.com:443`, keeps the port open.
- **HTTP/2 requests no longer hang at a reload**: when the response of an HTTP/2 request was ready at the moment of a reload, Ferron sometimes never sent it, and the client waited until its own timeout. It now sends the response and then closes the connection.
- **A reload no longer resets new connections**: at a reload, Ferron closed a connection on which it had not received a request yet, even if the client had just connected and the request was on its way. Under load, about one client for each reload got `Connection reset by peer`. Ferron now waits for the first request of such a connection until 5 seconds after the reload, and answers it with the previous configuration, including its access rules. With HTTP/2 and HTTP/3, this includes the requests that the client has sent together with the first one.
- **One connection can no longer take up a whole thread**: under some conditions, a single HTTP/1 or HTTP/2 connection could keep the other connections of its thread waiting for as long as it was open, and it did not end at a reload or shutdown. Each connection now gets a limited turn before the others run.
- **Large downloads leave room for other connections**: when Ferron sent a file with `sendfile` and the client took it as fast as it came, the other connections of the same thread waited until the whole file was sent. Ferron now lets them run after at most 16 MiB. Download speed stays the same.
- **A file that becomes shorter while Ferron sends it ends the connection**: Ferron took the end of the file for the end of the response. An HTTP/1 connection stayed open after fewer bytes than announced, so the client took the beginning of the next response for the rest of the file. A response that Ferron compressed looked complete. This also applied to HTTPS.
- **On-the-fly compression uses the coding that the client prefers, also with `precompressed`**: when `precompressed` was on and no pre-compressed file existed, Ferron compressed the file with the coding that the client wanted least. For `Accept-Encoding: br, gzip;q=0.5` it now uses `br`.
- **An open file is not shared between different `root` directories**: Ferron keeps recently used files open for 200 ms and checked symlinks only when it opened a file. With `root /srv/a/link` on one host, where `link` is a symlink, and `root /srv/a` on another one, a request to the second host could get a file through `link` with `disable_symlinks true`, if the first host had just served it. In the other direction, the second host's refusal could give the first one a `403`. Open files and errors now belong to one `root`.
- **Files that the symlink check can't examine are refused**: with `disable_symlinks true` or `if_not_owner`, a path component whose metadata couldn't be read counted as "not a symlink", and a path outside `root` was not checked at all. Ferron now answers with the error, or with `403 Forbidden` for a path outside `root`.
- **`disable_symlinks if_not_owner` refuses symlinks on Windows**: Ferron can compare owners only on Unix. On other platforms, `if_not_owner` is documented to refuse every symlink, but allowed all of them, also those that lead out of `root`.
- **The number of idle open files is limited**: Ferron keeps files open for a short time after a response, and is meant to keep at most 256 of them per thread. When many downloads ended at the same time, it kept all of them open until later requests replaced them, which could use up the file descriptors. It now closes files above the limit.
- **An unusable `trusted_proxy` value always stops the load**: with `default_http_port false`, Ferron started with a `trusted_proxy` value that isn't an IP address or CIDR range in a host without a port. It left the value out without a message, so the client IP was wrong, and a value with a request variable, such as `{{request.header.x_proxy}}`, let clients choose who is trusted. Such a value now stops the startup or reload. Only environment variables can be used in it.
- **`index` names that leave the directory are refused**: an absolute `index` name, such as the `/index.php` of NGINX configurations, had no useful effect: Ferron looked for it in the root of the file system, not in the web root. A name with `..` could serve a file of another directory. Both are now errors in `ferron validate`, at startup and on reload. Use names relative to the requested directory, such as `index.php` or `app/index.html`.
- **Hosts that only the default HTTPS port serves are validated**: with `default_http_port false`, Ferron didn't check the settings of a host without a port, although it served the host over HTTPS. `ferron validate` accepted mistakes such as an `index` outside the directory or a plain text password in `basic_auth`, and Ferron started and reloaded with them. The same applied to hosts on a `unix` listener with both default ports off. These hosts are now checked like any other, so a configuration that loaded before can be refused.
- **Trailing slash redirects lead to the right URL**: the redirect for a directory lost the prefix of the matched `location`, so `/docs/sub` went to `/sub/`. It also decoded the path: a directory with a space in its name got no redirect, an encoded `?` or `#` cut the path off, and a path such as `/%2F%2Fname` could send the client to another host. The redirect now goes to the requested URL with a slash at the end.
- **`rewrite` looks for files only below the root**: on Windows, a request path such as `/C:/Windows/win.ini` made the `file` and `directory` options look at that file instead of one in `root`, and with `url_sanitize false`, `..` did so on every system. A client could learn from the answer whether a file exists. Such a path now counts as not found.
- **`block` and `allow` read IPv4-mapped ranges as IPv4**: a range such as `::ffff:192.0.2.0/120`, or an address such as `::ffff:192.0.2.1`, matched no client, because Ferron compares the IPv4 form of the address. A client in such a `block` got in, and one in such an `allow` did not. Both forms now mean the same.
- **Request bodies no longer use freed memory**: under some conditions, Ferron could access memory of an HTTP/1.1 or HTTP/2 request body after it was freed. A body now owns everything that it waits on.
- **An interrupted write goes on where it stopped**: on a stream without vectored writes, an HTTP/1 response could contain some bytes twice if a new part of the body arrived while the client was slow to read. Ferron's own TCP and TLS connections use vectored writes and were not affected.
- **Responses in thousands of small parts arrive**: the HTTP/1 response failed if more than about 340 small parts of a chunked body were ready at once. Ferron now splits them over several writes.
- **HTTP/1 requests without a clear end or host are refused**: Ferron answers `400` and closes the connection if a request has more than one `Content-Length`, one that is not a plain decimal number, `Content-Length` together with `Transfer-Encoding`, or `Transfer-Encoding` in HTTP/1.0 (RFC 9112 section 6). `Transfer-Encoding` with anything but `chunked` gets `501`. An HTTP/1.1 request without `Host`, and any request with several or an invalid one, gets `400` (section 3.2). The log names the reason.
- **Trailers no longer need an announcement**: Ferron reads the trailers of a chunked HTTP/1 request as part of it, also without a `Trailer` header (RFC 9112 section 7.1.2). They share the size limit of the header fields. Trailers that would decide how a request is framed, routed or authenticated, such as `Host` or `Authorization`, are dropped.
- **Lines of an HTTP/1 request must end with CRLF**: a request with a bare LF in its header fields or trailers gets `400`, and the connection ends. An empty line before a request is ignored, also if it arrives on its own (RFC 9112 section 2.2).
- **Ferron announces every close of an HTTP/1 connection it decides on**: if a module ends the connection with `Connection: close`, the header stays, and the connection ends. HTTP/1.0 clients that asked for `keep-alive` now also get `Connection: close` if Ferron ends the connection, for example at a restart (RFC 9112 section 9.6).
- **Requests without a clear end are refused**: Ferron now answers `400` and closes the connection, before any module runs, if a request has more than one `Content-Length`, one that is not a plain decimal number, `Content-Length` together with `Transfer-Encoding`, or `Transfer-Encoding` in HTTP/1.0 (RFC 9112 section 6). `Transfer-Encoding` with anything but `chunked` gets `501`. The log names the reason.
- **Large files arrive intact on FreeBSD**: over plain HTTP/1.1, Ferron sent files with `sendfile`. If one call did not send the whole file, the next one started at the beginning of the file again, so the client got wrong content. Ferron now reads and writes files itself on FreeBSD, as with HTTPS. This takes more CPU time. Linux still uses `sendfile`.
- **WebSockets over HTTP/2 deliver all their data**: a message could stay in Ferron until something else happened on the tunnel, if the client was slow to read. The last data before the end of a tunnel could be lost.
- **Malformed chunks of HTTP/1 requests are refused**: Ferron answers `400` and closes the connection if a chunk size has anything but hexadecimal digits, or if chunk data does not end with CRLF (RFC 9112 section 7.1). Malformed trailers get the same answer. Until now, the connection could end without an answer. Ferron also passes chunks on as they arrive, and no longer holds a whole one in memory.
- **HTTP/1 responses don't wait for a request body that nobody reads**: if a request is answered without its body, the response goes out at once with `Connection: close`, unless the rest of the body has already arrived. This also covers clients that wait for `100 Continue`.
- **Time limits for HTTP/1 bodies**: Ferron answers `408` or closes the connection if a client stops in the middle of a request body for 60 seconds, and closes the connection if a client takes nothing of a response for 5 minutes. Slow transfers that keep moving are not affected.
- **HTTP/1 connections end in order**: over TLS, Ferron now sends the closure alert after the last response, so that clients can tell a complete response from one that broke off. If the client is still sending when Ferron ends the connection, Ferron reads and drops what arrives for at most 10 seconds, so that the client gets the response (RFC 9112 section 9.6).
- **Responses to `HEAD` never carry a file**: over plain HTTP/1, a response that is sent from a file, such as an error page, now ends with its header section if the request method is `HEAD` (RFC 9110 section 9.3.2).
- **Responses with status `1xx`, `204` or `304` end with their header section**: over HTTP/1, Ferron sends no body, no `Transfer-Encoding` and no `Content-Length` with them. Only a `304` keeps a `Content-Length` that it already has (RFC 9110 section 8.6).
- **Error handlers get a request without a body as such**: a `handle_error` block gets the request without its body if the request had already been sent to a backend. The request still announced the body, so a backend in that block could wait for it. Ferron now removes `Content-Length`, `Transfer-Encoding`, `Trailer` and `Expect` there.
- **Uploads that break off are errors**: if an HTTP/1 connection ends before the whole request body has arrived, whatever reads the body, such as a backend connection, now gets an error instead of a shorter body.
- **HTTP/1 responses always tell where they end**: Ferron sets `Transfer-Encoding` and `Content-Length` from the body itself, and drops a `Transfer-Encoding` that a module or a backend has set. If a body is longer or shorter than its `Content-Length`, Ferron sends no more than announced and closes the connection. Trailers are only sent with the chunked coding.
- **HTTP/1.0 clients only get what HTTP/1.0 knows**: a body of unknown length is sent without the chunked coding and ends with the connection, and there are no `100 Continue` and `103 Early Hints` responses.
- **`103 Early Hints` and `100 Continue` no longer mix**: over HTTP/1.1, Ferron sends one interim response after the other, and none after the final response has begun.
- **A file that becomes shorter while it is sent ends the connection**: over plain HTTP/1, the next response could otherwise count as the rest of the file.
- **A page is not a WebSocket tunnel**: with `h2_enable_connect_protocol`, a client that asked for a WebSocket over HTTP/2 at the URL of a static file got `200`, which means an open tunnel, and then the file. It now gets `501`.
- **Connections to a backend that vanished end**: Ferron used no TCP keepalive for the connections of the forward proxy, `auth_to`, FastCGI and SCGI, so a tunnel of the forward proxy whose target vanished stayed open forever. The system now closes such a connection a little over two minutes after its last packet if it carries no traffic. While sent data is not acknowledged, the retransmission timeout of the system applies instead, which can take longer.
- **A `CONNECT` only succeeds if it opens a tunnel**: a host without a forward proxy could answer a `CONNECT` with a success of another module, such as `status 200`, which a client takes for an open tunnel. It now answers with `501` and logs a warning. A module of your own that opens a tunnel for a `CONNECT` has to set `ferron_http::connection::OpensTunnel` in `HttpContext::extensions`.
- **`last` stops rewriting whenever the rule matches**: a `rewrite` rule with `last` that matched but left the URL as it was, such as `rewrite r"^/" "/" { last }`, did not stop the later rules. It now does, as documented, so a `location` can keep the rules of its host away from its requests.
- **`abort false` turns off an earlier `abort`**: with `abort` in a host block, `abort false` in one of its `location` blocks had no effect, and Ferron closed the connection. The innermost and last `abort` now counts. **Check your configuration** if it has both.
- **The last `mime_type` of an extension counts**: if a block mapped an extension twice, for example after `use <snippet-name>`, Ferron used the first type. It now uses the last one.
- **Requests end when their HTTP/1 client leaves**: a client that left while it waited for a response kept its request running until `timeout`. Now a reset connection ends the request at once. If the client only stops sending, as `nc` can, it still gets a response that begins within 10 seconds.
- **A transfer coding overrides the length of a response**: if a backend or a module sends both `Transfer-Encoding` and `Content-Length`, Ferron ignores the length (RFC 9112 section 6.3). Before, it could send and cache a response that was cut to that length.
- **A request body has 10 seconds after the response**: if a backend answers before it has read the whole body, the HTTP/1 connection now ends after that time at the latest.
- **Timeouts are on time while Ferron is busy**: the timers of the async runtime lost a fraction of a millisecond each time a thread looked at them, so timeouts came late under load. In a test with one busy client and a debug build, a limit of 2 seconds took up to 2.8 seconds. It is now 2.0 seconds.
- **A reload no longer closes idle HTTP/1 connections at once**: a client that sent its next request at that moment got no response. For 5 seconds, such a connection now still gets one response, which announces the close.
- **No response without a request**: Ferron closes an HTTP/1 connection without a response if its client sends nothing for 30 seconds. Until now, it sent `408` if the connection had no request before (RFC 9112 section 9.2).
- **CGI programs no longer inherit the sockets of Ferron**: a program that Ferron starts gets only its own input and outputs, and no connection to a backend or client. Such a connection now also ends when Ferron closes it, and not only when the program ends.
- **Responses with an unclear length are refused**: if a module, CGI program or backend sets different or malformed `Content-Length` headers, an HTTP/1 client gets `500` and Ferron closes the connection. The same length more than once is sent as one header (RFC 9110 section 8.6).
- **HTTP/1.0 clients notice a response that breaks off**: if a response of unknown length breaks off, Ferron resets the connection. Until now, it looked like the end of a complete response.
- **The last response of an HTTP/1 connection arrives whole**: Ferron waits up to 10 seconds until the client has received everything before it closes the connection, also if the client sends something at that time (RFC 9112 section 9.6). It checks this on Linux.
- **Chunk extensions are ignored**: Ferron accepts HTTP/1 requests with chunk extensions, up to 1024 bytes for the line of a chunk and 16 KiB for a request. Until now, the connection ended without a response (RFC 9112 section 7.1.1).
- **The runtime compiles for musl**: the `zincio` crate did not compile for Linux with musl.
- **Connections to backends on Windows**: a connection counts as open only once the TCP handshake is done. Until now, the first read could fail.
- **Failed accepts on Windows leave no socket open**: when Ferron could not finish accepting a connection, for example because its details were not available, the socket could stay open until Ferron stopped. Ferron now closes it.
- **Unfinished I/O on Windows is canceled**: when Ferron gives up an operation, such as a connection attempt that takes too long, Windows now stops it too, and Ferron frees its memory only after that. Until now, the operation went on in the background.
- **Canceled I/O on Windows leaves no memory behind**: when Ferron gave up an operation and closed its connection right after that, such as a connection attempt that takes too long, the memory of the operation could stay in use until Ferron stopped. It is now freed as soon as Windows has ended the operation.
- **Unix sockets with any path**: on x86, Ferron could not connect to a backend whose Unix socket path has characters outside of ASCII, such as `/run/büro.sock`.
- **Extended CONNECT over HTTP/3 needs a complete target**: with `h3_enable_connect_protocol`, an extended CONNECT request without `:scheme`, `:authority` or `:path` is malformed and now always resets its stream with `H3_MESSAGE_ERROR`.
- **HTTP/3 request bodies are not collected in memory**: Ferron stored each `DATA` frame as a whole before it passed the body on, and refused frames above 16 MiB. A body is now passed on while it arrives, whatever its frame size. Unknown frames are skipped without storing them, a connection can have a limited amount of unread data, and frames that are not allowed on the control stream close the connection at once.
- **HTTP/3 requests must match their `Content-Length`**: Ferron accepted a request over HTTP/3 whose body was longer or shorter than its `Content-Length`, or whose `Content-Length` was not a number or had different values. Such a request is now malformed: its stream is reset with `H3_MESSAGE_ERROR`, and a body error reaches the backend or the application as an error instead of a normal end.
- **HTTP/3 responses do not wait for the client settings**: a request of a client that sent no `SETTINGS` frame stayed open without a response and without a time limit. Ferron now answers at once, and uses header compression with a dynamic table only after the settings arrive.
- **HTTP/3 uploads no longer hang behind a slow download**: while a response waited for the client to read it, Ferron could not read the request body of the same stream, and could miss the wake-up afterwards. A client that sends its whole body before it reads the response then waited forever.
- **HTTP/3 shutdown tells clients which requests to retry**: at a shutdown or reload, the `GOAWAY` frame of Ferron named the last accepted request instead of the first one that is not processed. Clients could repeat a request that Ferron was still answering. A later request is now also rejected in both directions, so a client stops sending its body.
- **Idle HTTP/3 connections are told about a shutdown**: on a connection without a request, Ferron wrote the `GOAWAY` frame only when it closed the connection, so the client did not get it. It is now sent at the start of the shutdown.
- **WebSocket over HTTP/3 keeps its path**: Ferron dropped the path and query of an extended CONNECT request over HTTP/3 and handled it as a request for `/`. It now uses the requested path, for the choice of `location` blocks and for the backend. A request whose `:protocol` is not a valid name is refused.
- **HTTP/3 requests need one clear target**: Ferron now resets the stream of an HTTP/3 request with `H3_MESSAGE_ERROR` when `:authority` and `Host` name different hosts, when the host is empty or contains user information, when `:path` does not start with `/` (except `*` for `OPTIONS`) or contains `#`, and when a `CONNECT` request names no port. A request with `Host` instead of `:authority` is now accepted.
- **Tunnels over HTTP/3 work and end**: after an accepted `CONNECT` request over HTTP/3 (a tunnel or a WebSocket), the last data before the end could be lost, a write that had to wait was not always continued, and the task of a closed tunnel kept a worker thread busy. Both directions now carry all data, each one can end on its own, and the task ends with the tunnel.
- **HTTP/3 header compression uses little memory per connection**: the dynamic table for response headers was as large as the client allowed, and Ferron remembered each response whose headers the client did not acknowledge. The table is now limited to 4 KiB and the unacknowledged responses to 1024. Ferron also no longer refers to table entries in more streams than the client allows to wait for them, which could make a client close the connection.
- **HTTP/3 connections keep nothing for finished requests**: for each request that ended without its last part being read, Ferron kept a record until the connection closed. It now releases it with the request, tells the client to stop sending a body that nobody reads (`H3_NO_ERROR`), and acknowledges compressed headers at once.
- **Cancelled HTTP/3 requests stop their work**: when a client cancelled a request over HTTP/3 or its connection ended, Ferron went on with the request, for example with the request to the backend, until it wrote to the client the next time. It now stops at once.
- **HTTP/3 accepts every valid length encoding**: Ferron closed an HTTP/3 connection with `H3_FRAME_ERROR` when a client wrote a frame type or length with more bytes than necessary, which QUIC allows.
- **HTTP/3 tolerates streams that a client opens and drops**: Ferron closed an HTTP/3 connection when the client ended or reset a unidirectional stream before its type arrived, or reset a stream of an unknown type. Such streams are now ignored.
- **`h3_*` settings that cannot be used are refused**: `h3_qpack_max_table_capacity` above 1073741823, and `h3_qpack_blocked_streams` or `h3_max_field_section_size` above 4611686018427387903, broke every HTTP/3 connection. They are now a configuration error, and `ferron validate` reports them.
- **HTTP/3 clients that open streams of unknown types**: such a stream kept Ferron from reading the control stream and the compression streams that the client opened after it. Ferron now stops the unknown stream and reads the others.
- **HTTP/2 frame and header limits apply as configured**: a client could raise the limit for the frames it sends with its own `SETTINGS_MAX_FRAME_SIZE`, and `h2_max_header_list_size` left out the 32 bytes per header that RFC 9113 counts. Ferron now closes a connection that sends a frame above `h2_max_frame_size` (16,384 bytes by default). It resets a request whose headers exceed `h2_max_header_list_size` (16,384 by default, now with the 32 bytes per header, and announced to the client) or that has more than 1,000 headers. When the compressed headers are more than 16 KiB larger than the limit, it closes the connection. Requests with many small headers can need a higher `h2_max_header_list_size` than before.
- **Refused HTTP/2 requests no longer disturb the ones after them**: when Ferron refused a request because its headers were too large or too many requests were open, or ignored one during a shutdown, it could skip its compressed headers. Later requests on the connection could then fail. Ferron now decodes the headers of every request. If it can't, because they span too many frames or don't arrive within 30 seconds, it closes the connection. Before, it only reset the request.
- **Work for an HTTP/2 request stops when the client is gone**: when a client cancelled an HTTP/2 request or its connection ended, Ferron could keep working on the response, for example waiting for a slow backend, although nobody would receive it. It now stops at once. The error log has a line for the cancelled stream. A response that was ready at the moment of a reload or shutdown could also be held back until the client sent something else.
- **HTTP/2 responses start before their first data**: Ferron held the headers of an HTTP/2 response back until its body had data. A client that opened an event stream saw nothing until the first event, and a bidirectional gRPC call whose client waits for the headers never started. The headers are now sent at once.
- **`h2_initial_window_size` no longer changes how much Ferron sends**: Ferron also used the value as the amount of response data that an HTTP/2 client accepts on a connection. With a value above 65,535, clients could close the connection because of too much data, and with a smaller value, downloads stalled. How much Ferron sends now depends on the client only. The directive sets how much request data a client may send ahead.
- **A slow HTTP/2 upload no longer holds up the other requests**: Ferron stopped reading a connection when the backend or handler of one request body was slow, so every other request on it waited. Clients could also send request data much faster than it was used. Ferron now keeps at most 256 KiB per request body and 4 MiB per connection waiting (before, the announced limit for a request was 1 MiB), and lets the client send more only as the data is used. Data beyond the limits is refused. `h2_initial_window_size` changes the limit for a request, and the one for a connection is four times that, at least 1 MiB.
- **Interrupted HTTP/2 uploads are errors**: when a client cancelled an HTTP/2 upload or its connection ended, the part that had arrived could look like the whole request body. The body now ends with an error.
- **HTTP/2 clients are told when an upload is not needed**: when Ferron answered before an HTTP/2 upload was complete, for example with an error status, the client went on sending the rest. Ferron now asks it to stop after the response.
- **HTTP/2 response header compression uses at most 4 KiB per connection**: Ferron took any table size that the client allowed, so clients decided how much memory it used. It also reports size changes in the order that the specification requires.
- **Very long lists of HTTP/2 headers or trailers are refused**: a list with tens of thousands of entries is more than Ferron can represent. The request is now reset as malformed instead of being an internal error.
- **HTTP/2 requests with an invalid address are refused**: Ferron resets HTTP/2 requests whose path doesn't start with `/` (except `OPTIONS *`) or contains a fragment, and requests whose authority is empty, invalid or has a user name in it. It ignored an invalid authority before and used the path as the whole address. `CONNECT` needs a port.
- **Unused and stalled HTTP/2 connections are closed**: Ferron closes an HTTP/2 connection after 60 seconds without an open request, or when the client takes none of the data that waits for it for 60 seconds. Clients that send request headers in parts have 30 seconds to complete them, now also for requests without a body. These limits were missing before. Long uploads, event streams and WebSockets are not affected.
- **The limits on HTTP/2 resets are rates**: Ferron closed an HTTP/2 connection after 20 requests that the client had cancelled before their response, counted over its whole life, so a busy connection ended after ordinary cancellations. It now allows 1,000 at once and gives back up to 33 a second. Requests that Ferron has to reset because the client broke the protocol count too, and refused requests count towards the limit of 1,024 for such errors, which refills in the same way.
- **HTTP/2 frames without data are limited**: Ferron closes an HTTP/2 connection that sends more than 1,000 empty data frames at once, or more than 100 a second for longer, without ending the request.
- **A client can't fill the log with HTTP/2 stream errors**: each refused or failed HTTP/2 request logged a line. Ferron now logs the first 20 errors of a connection and then one a second, and adds the number of errors that it left out.
- **HTTP/2 responses after `100 Continue` or early hints can't fail on a busy connection**: when the connection was busy at the moment that a response was ready, Ferron asked the finished request handler for the response a second time, which is an internal error.
- **WebSockets over HTTP/2 that are cut off are errors**: when a client reset the stream of a WebSocket or another tunnel over HTTP/2, the end looked like a regular one. Ferron now sees it as a broken connection.
- **Cancelled requests are in the access log**: a request that the client cancelled before its response over HTTP/2 or HTTP/3 had no line in the access log and was missing in the metrics, so it was invisible to log-based bans. It now has the status `499`, with the client address and the time that it took. `error_rate_threshold` of `abuse_protection` can count this status. The same applies to HTTP/1.1 uploads that end early.
- **Stalled downloads end over HTTP/2 and HTTP/3**: a client that asked for a response but never made room for it kept the response, and the file or the connection to the backend behind it, open for as long as it liked. Ferron now cancels such a response after 5 minutes without progress, as it already did over HTTP/1. Slow downloads, event streams and WebSockets are not affected.
- **Ordinary ends of HTTP/3 connections are not errors**: when a client closed an HTTP/3 connection without an error, the error log had an `HTTP/3 connection error: GeneralProtocol` line, and the connection counted as failed in the metrics. Such a line now means that something went wrong.
- **HTTP/3 uses BBR and larger packets**: Ferron meant to use the BBR congestion control and packets of up to 4,096 bytes for HTTP/3, but the settings had no effect on connections, which used CUBIC and at most 1,452 bytes. They now apply, which mostly helps on links with a high latency. Packets grow only as far as the path to the client allows.
- **HTTP/2 requests without a host are refused**: a request over HTTP/2 with neither `:authority` nor `Host` was served by the default host, or by the one from the TLS handshake, and reached backends without a `Host` header. Ferron now answers it with `400`, as over HTTP/1.1.
- **HTTP/2 clients can finish after the backend**: when a backend ended its side of a WebSocket first, Ferron reset the stream of an HTTP/2 client, and what the client still sent was lost. It now arrives, as over HTTP/1.1, until the client ends its side too or the tunnel is silent for too long.
- **Several stalled HTTP/2 uploads no longer hold up the others**: with three uploads on a connection that a backend didn't read, a fourth one could stop for good, although there was room for it. Ferron held back the credit that lets the client go on. The connection now also has room for 16 such uploads instead of four.
- **HTTP/3 requests with several `Content-Length` lines are refused**: Ferron answers them with `400`, also if the values are the same, as over HTTP/1.1 and HTTP/2.
- **HTTP/2 responses with trailers arrive whole**: when a client read a response with trailers slower than Ferron sent it, for example a gRPC or proxied response, Ferron sent the trailers before the data that still waited. The response ended early but looked complete. Trailers now follow the data.
- **HTTP/3 requests no longer hang for 30 seconds with a compression table**: with `h3_qpack_max_table_capacity` and `h3_qpack_blocked_streams`, a request can arrive before the table entries that its headers or trailers refer to. Ferron did not notice when the entries came, and went on only after another event, such as a timeout. It now goes on at once.
- **HTTP/3 clients cannot start and cancel requests without end**: over HTTP/3, only requests that ended before their headers arrived counted toward the limit on cancelled requests. A client could start thousands of requests a second and cancel them, and each one took work. Ferron now counts every request that is cancelled before its response, like over HTTP/2. It allows 1,000 at once and gives back up to 33 a second. The limit of 1,024 malformed requests now refills too, so it no longer ends a connection that lives long.
- **Unread HTTP/2 responses take less memory**: Ferron read up to 1 MB ahead for each response, whether the client took any of it or not, so one connection with 200 large downloads that nobody read held more than 200 MB. Ferron now takes at most about 256 KiB for each response and 4 MiB for a connection, plus one piece for each further response, so that none of them has to wait for another.
- **HTTP/3 uploads that wait do not stop other requests**: all requests of a connection shared 16 MiB for data that Ferron had not read yet, and each could use 1.25 MB of it. After 14 uploads to a backend that did not read them, no other request on the connection got through, not even a `GET`. Each request now has 512 KiB, and the connection has room for all 100 requests that a client can have open. A single upload is slower over connections with a high latency than before: at most 512 KiB for each round trip.
- **A response header list that is too large does not break an HTTP/3 connection**: when the headers of a response were over the limit of the client, Ferron reset the request, but kept them in its compression table without telling the client. The client could then not decode later responses on the connection. Ferron now checks the size first. It also counts the uncompressed headers plus 32 bytes for each, as RFC 9114 defines the limit, and not the compressed ones.
- **Trailers without connection headers**: fields such as `Connection` or `Transfer-Encoding` make an HTTP/2 or HTTP/3 message malformed. Ferron refused them in the headers of HTTP/2 requests, but not in their trailers, and passed them on in the trailers of responses. It now resets such a request and leaves the fields out of response trailers.
- **Compressed HTTP/3 headers wait only for what they need**: with `h3_qpack_blocked_streams`, a request can arrive before the compression table entries that its headers refer to. Ferron then also held back later requests on the connection, whose entries had arrived.
- **HTTP/3 requests with too many headers get a response**: when the headers of a request were over `h3_max_field_section_size`, Ferron closed the whole connection, with all other requests on it. It now answers this one request with `431 Request Header Fields Too Large`.
- **HTTP/2 requests with too many headers get a response**: a request over `h2_max_header_list_size` was reset, and one whose compressed headers were more than 16 KiB over the limit closed the connection with all other requests on it. Ferron now answers with `431 Request Header Fields Too Large`, and closes the connection only when the compressed headers are more than 256 KiB over the limit.
- **Frames without an effect are limited**: an HTTP/2 client could send any number of unknown, `PRIORITY` and `WINDOW_UPDATE` frames, and an HTTP/3 client any number of unknown and empty `DATA` frames, which kept a worker thread busy. Ferron now closes a connection after a burst of 10,000 such frames, or more than 1,000 a second for long. The frames that go with requests and responses do not count.
- **HTTP/3 requests with a reset body count as cancelled**: a client can also cancel a request by resetting its unfinished body, without refusing the response. The limit on cancelled HTTP/3 requests missed that, so a client could start such requests without end. They now count, once each, if the response has not started.
- **`RST_STREAM` for ended HTTP/2 requests is limited**: a client could cancel a request that had already ended millions of times, which kept a worker thread busy. These frames now count toward the limit on frames without an effect.
- **HTTP/2 and HTTP/3 allow the same number of cancelled requests**: a client could cancel 100 requests at once over HTTP/2, and 200 over HTTP/3, before Ferron closed the connection. A proxy in front of Ferron that sends the requests of many users over one connection can reach that. Both now allow 1,000 at once, and 33 a second after that.
- **Errors that end an HTTP/3 connection are always reported**: when a client closed an HTTP/3 connection with an error code, Ferron could take it for an ordinary end, depending on the moment at which the close arrived. The error log then had no line, and the connection counted as successful in the metrics.
- **Headers that must not be compressed keep that mark**: a client can mark a header of an HTTP/2 or HTTP/3 request, such as a credential, so that no hop puts it into a compression table. Ferron dropped the mark, so an HTTP/2 backend got the header without it. Ferron now keeps it for headers and trailers, also in its own HTTP/2 and HTTP/3 responses.
- **Joined cookies keep the mark against compression**: Ferron joins the `Cookie` lines of an HTTP/2 or HTTP/3 request into one. If a client had marked one of them so that no hop puts it into a compression table, the joined header now has the mark too.
- **Old priority signals do not end an HTTP/2 connection**: when a client sent a priority that made a request depend on itself, Ferric closed the connection with all its requests. The current HTTP/2 standard no longer has that rule, and Ferric does not use these priorities, so it now ignores them.
- **HTTP/2 clients must begin with their settings**: Ferric served requests of an HTTP/2 client that sent no `SETTINGS` frame at the start of the connection. The standard requires that frame, so Ferric now closes such a connection with an error.
- **Headers in the middle of an HTTP/2 tunnel are refused**: when a client sent trailers on a tunnel, such as a WebSocket connection, Ferric stopped reading from the client, which got no error. A tunnel carries only data, so Ferric now resets it with a protocol error. Other requests on the connection go on.
- **HTTP/2 and HTTP/3 header values cannot have spaces around them**: a client could send a header or trailer whose value began or ended with a space or a tab. Ferric passed it on as it was, so a matcher in the configuration saw another value than a backend that removes the spaces. Neither version allows such values, and Ferric now resets the request.
- **`204` and `304` responses have no body over HTTP/2 and HTTP/3**: when a CGI script or a `status` with a `body` gave one of these responses a body, Ferric sent it, although such a response never has one. Ferric now leaves it out, as it already did over HTTP/1.1, and removes the `Content-Length` of a `204`.
- **HTTP/2 requests that cross a reload or shutdown are served**: Ferric ignored every request that an HTTP/2 client had sent before it learned that the connection ends, and the client had to send it again. Ferric now first announces the end and serves what arrives in the time of one round trip, one second at most. Then it tells the client which request is the last. The same holds when an idle connection is closed.
- **A refused `CONNECT` closes an HTTP/1.x connection**: when Ferric refused a `CONNECT`, for example with `403`, `407` or `501`, it kept the connection and took what followed for the next request. A client can already have sent data for the tunnel by then. Ferric now sends `Connection: close` with every response to a `CONNECT` that does not open a tunnel, whichever directive it comes from, and ignores the rest. A client that has to authenticate must open a new connection.
- **Status lines without a reason phrase are complete**: for a status that has no standard name, such as `299` or `599`, the HTTP/1.x status line ended right after the number. HTTP requires a space there, and a strict client could refuse the response. Ferric now sends it.
- **A URL that is too long gets `414`**: over HTTP/1.x, a request whose URL did not fit into the 16 KiB for the headers got `400 Bad Request`. It now gets `414 URI Too Long`, and the error log names it `uri_too_long`.
- **`Expect` with several values is understood**: a client can send `Expect: 100-continue` together with another expectation. Ferric then missed it, and a client that waits for `100 Continue` did not send its body. Ferric now finds it anywhere in the list.
- **HTTP/1.1 responses keep their `Date`**: Ferric replaced the `Date` of responses from backends and from the cache with the current time over HTTP/1.x, which changed how long a cache behind it kept a response with `Expires`. It now adds a `Date` only when there is none, as it already did over HTTP/2 and HTTP/3.
- **HTTP/3 headers that need a missing compression table are refused**: without `h3_qpack_max_table_capacity`, a client could send compressed headers that claimed to need entries of the table, and Ferric served the request. It now closes such a connection with `QPACK_DECOMPRESSION_FAILED`, as with a table.
- **The reserved HTTP/3 setting `0x00` is refused**: Ferric closes an HTTP/3 connection with `H3_SETTINGS_ERROR` when the client sends a setting that HTTP/3 reserves because of HTTP/2, but it ignored `0x00`, which is also reserved.
- **HTTP/3 clients must send their settings first**: Ferric closes an HTTP/3 connection with `H3_MISSING_SETTINGS` when the control stream of the client starts with anything but `SETTINGS`, but it let a frame of an unknown type through. It now refuses this as well (RFC 9114 section 6.2.1).
- **HTTP/3 streams without a request are reset**: when a client ended or reset a stream before its request was complete, Ferric ended its side as if it had sent a whole but empty response. It now resets it with `H3_REQUEST_INCOMPLETE`, so the client can tell that there is no response.
- **A reset control stream closes an HTTP/3 connection with the right code**: when a client reset its control stream or one of its compression streams, Ferric closed the connection with `H3_GENERAL_PROTOCOL_ERROR`. When a client refused such a stream of Ferric, Ferric often did not notice. Both now close the connection with `H3_CLOSED_CRITICAL_STREAM` (RFC 9114 section 6.2.1).
- **Compressed HTTP/3 response headers respect the limit of the client**: a client says how many responses may wait for entries of the compression table. When a response had two sets of headers, such as `103 Early Hints` or trailers, Ferric could go over that number, and the client could close the connection. Ferric also counted responses that no longer had to wait, and then compressed less than it could.
- **HTTP/3 clients cannot acknowledge headers that they did not get**: with a compression table, a client confirms the response headers that it has read. Ferric ignored a confirmation too many, although the table is out of step then. It now closes the connection with `QPACK_DECODER_STREAM_ERROR` (RFC 9204 section 4.4.1).
- **HTTP/3 clients can retry requests that timed out early**: when the headers of a request did not arrive within the header timeout, Ferric reset the stream with `H3_REQUEST_CANCELLED`. It now uses `H3_REQUEST_REJECTED`, which tells the client that nothing of the request was processed, so it can send it again.
- **A replaced answer no longer opens a tunnel**: when the reverse proxy had opened a WebSocket or another upgrade and a later step replaced the `101` response, for example with an error page, Ferric still passed data between the client and the backend after that response. The same happened to a `CONNECT` over HTTP/2 and HTTP/3. Now only a `101`, or a 2xx for a `CONNECT`, opens a tunnel, and the connection stays usable for other requests.
- **Cookies with other than ASCII characters no longer get lost**: browsers send cookies over HTTP/2 and HTTP/3 in several headers, which Ferric joins into one. It dropped each of them that had a byte outside of ASCII, such as `theme=café`, if another one had none. All are kept now, byte for byte.
- **Invalid HTTP/1.1 request targets are refused**: Ferric served `GET /a#b` as `/a`, and passed `*` on for every method, although it is only valid with `OPTIONS`. Both now get `400`, as over HTTP/2 and HTTP/3.
- **HTTP/1.0 requests are no upgrades**: an HTTP/1.0 request with `Upgrade: websocket` could get a `101` and a tunnel to the backend, although HTTP/1.0 has neither. Ferric now ignores `Upgrade` in such a request and handles it like any other.
- **`Upgrade` in a response is always named in `Connection`**: a response such as `426 Upgrade Required` had an `Upgrade` header without `Connection: upgrade`, which HTTP/1.1 requires.
- **HTTP/3 that cannot start is an error**: when Ferric had the port but could not set up HTTP/3 on it, it said that it listens and usually logged no error, and all or some of the HTTP/3 connections failed. This now ends the process when Ferric starts. After a reload, Ferric logs the error and serves the port without HTTP/3.
- **A reload turns HTTP/3 on and off**: HTTP/3 only started together with its port. When a reload turned it on for a port that was in use, for example by adding `tls` or changing `protocols`, HTTP/3 did not start until a restart. When a reload turned it off, Ferric kept the UDP port, let new HTTP/3 connections fail in the handshake, and still advertised HTTP/3 (`Alt-Svc`). A reload now starts and stops HTTP/3 without closing the port, and tries again if HTTP/3 could not be set up before. Requests in progress over HTTP/3 run to their end. Responses advertise HTTP/3 only while it runs. If another program has the UDP port, Ferric refuses the reload, as for a new port.
- **Variables for names that repeat the prefix**: `request.header.request.header.x` read the header `x` instead of `request.header.x`, and `request.uri.query.` and `request.cookie.` did the same. The prefix now counts once.
- **Breaking: settings without effect in nested blocks are refused**: `log`, `error_log`, `console_log`, `observability` and every setting of `http` except `options_allowed_methods` were accepted in `location`, `if`, `if_not` and `handle_error` blocks, where they did nothing. `ferric validate`, startup and reload now refuse them. Move them to the host block or to the global block.
- **Unusable values are refused when the configuration is checked**: a `disable_symlinks` value other than `if_not_owner` or a boolean made every request for a file fail, and too large values of `h2_max_concurrent_streams` and `h2_max_header_list_size` were only found at startup. A `location` path with a `.` or `..` segment never matched, and a `backlog` of a `unix` socket that is no valid size was ignored or meant no limit.
- **Variables in `index`**: Ferric ignored `index` names with variables, such as `"{{env.INDEX_FILE}}"`. It now fills them in, and refuses values that are no text.
- **Local names get local certificates**: hosts such as `app.localhost`, `127.0.0.2` and `::ffff:127.0.0.1` without a port asked an ACME server for a public certificate, which it cannot issue. They now use the local TLS provider, like `localhost`.
- **Reminder about hosts without TLS**: `ferric doctor` never gave the documented reminder for a hostname that is only served over HTTP. It now does, once per host.
- **HTTPS redirects for IPv6 addresses**: a request without a `Host` header on an IPv6 address was redirected to a broken URL such as `https://:/`. The address now has brackets, and `OPTIONS *` is redirected to `https://example.com` instead of `https://example.com*`.
- **`handle_error` without a status code**: such a block had no effect when a stage that uses the request up had failed, for example the reverse proxy with an unreachable backend. It now applies, as a block with a status code does.
- **`Alt-Svc` for HTTP/3**: a host without `h3` in its `protocols` no longer advertises HTTP/3 because another host on the port has it. When an upstream server sends several `Alt-Svc` lines, their other alternatives are kept.
- **Weights in `in` conditions**: an item of a header such as `Accept-Encoding` with an invalid weight, such as `q=2` or `q=inf`, no longer counts as accepted.
- **Request variables in `admin_email`**: they were missing from the address on error pages. They now resolve.
- **`request.host`**: it was the name of the host block, so `*.example.com` for a wildcard and empty for `*`. It is now the host that the request names. In an upstream URL, use it only in a block for one name: in a `*` or wildcard block, the client chooses it.
- **Reloads that remove a port or socket**: Ferric closed its connections without a request at once. They now get 5 seconds, like the connections of the ports that stay.
- **`tcp` settings at a reload**: Ferric ignored changes to `listen`, `backlog`, `send_buf`, `recv_buf` and `multipath` until a restart. A reload now applies them.
- **UDP port in use**: with HTTP/3, Ferric could share its UDP port with another program that allows this, and each got a part of the packets. This is now an error, as it is for TCP.
- **Systems without IPv6**: Ferric did not start there without a `listen` directive. It now listens on all IPv4 addresses.
- **Socket options**: Ferric said nothing if the system refused `send_buf` or `recv_buf`, or if a listener on `[::]` accepted only IPv6 clients. It now logs a warning.
- **Reloads with several `unix` sockets**: Ferric refused a reload that changed two sockets whose paths differ only in the last character.
- **PROXY protocol v2**: for the `LOCAL` command, which load balancers send with health checks, Ferric used the addresses of the header or refused the connection. It now uses those of the connection. An invalid v2 header is no longer logged as an invalid v1 header.
- **HTTP/3 packet loss**: with several connections from one client address and port, Ferric could lose packets that arrived together.
- **Large transfers**: a WebSocket or CONNECT tunnel that uses all of a thread is a little faster, because it gives way to other connections less often.
- **An open tunnel has no `Content-Length`**: over HTTP/2 and HTTP/3, a 2xx answer to a `CONNECT`, such as for a WebSocket, could carry the `Content-Length` of a backend. HTTP does not allow that, and a client could take the tunnel for a response with content of that length.
- **Clean-up after a stage that failed**: if a step of a request failed with an error, such as a CGI script that did not start, Ferric skipped the clean-up of the steps before it. The 500 response had no headers of the `header` and CORS directives and no trace ID, and `abuse_protection` did not count it. All of this now works as for any other response.
- **Broken uploads with `buffer_request` are not errors of the server**: when a client broke its request off while Ferric collected the body, Ferric logged an error and answered with a `500`. It now answers with a `400`, or a `408` if the body took too long, and access logs and error pages still see the request.
- **`Incremental` with parameters is recognized**: with `buffer_request` and `buffer_response`, Ferric looked only for `Incremental: ?1`, so it buffered a message with a value such as `?1;foo`.
- **The span of `buffer_request` has the size**: `ferric.buffer.size` was documented but never set.
- **A listener that does not start says why**: if a thread could not use a listener, the log had only `Failed to clone listener` or `Failed to convert listener to zincio`. It now has the error of the system, and says whether the listener is a TCP or a Unix socket.
- **HTTP/3 control stream on a full connection**: when a client left no room for the control stream, and Ferric had more to send on it by then, it sent the first part twice, and the client closed the connection. Data of HTTP/3 responses is also copied once less.
- **QUIC addresses that are not confirmed get less data**: until a client has shown that it can receive at its address, a server may send three times as many bytes there as came from it. Ferric counted whole datagrams in some places, and did not count the search for the packet size, so it could send more (RFC 9000 sections 8.1, 8.2 and 9.3).
- **Stray QUIC packets do not disturb a connection**: Ferric ended the handshake of a client when a Retry packet came in, and packets of the kinds Retry and Version Negotiation, which have no protection, counted as a sign of life. Those that do not belong to the handshake are now discarded (RFC 9000 sections 6.2 and 17.2.5).
- **Some QUIC packets no longer count for a connection**: clients of a backend took packets with early data, which only a client sends, and all connections took packets that were joined to one for another connection ID, or that start a connection in a datagram that is too small. They are now discarded (RFC 9000 sections 12.2 and 14.1, RFC 9001 section 5.6).
- **HTTP/3 gives a broken path time**: when all packets of a long period were lost, the server went on to send as much as before. It now starts again with four packets, as RFC 9002 requires, and sends more as the client acknowledges them.
- **Repeated QUIC connection IDs do not end a connection**: a client sends its new connection IDs again when an acknowledgment gets lost. If the server had replaced them in the meantime, it counted each repetition, and closed the connection after a few of them. It now counts every connection ID once (RFC 9000 section 19.15).
- **HTTP/3 uploads to backends don't jump after a pause**: when a connection to a backend had nothing to send for a while, its congestion window grew afterwards as if it had been busy all the time. The window now grows as in RFC 9438, which leaves pauses out and limits the growth for each round trip.
- **HTTP/3 fills the congestion window**: the last packet of a full window waited for an acknowledgment, although it fitted (RFC 9002 section 7).
- **HTTP/3 connections recover faster from an outage**: after a long period in which all packets were lost, Cubic aimed for half of the earlier rate instead of 70 % of it, as RFC 9438 section 4.8 says.
- **HTTP/3 connections grow to the rate that RFC 9438 describes**: Cubic lost a part of each increase of its congestion window by rounding, and followed the window of Reno only roughly on short links.
- **A repeated reset of a QUIC stream does not end the connection**: when an acknowledgment got lost, the peer sent its reset of a stream again. If other streams had used the receive window in the meantime, the server counted the data of the stream a second time and closed the connection.
- **A reset HTTP/3 stream returns its window once**: when a client reset a stream whose data was not read, and the server then stopped the stream, the unread bytes were added to the receive window of the connection twice.
- **Repeated QUIC transport parameters are refused**: two of the parameters could be sent twice without an error (RFC 9000 section 7.4).
- **HTTP/3 accepts every encoding of a number in the transport parameters**: a client that wrote a number with more bytes than necessary could not connect, although RFC 9000 section 16 allows it.
- **An empty write on an HTTP/3 stream sends no packet**: it was sent as a frame without data.
- **HTTP/3 clients learn at once that a busy connection closes**: when the server closed a connection whose congestion window was full, the message about it was never sent, and the client waited for its idle timeout.
- **HTTP/3 connections with a second ClientHello work**: when the server asked a client for another key exchange, it continued before the protocol of the connection was known.
- **A QUIC connection that its first packet closes is freed soon**: the server kept it until the idle timeout, although the client had already closed it.
- **HTTP/3 reports why a connection was closed**: when the peer had closed a connection and then answered a late packet with a reset, the log could name the reset instead of the reason that the peer gave.
- **First HTTP/3 requests do not wait for a retransmission**: when the first request of a connection overtook the end of the handshake on the network, the server dropped it, and the client had to send it again after a timeout. It is now kept until the handshake is complete.
- **HTTP/3 connections to backends start faster on networks that reorder packets**: a handshake packet that arrived before its keys was dropped, and the backend had to send it again after a timeout.
- **HTTP/3 connections tell the peer that more streams are needed**: a sender that wants to open more streams than its peer allows now says so (STREAMS_BLOCKED, RFC 9000 section 4.6).
- **Large HTTP/3 downloads need less CPU time**: for each packet, the server walked over all data of the stream that was not acknowledged yet.
- **HTTP/3 connections with a small congestion window reach their rate**: the pacing of packets lost a part of the time that had passed each time a packet arrived.
- **Contradictory frames after the reset of a QUIC stream are refused**: a peer could reset a stream again with another error code, or send data beyond the length that its reset gave. Ferric ignored such frames. It now closes the connection with an error, as RFC 9000 describes (sections 4.5 and 13.3).
- **HTTP/3 measures the speed of the network correctly**: BBR, the default congestion control, took a fraction of the rate when the client acknowledged several packets at once, and its estimate never fell when the network became slower.
- **HTTP/3 keeps the queues of routers short**: BBR calculated a sending rate that the server did not use. It sent faster, and packets waited or got lost in front of the slowest link.
- **HTTP/3 connections notice a longer path and share a link more evenly**: BBR kept the lowest round-trip time of the whole connection. It now measures it again after 10 seconds, with nearly empty queues, and no longer does so at the start of a connection or after a pause.
- **HTTP/3 limits what is in flight at the start of a connection**: the congestion window of BBR grew without its limit until the speed of the network was known.
- **HTTP/3 stops probing for more speed in time**: when a client acknowledged many packets at once, BBR could go on sending faster than the network, because it looked at what was left in flight.
- **HTTP/3 keeps its rate when a wake-up comes late**: the pacer only ever stored one short burst, so a wake-up that the system fired late lost the time it was late by. While acknowledgments arrived steadily this stayed hidden, but when they arrived in groups, as with Wi-Fi or a peer that batches them, the server's rate fell to a fraction. The pacer now carries a late wake-up's time, up to a short bound that a long pause cannot exceed, and holds its rate.
- **HTTP/3 does not overrate the network after a failed address change**: when a client began to move to a new address and the move was never confirmed, the connection returned to the old address, but a late acknowledgment of a packet sent while probing the new one still reached BBR. Measured against the old path's counter, it looked like a large delivery over a short time and inflated the rate estimate and the sending rate. Such an acknowledgment is now left out of the estimate, while a genuine address rebind still measures as before.

#### HTTP basic authentication

- **No map lock held while checking a password**: `basic_auth` kept a lock on its shared brute-force engine map while it verified the password. A slow password hash could then block another request on the same thread that needed the same part of the map.
- **`basic_auth` without a block no longer leaves the host open**: `basic_auth` or `basic_auth true` with no block passed validation, and requests were let through without authentication. It is now a configuration error that names the directive. If no user can be used at run time, every request is rejected instead of allowed.
- **The inner `basic_auth` block wins**: when a host and a `location`, or the global configuration and a host, both set `basic_auth`, the outer block overrode the `realm`, the brute-force settings and the password of a user with the same name. An outer `brute_force_protection false` turned off the protection that a `location` had set. The innermost block now takes precedence. Check the passwords of users defined in more than one scope.
- **Password checks are limited by default**: without `basic_auth_concurrency` there was no limit on concurrent password checks, although the documented default is 128, so a flood of logins could use up CPU and memory. The default now applies. A very large value no longer crashes the server at startup.
- **Brute-force durations are checked, and a client can be locked out again**: a very large `lockout_duration` crashed the server at the first lockout, and an unreadable, zero or negative `lockout_duration` or `window` was silently replaced by the default. Both must now be from 1 second to 100 years, otherwise the configuration is rejected. When `window` is longer than `lockout_duration`, failures after an expired lockout could fail to start a new one; they now count from zero and lock the client again.
- **Parallel guesses no longer get past the lockout**: Ferron checked the lockout only when a request arrived, so a client could send many passwords at once and have all of them tested, however low `max_attempts` was. The lockout is now checked again before and after each password check, and every request of a locked client gets the same `429`.
- **The queue for password checks is limited**: requests over `basic_auth_concurrency` waited without a limit, so a flood of logins kept every request in memory and made each user wait for all requests before theirs. At most 1024 requests now wait. Ferron answers more with `503 Service Unavailable` and `Retry-After`, and reports them as `overloaded`.
- **A `window` longer than the uptime no longer turns off the lockout**: on platforms whose clock starts at boot, such as Windows, every failed attempt was discarded as long as `window` was longer than the uptime of the machine, so no client was locked out. The attempts now count.
- **A lost password check is no longer a wrong password**: when the check itself failed, for example because its worker thread was gone, the user got a 401, and it counted for the lockout and for `brute_force_threshold`. Ferron now answers with a 500, logs an error, records the result `error` and counts nothing.
- **`handle_error` does not count a login twice**: with a `handle_error` block for `401`, Ferron handles the request again and checked the password again, so one wrong password counted as two failed logins, and a client was locked out after half of `max_attempts`. It now counts once, also if the block has a `basic_auth` with another password, which Ferron still checks.
- **A `realm` can contain quotes and backslashes**: with a realm such as `Bob "Admin" area`, the `WWW-Authenticate` header was malformed, and a browser could show the wrong name or no login prompt. Ferric now escapes these characters.
- **A password hash that can never match is an error in the configuration**: Ferric only looked at the first characters, so a truncated hash, or a plain password from an environment variable, passed validation, and then every login failed. The same goes for scrypt hashes that need more than 32 MiB of memory.
- **`realm` can have variables**: Ferric sent the default realm `Restricted Access` instead.
- **Extra values are errors**: Ferric ignored everything after the first value of a user, `realm`, `max_attempts`, `lockout_duration` and `window`.
- **Unreadable credentials count as `failure`**: an `Authorization` header with bytes outside of ASCII was logged as `skip`, which means that the client sent none.

#### Observability

- **`max_distinct` with no value no longer crashes validation**: in a Prometheus or StatsD `baggage` key, `max_distinct` without an argument made `ferron validate` and startup panic with an index out of bounds error. It now reports "expected exactly 1 argument".
- **OTLP traces batch size error**: an `export_batch_size` below 1 in the `traces` block was reported as an error in the OTLP logs settings. The message now names traces.
- **Prometheus histogram buckets without native histograms**: when `endpoint_native_histograms` was off, every histogram used the default bucket boundaries instead of the ones its metric defines, so `http_server_request_duration_seconds` lacked its 0.075, 0.75 and 7.5 buckets. The metric's own boundaries are now used in both modes.
- **A Prometheus token from a variable is enforced**: with `endpoint_auth_token "{{env.METRICS_TOKEN}}"`, Ferron ignored the token and served metrics to everyone. The variable is now resolved. A token that is missing, blank or names an unset variable is a configuration error.
- **Request data can no longer move a log file**: in a path such as `/var/log/ferron/{{accesslog.header_host}}/access.log`, a value with `../` or `/` made Ferron create and append to files outside the configured directory, and each new value kept another file open. Each value now stays inside one part of the path, and at most 128 log files stay open. `{{accesslog.path}}` therefore no longer creates nested directories.
- **Prometheus blocks on one listener must share the token**: when two blocks had the same `endpoint_listen` but only one had an `endpoint_auth_token`, or the tokens differed, the block that was used first decided for both, so the metrics could be served without a token. This is now a configuration error.
- **Invalid timestamp formats no longer crash the server**: an invalid strftime format in `timestamp_format` or in `%{format}t` of `access_pattern` passed validation and stopped the server when it logged the first request. It is now a configuration error.
- **OTLP blocks keep their own credentials**: two `otlp` blocks that differed only in the top-level `authorization` or in `baggage` shared one connection, so the telemetry of one block was sent with the credentials of the other. Each block now uses its own settings.
- **Clients cannot add fields to DogStatsD datagrams**: a `|` in a tag value, such as a promoted `baggage` value from a request, was sent unchanged and could start a new datagram field. It is now replaced with `?`, like the other reserved characters.
- **Long values no longer keep requests out of the log**: with several variables in one file name, such as `{{accesslog.header_host}}-{{accesslog.path}}.log`, a client could send values that made the name too long for the file system, and Ferron dropped the log line. Ferron now cuts each file or directory name after 240 bytes.
- **The reload log no longer names the wrong configuration**: when a new configuration was in use but one of its ports could not be opened, Ferron also logged "continuing to run with the previous configuration". The message is now `The reload reported an error: {error}`. If you alert on the old text (`Can't reload the server`), change the alert.
- **`max_distinct` has its documented default**: a baggage `key` without `max_distinct` had no limit on distinct values for StatsD, Prometheus and OTLP metrics, although the documentation says 100, so a client could create any number of time series with its `baggage` header. The limit of 100 now applies, and `max_distinct false` turns it off. A negative number, which also meant no limit, is a configuration error.
- **Process, OCSP and upstream pool metrics follow a reload**: work that goes on after a reload, such as the process, admin and reload metrics, OCSP stapling and the OTLP exporter, kept sending its events to the `observability` blocks of the first configuration. After a change of the address, token or log file, these events were missing from the new destination, and the old one could stay in use until a restart. They now go to the configuration in use.
- **A reload ends the export to an old OTLP endpoint**: after a reload that changed or removed an `otlp` block, Ferron went on sending all metrics collected so far to the old endpoint every `read_interval`, with the old `authorization`, until a restart. It now sends what it has collected up to the reload once more and then stops using the old endpoint and credentials. Blocks that did not change keep their connection and counters.
- **OTLP metadata belongs to the right host**: hosts with the same OTLP settings share an exporter, and it added the `control_plane` metadata of the host whose event came first to the traces and access logs of all of them. Each event now has the metadata of its own host.
- **A baggage key such as `user-tier` no longer breaks the Prometheus endpoint**: Ferric used the names of `baggage` keys and of control plane metadata as label names and replaced only `.`. With any other special character, or with the same label twice, Prometheus refused all metrics of the endpoint. Special characters now become `_`, a name that starts with a digit or `_` gets the prefix `exported_`, and of several equal names only the first is used.
- **An OTLP/gRPC response that is too large causes no repeated export**: when a collector answered with more than 4 MiB, Ferric sent the same batch up to three times, so the collector could store it three times. It now sends the batch once, as with OTLP over HTTP.
- **OTLP/gRPC waits as long as an overloaded collector asks**: when a collector answered `UNAVAILABLE` with a retry delay, Ferric ignored the delay and tried again after about one second. It now waits for the delay, as it did for `RESOURCE_EXHAUSTED`.
- **OTLP over HTTP repeats an export after a 408**: when a collector answered `408 Request Timeout`, Ferric dropped the batch. It now tries again, as after a 429, 502, 503 or 504.
- **OTLP over HTTP accepts a date in `Retry-After`**: when an overloaded collector answered with `Retry-After` as a date, Ferric tried again after about one second. It now waits until that time, as it did for a number of seconds. The documentation now describes [when Ferric repeats an export](/docs/configuration/observability/otlp#failed-exports).
- **OTLP over HTTP has a size limit for requests**: Ferric now drops a batch of more than 64 MiB before compression instead of sending it, as OTLP over gRPC already did. If you see dropped logs or spans, lower `export_batch_size`.
- **Invalid `traceparent` headers are ignored**: with `trace { trust_request }`, Ferric continued traces whose `traceparent` has the version `ff`, IDs of only zeros or uppercase letters, and so put unrelated requests into one trace. It now starts a new trace. A `traceparent` of a later version with more fields was refused, and is now read.
- **`tracestate` and `baggage` on several lines are kept**: with `trace { trust_request }`, only the first line of these headers was passed on to backends and spans. All lines are now joined into one.
- **Trusted traces stay sampled without an exporter**: with `trace { trust_request }` and no trace exporter, Ferric passed the parent ID of the caller on to backends, but always marked the trace as not sampled. Backends then recorded nothing of it. The flag now stays as it was.
- **File descriptors that cannot be counted are not 0**: if Ferric could not read the number of its open file descriptors, `process.unix.file_descriptor.count` fell to 0 until the next reading. Ferric now leaves the metric as it is.
- **No CPU peak at the start**: the first `process.cpu.utilization` divided the CPU time since the start of the process by one second, so it could be far above 1. The metric now starts with the second reading.
- **CPU utilization shows when a quota is used up**: `process.cpu.utilization` rounded a cgroup quota up to whole CPUs, so with a quota of 1.5 CPUs it was at most 0.75. The quota is now rounded down, but not below one CPU, and the value can reach 1.5.
- **The end of configuration drift is logged**: Ferric logged `Configuration drift detected`, but after the reload that resolved it, the message `Configuration drift resolved` never came. A check that ran during a reload could also report drift for the new configuration.
- **Variables in `control_plane` metadata work**: a value with a variable, such as `pod "{{env.POD_NAME}}"`, passed validation and was then left out, also in the `attributes` of span links. Environment variables now work everywhere, and request variables in access logs and OTLP traces.
- **OTLP traces have the `control_plane` metadata of the `location`**: the `ferric.request` span had the metadata of the host or the global block, although the most specific block counts.
- **`attribute_based` trace sampling keeps whole traces**: the rules were also applied to the inner spans of a request, which do not have the attributes of the request, so with `default_action drop` a sampled trace had only its `ferric.request` span. The inner spans now follow the decision for the request.
- **Sampling rules work for `server.port`, and unusable rules are errors**: `rule exact server.port "8443"` never matched, because the attribute is a number. A rule with an argument that is not a plain string, such as `rule exact url.path 5`, was ignored and now fails configuration validation.
- **`log`, `error_log` and `console_log` refuse a `provider`**: `log a.log { provider console }` wrote to the console instead of the file, while `error_log` ignored a `provider` in its block. Both, and a second path in the block, are now configuration errors. Use an `observability` block to choose the provider.
- **Baggage values that are not UTF-8 are kept**: a promoted W3C Baggage value with such bytes was left out. The bytes now become the replacement character (U+FFFD), as the specification asks.
- **Each backend warns about dropped events**: `Observability event dropped` was logged once in the life of the process, so a second backend that lost events, or one that lost them after a reload, was not in the log. Each backend now logs its first lost event after every start and reload.
- **OTLP settings that cannot work are configuration errors**: a misspelled `protocol`, an endpoint that is not an `http` or `https` URL, an `authorization` with control characters, and an `export_interval` or `read_interval` of zero passed validation, and the signal was then not exported.
- **Repeated `baggage` and `signals` directives of `provider otlp` are errors**: all but the last one were ignored.
- **OTLP attributes are no longer sent twice**: a promoted baggage key with the name of an attribute that Ferric sets, such as `http.route`, was added next to it. Ferric now keeps its own value.
- **OTLP trace flags follow the sampling decision**: a span link to a span that was not sampled was exported as sampled, and log records without a recorded decision were not marked as sampled although their span was.
- **OTLP gauges have exemplars**: they were sampled like those of other metrics, but not exported.
- **Messages of an OTLP receiver are logged**: when a receiver rejected a part of the data or accepted it with a warning, Ferric dropped its message. The first one for each signal is now in the log.
- **`no_verification` accepts ML-DSA certificates**: in an `otlp` or `auth_to` block, the TLS handshake failed when the server had a certificate with an ML-DSA key.
- **The log says why an OTLP export failed**: Ferric wrote one general warning until a restart. It now logs each reason, such as a refused connection or the answer of the collector, at most once a minute. For an export that ended after 30 seconds, it names the last failed attempt. An exporter that cannot be set up is in the log of Ferric too, no longer only in the `observability` backends, which could be the one that failed.
- **A shutdown exports the last OTLP data**: Ferric stopped without the logs, traces and metrics that waited for the next export. It now waits up to 3 seconds for them, also for those of an `otlp` block that a reload has just removed.
- **A shutdown sends the last StatsD metrics**: Ferric stopped without the counters and timers that waited to be sent. It now sends them first, and waits up to 3 seconds for that.
- **An untrusted OTLP certificate is not retried**: the export was tried three times, as for a receiver that cannot be reached.
- **Malformed gRPC retry delays are ignored**: a `RetryInfo` with a delay such as `-5s 1ns` led to a retry without a wait. Ferric now uses its own delay.
- **Prometheus settings that were ignored**: `endpoint_native_histograms` without a value now turns native histograms on, and a second `baggage` block is a configuration error.
- **Prometheus counters keep their exemplar**: the next event without a trace, such as one of a request that was not sampled, removed the exemplar of a counter.
- **Prometheus metrics survive quick reloads**: after two reloads in quick succession, or a reload that was refused, the older or refused configuration could still delete the metrics of an endpoint, so its counters started again at zero.
- **A failed Prometheus scrape is logged**: the endpoint answered with the status 500 without a reason in the log.
- **Prometheus metrics keep fractions**: counters and gauges were cut to whole numbers, so `process.cpu.time` stayed at 0 and `process.cpu.utilization` was 0 or 1.
- **Prometheus time series do not depend on the first event**: if the first event of a metric had no labels, for example no promoted baggage, the labels of all later events were lost. The same labels in another order made a second time series.
- **Dropped events do not count for `max_distinct`**: with `provider prometheus`, the baggage of an event that was not recorded used up one of the distinct values.
- **Prometheus metrics survive a reload**: the metrics of an endpoint started again at zero with each reload, so gauges such as `http_server_active_requests` and `process_memory_usage_bytes` could be wrong or negative until a restart. They now go on while `endpoint_listen` stays the same. A new address has the right value of these gauges at once.
- **Metrics that go up and down no longer drift**: `http.server.active_requests`, `process.memory.usage` and the like were sent to the observability backends as changes. A change that was dropped under load, or that a reload sent elsewhere, left them wrong until a restart. The backends now read the present value.
- **Sampling threshold in `tracestate`**: traces that `trace_sampling` keeps by ratio now carry `ot=th:<threshold>`, which OpenTelemetry backends read to scale counts back up, instead of `ot=0.1`, which no backend understands. Ferric now decides by the last 56 bits of the trace ID, as the OpenTelemetry specification asks, so services with the same ratio keep the same traces.
- **Sampled flag of dropped traces**: with a ratio in `trace_sampling`, `traceparent` said that every trace was sampled, also the ones that Ferric dropped, so backends exported parts of traces without their start. The flag now follows the decision.
- **Traces of cancelled requests**: when a client left before the response, the spans `ferric.pipeline.execute`, `ferric.pipeline.execute_error` and `ferric.pipeline.file_resolve` never ended and were missing from the trace. They now end with an error.
- **Active TLS connections**: the gauge stayed one too high for each connection that ended with an internal error.
- **`control_plane` over Unix sockets**: its `metadata` and `span_links` were missing for requests over a Unix socket.
- **Global `observability` blocks**: Ferric ignored one without a provider, or with one that does not exist. This is now an error, as it is for a host.
- **`log` and `error_log` need a path**: without one, or with `true` instead of it, Ferric accepted them and wrote no log. Both are errors now.
- **JSON application logs have the message**: a line of `error_format json` had only the summary of an event, such as "Configuration reload error". The new field `message` has the details, as in the text format.
- **Mistakes in `access_pattern` are errors**: `%{Referer}` without the `i` was written as `%{Referer`, and a `%{` without its `}` and a `%` before anything but a name were copied. `ferric validate` now names the wrong part.
- **A shutdown writes the last log lines**: Ferric ended without writing the lines that it had buffered, and those of events that were still queued. It now waits up to 3 seconds for the `file` and `console` providers.
- **Lost log lines have a reason**: if a line could not be formatted or written, for example because the disk was full, nothing told so. Ferric reports the reason in its own log now, at most once a minute for each reason.
- **Log files grow no longer than their limit**: after a failed rotation, Ferric took the size of the file for zero, so the next try came after another `access_log_rotate_size` bytes. It now tries again after a minute.
- **Log files are written under steady load too**: the lines reached the file only when 128 KiB had come together, because events always came before the write that is due every 100 milliseconds.
- **Rotation settings without effect are errors**: `access_log_rotate_size 0` turned rotation off, `access_log_rotate_keep -1` kept every file, and a number of files to keep did nothing without a size. The same goes for `error_log`, and for a `file` provider with neither `access_log` nor `error_log`.
- **Ferric does not start without its console log**: if the thread for `console_log` could not be started, Ferric only warned and queued events that nobody wrote.
- **StatsD does not ask the DNS servers for each metric**: Ferric looked up the host again with every metric if the host name could not be resolved, or if the configuration had two StatsD servers. It now tries again after 10 seconds, and has a connection for each server. Each server also has its own `max_distinct` limit.
- **StatsD: a bare `datadog` is on**: it was read as `false`, so there were no tags, although the documentation shows this form.
- **StatsD: variables in `host` and `prefix` count**: Ferric ignored a value with a variable, and sent the metrics to `127.0.0.1` or without the prefix. A variable without a value is now a configuration error.
- **StatsD: servers with IPv6 addresses work**: Ferric sent from an IPv4 socket only, so every metric was dropped.
- **StatsD: failures have a reason and come again**: Ferric did not log why it found no address for the host, and it logged only the first failed datagram until it ended. It now reports each reason at most once a minute.
- **StatsD: tag names cannot break a datagram**: `|`, `,`, `:`, `#` and control characters in the names of control plane metadata and baggage attributes become `?`, as in values.
- **Mistakes in `baggage` are reported**: an unknown directive in the block was ignored, and so were a value and, for StatsD, all blocks but the last. A `baggage` without a block, and `signals` or `attribute` without a value, are errors now. This applies to StatsD, Prometheus and OTLP.
- **Two baggage keys with one `attribute` have their own limits**: OTLP and StatsD used `max_distinct` of the first key for both, and StatsD wrote the tag twice. The order of the configuration decides now which key counts.

#### CGI, FastCGI and SCGI

- **CGI scripts leave no zombie process when Ferron runs out of file descriptors**: if Ferron could open no more files while it waited for a script, the ended script stayed in the process table. Ferron now waits for it in another way.
- **Headers that share a variable with another header are dropped**: CGI variable names turn `-`, `_`, `.` and other characters into `_`, so a client that sent `Remote_User: admin` could add to or replace the `HTTP_REMOTE_USER` that an application takes from the trusted `Remote-User` header. Ferron now drops request headers whose name contains anything other than letters, digits and hyphens before it calls a CGI program or a FastCGI or SCGI backend. No directive turns this off. An application that reads such a header must use a name with hyphens; the variable name stays the same.
- **`SERVER_NAME` is set, and `SERVER_SOFTWARE` is `Ferron`**: `SERVER_SOFTWARE` held the name of the host block instead of `Ferron`, for example `*.example.com`, and `SERVER_NAME` was missing. `SERVER_NAME` is now the host that the client requested, without the port, or the local IP address when the request has no valid `Host` header.
- **A request header can't change a variable that `environment` sets**: with `environment HTTP_X_FOO "value"`, a client that sent `X-Foo: other` made the application see `value, other`. Ferron now drops a request header whose variable is set with `environment`. This also applies to `CONTENT_TYPE` and `CONTENT_LENGTH`.
- **CGI scripts stop when the client goes away**: a script that was slow or never ended kept running after its client had disconnected, so clients could pile up processes. Ferron now sends the script `SIGTERM`, and `SIGKILL` after 3 seconds. With HTTP/1.1, Ferron still notices a lost client only once the script has sent about 16 KB more, so a script that hangs without output runs until its `output_timeout` there. If a script has to finish its work without the client, let it complete the response first or start a process in its own session, for example with `setsid`.
- **CGI scripts that hang are stopped**: a script that sent nothing more kept running without end over HTTP/1.1, also after its client had disconnected. Ferron now stops a script that sends no output for as long as the `timeout` of the request, which is 5 minutes by default, with every HTTP version. With `timeout false`, there is no limit. The client gets a `504`, or a response that is visibly cut off if it had started. Data from the client counts as activity, so slow uploads can finish. Change the limit with `output_timeout` in the `cgi` block, or turn it off with `output_timeout false`, for example for scripts that keep a connection open and rarely send something.
- **`scgi` and `fcgi_pass` come after the access checks in every build**: in a custom build without the forward proxy module, `scgi` and `fcgi_pass` could answer before `basic_auth`, `auth_to`, `block` and `abort`. The default build was not affected.
- **Broken response headers are an error, not a page**: when a CGI program or a FastCGI or SCGI backend sent more than 16 KB before the end of its headers, or ended before that, Ferron sent the headers, `Set-Cookie` included, as the text of a page with status 200, and left a part of the output out. A program that sent nothing gave an empty page with status 200. The client now gets a `502` for FastCGI and SCGI, and a `500` for CGI. The headers can still take up to 16 KB, and output that arrives together with the headers no longer counts.
- **`Location` no longer replaces the status of the application**: an answer such as `Status: 201 Created` with a `Location` header reached the client as a `302` when `Status` came first, as PHP sends it. The status of a CGI program or a FastCGI or SCGI backend now stays. `Location` without `Status` is still a `302`.
- **Applications can't change the connection to the client**: a CGI program or a FastCGI or SCGI backend that sent a header such as `Transfer-Encoding: gzip`, or a status below 200, gave the client a response without a clear end. Ferron now drops `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Transfer-Encoding` and `Upgrade` from the response of an application, and refuses the response when the status is below 200, or when `Content-Length` is not a number or has different values.
- **`PATH_TRANSLATED` is a path in the document root**: for `/a.php/b/c`, applications got the path of the script and then the path info, such as `/srv/a.php/b/c`. It is now `/srv/b/c`, as RFC 3875 section 4.1.6 defines it.
- **A program never gets the end of an upload that breaks off**: when an upload ended early, a CGI program got the normal end of its standard input shortly before Ferron stopped it, so it could store or process a part of a file as the whole. Ferron now closes the standard input only after the program has ended. On Unix, this includes the processes that the program has started, and Ferron stops programs with an unfinished upload before it ends itself. If Ferron crashes or gets `SIGKILL`, and for child processes on Windows, a program still has to compare the length of its input with `CONTENT_LENGTH`.
- **The processes that a CGI script starts are stopped with it**: when the client went away or the script hung, Ferron stopped only the script, and processes that it had started went on. Each script now has its own process group on Unix, and Ferron sends its signals to the group. If a script starts work in the background that has to go on without the client, start that work with `setsid`. Scripts also no longer get the `Ctrl+C` of a terminal that Ferron runs in.
- **Uploads without a length work**: for a request body without `Content-Length`, such as a chunked upload, SCGI applications got `CONTENT_LENGTH` 0, and CGI and FastCGI applications got none. Many of them, PHP included, then see no body or an incomplete one. Ferron now reads such a body into memory and sets the real `CONTENT_LENGTH`. A body of more than 1 MiB gets `411 Length Required`. Change the limit with the new `request_buffer` in the `cgi`, `fcgi`, `fcgi_php` or `scgi` block.
- **Much error output before the headers no longer stops a CGI script**: a script that wrote more than 64 KiB to stderr before its headers waited for Ferron, and the client got a `504`. Ferron now reads stderr from the start, and logs it also when the script sends no headers in time or the client disconnects.
- **Error output of any size and encoding is logged**: Ferron kept everything that a CGI script or FastCGI application wrote to stderr in memory until its end, and logged nothing if a part of it was not valid UTF-8. It now logs the first 64 KiB and replaces invalid characters.
- **Error output before the response no longer stops an application**: a FastCGI application that wrote more than 8 messages to stderr before its headers waited for Ferron without end, and so did the client. Ferron now reads stderr from the start, and also logs it when the application sends no response.
- **Applications get no headers for the connection of the client**: a CGI program or a FastCGI or SCGI backend got `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer` and `Upgrade` from the client as variables such as `HTTP_CONNECTION`. These headers are for Ferric only, and it now removes them. The `auth_to` backend no longer gets `Keep-Alive` and `Proxy-Connection` either.
- **`SCRIPT_NAME` and `PATH_INFO` are always set**: SCGI applications, and FastCGI applications with `pass true`, got neither of them, so an application that finds its routes with `PATH_INFO`, such as one behind a Python WSGI server, could not answer. `SCRIPT_NAME` is now empty, and `PATH_INFO` is the decoded path of the request. If you have set these variables with `environment`, your values stay.
- **A malformed `Status` is an error, not a success**: when a CGI program or a FastCGI or SCGI backend sent a `Status` without a number, such as `Status: Not Found`, Ferric ignored it, and the client got a `200`, or a `302` with `Location`. The response is now refused as an invalid one, because the program can have meant a failure. A `Status` starts with a number of three digits (RFC 3875 section 6.3.3); any text can follow it, also in another encoding than UTF-8, which made Ferric ignore the whole `Status` before.
- **Invalid responses of FastCGI and SCGI backends are a `502`**: when a backend sent headers that are not valid, incomplete or too long, the client got a `500`, as if Ferric had failed. It now gets `502 Bad Gateway`, and the metrics `ferric.fcgi.failures` and `ferric.scgi.failures` count it with the `error.type` `invalid_response`. For a CGI program, which runs on the server itself, it is still a `500`.
- **The log names an upload that breaks off before a CGI program**: when an upload ended early, the log said `invalid response of the application: it ended before the end of its head`, although Ferric had stopped the program itself. It now says `the upload broke off` and why, as for FastCGI and SCGI, and the client gets a `400` instead of a `500`. If the program had started to answer, the response is now cut off visibly instead of ending as if it was complete.
- **Paths that are not UTF-8 reach the application unchanged**: if `root` is a relative path or contains `..`, and a directory in the real path has a name that is not UTF-8, Ferric replaced a part of that name in `SCRIPT_FILENAME`, `SCRIPT_NAME`, `DOCUMENT_ROOT` and `PATH_TRANSLATED`, so CGI and FastCGI applications did not find the script. They now get the exact bytes on Unix.
- **`REMOTE_HOST` is set**: applications got only `REMOTE_ADDR` and `REMOTE_PORT`. `REMOTE_HOST` now has the address of the client as well, because Ferric doesn't look up its name.
- **A CGI program is stopped also if Windows does not tell whether it runs**: when the check for the end of a program failed, Ferric took the program for ended and did not stop it, so it could go on after its client had disconnected or its time had run out. Ferric now stops it, and logs the error.
- **Headers with other bytes than UTF-8 reach the application unchanged**: Ferric replaced such bytes in a request header, for example the `é` of an old Latin-1 client, with the replacement character `U+FFFD`. On Unix, CGI, FastCGI and SCGI applications now get the bytes that the client sent.
- **`environment` does what it says or is an error**: an `environment` with a variable in its name was ignored, and one for `QUERY_STRING`, `REQUEST_METHOD` or `SERVER_PROTOCOL` had no effect; these three can now be set. If two names differed only in their case, a random one of the values counted; now the last one does. Names that no program can read, such as an empty one, are a configuration error.
- **Breaking: `environment` can't change what applications rely on for their security**: `CONTENT_LENGTH`, `GATEWAY_INTERFACE`, `HTTP_PROXY`, `REMOTE_ADDR`, `REMOTE_HOST`, `REMOTE_PORT` and `SCGI` are now a configuration error. To give applications the address of the client behind a proxy, use `client_ip_from_header`.
- **Symbolic links in the path of a script stay**: if `root` was a relative path or contained `..`, CGI and FastCGI applications got the target of a symbolic link in `SCRIPT_FILENAME` and `DOCUMENT_ROOT`. They now get the path as it is configured, made absolute, as with any other `root`.
- **The exit status of a CGI script no longer decides about its response by chance**: a script with a complete response and a non-zero exit status gave a `500` if it had exited before Ferric looked, and its response otherwise. The client now always gets the response, and Ferric logs and counts each such exit, also a late one.
- **CGI interpreters are found in any case**: a script such as `index.PHP` with `extension ".php"` gave a `500`, because only the extension itself was compared without its case.
- **`cgi-bin` matches in any case, as documented**: with `/CGI-BIN/` in the URL, a script was not run on systems that ignore the case of file names, such as Windows and macOS, and Ferric sent the file instead.
- **CGI programs run directly on Windows**: Ferric looked for the wrong signature, so a Windows program without the extension `.exe` did not run.
- **A `cgi` that can't work as written is a configuration error**: this includes a second `cgi` in the same block, whose settings replaced those of the first one, and an `extension` or `interpreter` without a dot at the start, which matched nothing.
- **CGI scripts run also with a name that is not UTF-8**: Ferric changed such a path in the command line, so the script was not found.

#### FastCGI

- **FastCGI log target and URL error**: the "FastCGI service unavailable" log used the `ferron-http-scgi` target, so filters on `ferron-http-fcgi` missed it; it now uses `ferron-http-fcgi`. A TCP backend URL without a host reported that the port was missing; it now says the host is missing.
- **`fcgi_concurrent_conns` takes effect**: the limit was read but never used, so Ferron always allowed 16384 connections in use at a time, whatever the directive said, `false` included. The configured limit now applies, also after a reload. A changed `limit` in `fcgi` takes effect at a reload too; it needed a restart before. If you set a low value, requests can now wait for a connection where they did not before.
- **Slow clients get the whole response**: when a client read a response more slowly than the application sent it, Ferron dropped the part that it could not pass on, without an error. In a test, 56 MB of 60 MB were missing. Ferron now reads from the application only as fast as the client takes the response.
- **An upload no longer fills the memory**: Ferron read an upload as fast as the client sent it and kept everything that the application had not read yet, so a 400 MB upload could take more than 500 MB. The client now has to wait for the application.
- **An application that dies ends the request**: when the application closed the connection before the end of its response, for example because a PHP-FPM worker crashed or ran into its time limit, the client waited until its own time limit. It now gets a `502`, or a response that is visibly cut off if it had started. The client also gets a `502`, not an empty page, when the application refuses a request as overloaded.
- **An upload that breaks off no longer looks complete**: when an upload ended early, the application got the normal end of the request body, so it could store or process a part of a file as the whole. Ferron now closes the connection without that end, and sends `FCGI_ABORT_REQUEST` first if the client disconnected or canceled the request. At the `timeout` of the request, or when Ferron itself ends, only the connection closes.
- **A connection with an unfinished request is not used again**: with `keepalive`, when a client disconnected before the end of a response, the connection went back into the pool while the application still worked on that request. The next request on it waited for the old one or failed. Ferron now closes such a connection, which also tells the application that nobody waits for its response any more, and uses a connection again only once the application has ended the last request.
- **A closed idle connection no longer fails a request**: with `keepalive`, an application may close an idle connection at any time, for example when a PHP-FPM worker has reached `pm.max_requests`. A request that arrived at that moment got a `500`. Ferron now sends it once more on a new connection if the application can't have seen it, or if its method is idempotent (such as `GET`, `PUT` or `DELETE`) and neither a part of its body was sent nor a part of a response received. A `POST` or `PATCH` request that was already sent gets a `502`, because the application may have processed it.
- **Output between two requests is not the start of the next response**: when an application with `keepalive` sent a part of a record after the end of a request, Ferron kept it and read the next response together with it. Ferron now closes a connection as soon as the application sends anything on it without a request. Output for the previous request that arrives during the next one is now ignored, because the requests on a connection have the IDs 1 and 2 in turn. If you use your own FastCGI application with `keepalive`, it must answer with the ID of the request, not always with 1; PHP-FPM and libfcgi do. An answer with another ID is a `502` with a clear message in the log.
- **`fcgi false` and `fcgi_php false` turn FastCGI off**: in a `location`, they had no effect if the host had the directive, so the backend still got the requests, for example for PHP files among uploads. `false` now turns off the directives of all outer blocks. An `fcgi` or `fcgi_php` with a backend in an inner block replaces the outer ones, which also got requests before.
- **An `fcgi` or `fcgi_php` that can't work is a configuration error**: without a backend, the directive was ignored, and with a URL that isn't valid, every request got a `500`. Ferric now checks both when it loads the configuration. It also refuses an `fcgi` that gets no requests because of another one in the same block, `pass false` without `extension`, `extension` without `pass false`, and extensions without a dot at the start.
- **`fcgi_php { ... }` works as documented**: the block without an argument was refused, and unknown or invalid directives in an `fcgi_php` block were ignored. The URLs of `fcgi` and `fcgi_php` can now have variables, too.
- **Every failure of a backend has a status that fits**: a backend that closes the connection without a response, or refuses it for another reason than being unreachable, is now a `502` instead of a `500`, a connection that takes too long a `504`, and an upload that breaks off a `400`. The metric `ferric.fcgi.failures` counts all of them.
- **Each `limit` counts**: if two directives had the same backend URL, the `limit` that was used first applied to both, also if one of them had none.
- **Several `fcgi` blocks each add their index file**: with one block for `.php` and one for `.cgi` and no `index` directive, only the index file of the first one was tried. Now `index.php` and `index.cgi` both come before the usual index files.
- **`cgi` and `fcgi` together each add their index file**: with `cgi` for `.cgi` and `fcgi_php` for `.php` in one scope and no `index` directive, only the module that ran first added its index file.
- **No zombie processes without a free thread**: when a program had ended before Ferric first waited for one, and the system also refused a new thread, ended programs stayed in the process table until Ferric started or waited for another one.
- **Tasks get their I/O while the main task is busy**: in the runtime (`zincio`), a main task that always had something to do kept the other tasks of its thread from noticing new data or the end of a process.

#### SCGI

- **Unreachable SCGI backend stops the request**: when a TCP SCGI backend could not be reached, the request continued to later stages, so a `proxy` in the same host could replace the 503 response. The request now stops with the 503, as it already did for Unix socket backends.
- **An upload that breaks off no longer looks complete**: when an upload ended early, the application got the normal end of the connection, so it could store or process a part of a file as the whole. Ferron now resets the TCP connection when the client disconnects or cancels the request, when the upload stalls or reaches the `timeout`, and when Ferron itself ends during the upload. With a Unix socket, which has no reset, the application has to compare the length of the body with `CONTENT_LENGTH`.
- **A NUL character cannot change other variables**: SCGI separates variables with NUL characters, but Ferron sent a value that contains one, for example from `environment`, as it was. Its rest became the name of another variable. Ferron now refuses such a request with a `500`.
- **A `scgi` that can't work is a configuration error**: without a backend, `scgi` was ignored, and with a URL that isn't valid, every request got a `500`. Ferric now checks both when it loads the configuration. It also refuses a second `scgi` in the same block, because the settings of the first one, such as `environment`, were lost, and a URL that is there twice.
- **Every failure of a backend has a status that fits**: only an unreachable backend and an invalid response had one. A backend that closes the connection without a response, or refuses it for another reason, is now a `502` instead of a `500`, a connection that takes too long a `504`, and an upload that breaks off a `400`. The metric `ferric.scgi.failures` counts all of them.
- **The URL of `scgi` can have variables**: `scgi "tcp://{{env.APP_HOST}}:4000"` was refused, although the URL in `backend` could have them. The path of a Unix socket can now have spaces, and the metrics and logs have the URL as it is in the configuration.

#### OCSP stapling

- **OCSP log messages name the certificate**: nearly all certificates were named by a hash of their key, although they have a common name.
- **Contradictory OCSP responses are refused**: a response whose `nextUpdate` was before its `thisUpdate` could be stapled if both were less than a minute ahead.
- **HTTPS setup failure is an error**: when the OCSP client could not set up HTTPS, Ferron logged it at INFO without the cause and stapling stopped. It is now logged at ERROR with the cause and says that OCSP stapling is disabled.
- **`ocsp { enabled false }` turns stapling off**: Ferron accepted it but kept stapling on. It now has the same effect as `ocsp false`. An unknown directive in an `ocsp` block gives a warning, and a value of `enabled` other than `true` or `false` is an error.
- **Responses without an expiry time are not stapled**: Ferric stapled an OCSP response that has no `nextUpdate`, however old it was. It now refuses such a response with "OCSP response has no nextUpdate" in the log (RFC 9919 section 5).
- **The response has to be for the certificate**: Ferric stapled a signed response that names no certificate at all, and refused one that has an entry for another certificate next to the right one. It now uses the entry for its certificate, ignores the others, and refuses a response without such an entry (RFC 6960 section 3.2).
- **Expired responses are not stapled**: when an OCSP responder was unreachable for a long time, Ferric went on stapling its last response after that had expired, and clients that check it refused the connection. Ferric now staples a response only up to its `nextUpdate`, and `ferric.ocsp.certificates_with_stapling` counts only such responses. The time after "valid until" in the log and `ferric.ocsp.next_update` are now the expiry time of the response, not the time of the next refresh.
- **The certificate of the OCSP signer has to be valid**: when a CA lets another certificate sign its OCSP responses, Ferric did not look at the validity period of that certificate. It now refuses a response whose signer certificate is expired or not yet valid (RFC 6960 section 3.2).
- **OCSP responses are fetched as soon as a certificate is loaded**: only the `manual` provider did this. With `acme`, `http` and `local`, the first handshake after a start or a renewal started the fetch and got no OCSP response. Now every provider fetches the response when it loads or obtains a certificate. The server start does not wait for it.
- **A warning for Must-Staple certificates without stapling**: clients can refuse a certificate with the OCSP Must-Staple extension (RFC 7633) when `ocsp false` is set. Ferric now logs a warning when it loads such a certificate.
- **A slow OCSP responder no longer stops all refreshes**: Ferric fetched one OCSP response after the other and waited without a limit, so a responder that did not answer kept every certificate from getting a new response. A fetch now ends after 15 seconds or when the response is longer than 64 KiB, and responders no longer wait for each other. Ferric repeats a failed fetch after a few minutes, as before.
- **Expired certificates are forgotten**: Ferric went on to fetch OCSP responses for every certificate that it had ever used, until a restart. It now stops when a certificate expires, and frees the memory.
- **OCSP responses signed with RSASSA-PSS.** Ferric read the parameters of the signature from the key of the CA instead of from the signature (RFC 4055), so it refused such responses from a CA with an ordinary RSA key. An RSASSA-PSS key now also limits which signatures count.
- **Responder certificates with another DER form.** Ferric checked the signature of a delegated OCSP responder certificate over a new encoding of it, which could differ from the bytes that the CA signed. It uses the received bytes now.
- **`OCSP fetch failed` names every signer that was tried.** The message gives the reason for the CA and for each responder certificate in the response, not only the last one.
- **No more OCSP requests for replaced certificates.** Ferric kept refreshing the response of a certificate that a renewal or a reload had replaced until it expired, and counted it in `ferric.ocsp.cached_certificates`. It stops about a minute after the last use now.

#### Automatic TLS

- **Accounts at stricter ACME servers**: the public key in account requests had the optional members `alg` and `use`. Some servers refuse them, so Ferric could not create an account there. It now sends only the required members.
- **A certificate that cannot be saved is not ordered again**: if Ferric could not write the files of `save`, it reported that the order had failed and ordered another certificate from the `fallback` providers, although the new one was in use. It now logs `ACME certificate not saved`.
- **A `post_obtain_command` that fails or hangs is reported**: Ferric ignored the exit status of the command, and a command that did not end blocked the renewal of its certificate. Ferric now logs an exit status other than `0`, and stops the command after 5 minutes.
- **A certificate that Ferric cannot parse is renewed**: Ferric reported the parse error in every cycle and never ordered a new certificate for the host.
- **The log says why an ACME provider failed before a `fallback`**: when the fallback issued the certificate, nothing in the log named the error of the first provider for many kinds of failures. Ferric now logs `ACME provider failed` with the error.
- **Correct names for two ACME errors in the log**: an order that failed before its finalization was logged as `ACME order finalization failed` and is now `ACME order readiness failed`. `ACME CSR generatation failed` is now `ACME CSR generation failed`.
- **Sessions kept in memory can be resumed**: if Ferric could not create a key for session tickets, no client could resume its session with a certificate from ACME, because every handshake began with an empty session store. Ferric now also builds the TLS configuration only once, and not for every handshake.
- **On-demand certificates on ports other than 443 are ordered once**: hostnames preloaded from the on-demand cache, and eager certificates, were recorded as port 443. On another port, the first request for a preloaded hostname ordered its certificate a second time. Each certificate now records its listener's port.
- **Challenges are removed after a failed order**: HTTP-01 tokens, TLS-ALPN-01 certificates and DNS-01 TXT records were removed only when the order succeeded. They are now removed after a failed order too.
- **Failed DNS-01 cleanup is logged**: the DNS-01 TXT record cleanup logged "completed" even when the DNS provider failed to delete the record. A failure is now logged at WARN with the error.
- **Saved keys are never readable by all users**: `save` wrote the private key into an existing file without changing its permissions, so a file with `0644` permissions exposed the new key. Ferron now removes access for other users first. Group access, ownership and symbolic links stay as they are.
- **`post_obtain_command` does not run after a failed save**: an error at the end of writing the key, such as a full disk, was ignored, and the command then ran with an incomplete key file. Ferron now logs the error and skips the command.
- **On-demand hosts use their own approval endpoint**: with `on_demand`, a hostname that matched several host blocks on one port, such as `a.example.com` and `*.example.com`, could be approved by the endpoint of another block than its own, and certificates were shared between blocks and ports. Each host block now asks only its own `on_demand_ask` and serves only its own certificates. This also applies when a Unix socket and port 443 serve the same host, or when a host block has two `tls` directives.
- **A key file that Ferron can't use no longer splits the saved pair**: `save` wrote the certificate before it opened the key file. If the key file could not be opened, or Ferron was not allowed to change its permissions, the new certificate was left with the old key, and a program that reads both failed at its next restart. Ferron now checks the key file first and leaves both files as they are.
- **Slow orders no longer hold up new on-demand hostnames**: with `on_demand`, an approved hostname waited until all running certificate orders ended. Sixteen of them kept Ferron from asking the approval endpoint about further hostnames. Ferron now goes on with approvals and orders the approved certificates in the next cycle.
- **`save` uses the path of the key**: `save <cert> <key>` in one directive ignored the second path and wrote the key next to the certificate, with a `.key` extension. Ferron now writes the key to the path that you set. More than two paths in all `save` directives of a `tls` block, or a `save` without one, are a configuration error. **Check your configuration**, also for programs that read the key at its old path.
- **TLS-ALPN-01 for IP addresses**: Ferric did not recognize the validation of an IP address with `challenge tls-alpn-01`, because the ACME server sends the reverse DNS name of the address (such as `1.2.0.192.in-addr.arpa`) as the hostname (RFC 8738). It now answers with the challenge certificate.
- **Fewer requests for renewal information**: Ferric asked the ACME server for the renewal information (ARI) of every certificate every 10 to 12 seconds. It now asks as often as the server requests with `Retry-After` (RFC 9773), at most once a minute and at least once a day, and after 6 hours when a request fails.
- **Renewals tell the ACME server which certificate they replace**: Ferric now sends the `replaces` field of RFC 9773 with the order for a renewal when the server supports renewal information. An ACME server can use it to exempt renewals from rate limits. When the server refuses the field, Ferric places the order without it.
- **DNS-01 records of a failed order are removed**: when a DNS provider reported an error for a new `_acme-challenge` record, Ferric did not remove records that it may have created anyway. It now removes the records of every order. An order that needs several values for one record name, such as one for a hostname and its wildcard, now also creates them together, so that one does not replace the other before the ACME server has checked it.
- **An invalid `min_ttl` of the `command` DNS provider is an error**: a negative or too large number, or a string, was accepted and replaced by 60. The configuration is now refused.
- **A cancelled DNS command is stopped**: when an order was given up, for example during a shutdown, the program of the `command` DNS provider kept running and could still change records. Ferric now stops it.
- **Absolute paths on Windows**: a `command` such as `C:\dns.exe` got the warning about a relative path.
- **A failed zone lookup stops a DNS-01 order**: when Ferric could not look up the DNS zone of a hostname, for example without usable name servers in `/etc/resolv.conf`, it used the whole record name as the zone, and the DNS provider reported a missing zone. The error now has the cause. Cloudflare, deSEC, Google Cloud DNS and Route 53 find the zone themselves, and no longer need the lookup. A `CNAME` record at `_acme-challenge` no longer leads to the zone of its target.
- **An error of a DNS provider is reported as it is**: after a failed update, Ferric tried a second one that added the record to the existing ones, and logged only the error of that. It now makes one request and logs its error.
- **TSIG algorithms that cannot work are refused**: `key_algorithm` accepted `GSS`, `HMAC-SHA1`, `HMAC-SHA224` and truncated algorithms, but no update could be signed with them. Ferric now accepts `HMAC-SHA256`, `HMAC-SHA384` and `HMAC-SHA512`, in any case, and refuses others when it checks the configuration.
- **Optional DNS provider settings are checked**: a value of the wrong type, such as `private_zone "true"`, was ignored without a message. It is now a configuration error.
- **ACME cache errors are reported**: Ferric treated a cache file that it could not read, for example because of its permissions, like a missing one. It then registered a new ACME account or ordered a new certificate each time. Provisioning now fails with an error that names the file. Errors while a cache file is written to the disk are no longer ignored, and a corrupt account or certificate in the cache is logged before Ferric replaces it.
- **The list of on-demand hostnames is not lost**: with a corrupt `hostname_*` file in the ACME cache, the next on-demand hostname replaced the whole list, and the certificates of the other hostnames were not loaded after a restart. Ferric now keeps the file and logs an error. It also no longer changes the file without the lock that protects it from other servers.
- **Failures to share an ACME challenge are logged**: when Ferric could not write a challenge file to a shared `cache`, validation failed at the other servers without a hint in the logs. Ferric now logs a warning.
- **`no_verification` applies when an ACME account is registered again**: when the ACME server did not know the account any more, Ferric created a new one with verification of the server certificate on, which failed with a private certificate authority.
- **More reliable locks in a shared ACME cache**: Ferric could place an order without the lock when a write of the lockfile failed, for example on a full disk, when a single read of it failed, or when two servers found the same stale lock at once. A released lock could also come back and hold up the other servers for 5 minutes. A lockfile that cannot be removed is now an error in the log, instead of repeated attempts for 5 seconds.
- **ACME settings that had no effect are configuration errors**: Ferric ignored an `eab` key that is not base64url and an unknown `challenge` type, and used no external account binding or HTTP-01 instead. Both now fail validation, also in a `fallback` block. The same applies to a `directory` or `on_demand_ask` that is not an HTTP or HTTPS URL, and to an `on_demand_ask_auth` with a variable that is not set.
- **ML-DSA certificates have their own cache entries**: `PKCS_ML_DSA_44`, `PKCS_ML_DSA_65` and `PKCS_ML_DSA_87` shared one entry in the ACME cache, so after a change from one to another, Ferric could serve the certificate with the old key.
- **A `fallback` ACME provider inherits `contact`**: the documentation said that a `fallback` block without a `contact` uses that of the primary provider, but Ferric registered the account without one.
- **`ferric doctor` warns about ACME hosts that are not public**: the warning only worked for names in `domains`, not for the name of the host block.
- **Faster approval of on-demand certificates**: Ferric read the trusted certificates of the system and opened a new connection for every request to `on_demand_ask`. It now does so once per configuration.
- **The cause of a failed ACME order is that of the CA's error type**: Ferric guessed it from words in the error text, so a rate limit for `tls.example.com` was a "TLS handshake failed". The cause now comes from the error type of RFC 8555.
- **A handshake error names the ACME error of its own hostname**: all hostnames of an on-demand host block shared one error, and it stayed after a later order succeeded. The "Possible cause" of a failed TLS handshake is now that of the requested hostname, until it has a certificate.
- **No failed handshakes while Ferric installs an ACME certificate**: a TLS handshake that arrived at the moment when Ferric replaced a certificate, or added a hostname or a challenge, got no certificate.
- **A huge `Retry-After` from a CA does not stop ACME**: a number of seconds that the clock cannot hold ended the background task, and Ferric issued and renewed no certificates until the next reload.
- **A reload waits for on-demand certificate requests**: the ACME task of the old configuration counted as ended while it still handled on-demand requests, and nothing stopped one that hung.
- **Files of `save` are replaced at once**: Ferric wrote a renewed certificate and key into the existing files, so another program could read an incomplete one, and a full disk or a crash could leave an empty file.
- **`no_verification` for ACME connects to servers with an ML-DSA certificate**: `no_verification` and `on_demand_ask_no_verification` did not offer ML-DSA signatures, so a test CA or an approval endpoint with a certificate of the `local` provider refused the connection.

#### Configuration formatter

- **Line continuations are kept in the right place**: `ferron-fmt` lost a `\` line continuation after a raw string ending in `\` or after non-ASCII text on the line. It also added a continuation to a directive when one of its child directives had one. Continuations are now found per directive, in characters, with raw strings and comments taken into account.
- **Files with Windows line ends keep their layout**: `ferron-fmt` added an empty line after each line of a file with CRLF line ends. In other files it put the empty lines after a list of hosts in the wrong places.
- **Lost comments**: `ferron-fmt` keeps comments inside `match` blocks and after the `}` of a global block, and the blank lines after a comment.
- **Block after a directive**: `ferron-fmt` keeps the semicolon of `a 1; { ... }`. Without it, the block became a part of the directive before it.
- **Values that changed**: `ferron-fmt` keeps the quotes of values of directives such as `"12.3"` and `"~/www"`, which are a number or an operator without them, and the point of decimals such as `1.0`.
- **Conditions keep their quotes**: `ferron-fmt` removed the quotes of text in a `match` block. `"en" in "{{request.header.accept_language}}"` then compared the variable `en` and never matched, and `remote.ip != "203.0.113.10"` became a syntax error. Text in conditions is now always in quotes. **Check the `match` blocks** of files that you formatted with an earlier version.
- **Sorting does not change which directive counts**: `ferron-fmt --sort-directives` moved directives across a `use` or `include`, so a setting of the snippet could count instead of the one written after it. Directives now stay on their side.
- **No output that means something else**: `ferron-fmt` now reads its output back before it writes it, and compares it with the input. If they differ in more than the layout, it writes nothing and reports an error.
- **Top-level directives with a block stay directives**: `ferron-fmt` removed the quotes in `log "access" { ... }` at the top level, which made it a block for the host `access`. It now keeps them.
- **Long files are formatted in time**: for each directive, `ferron-fmt` read the file from its start to find line continuations, so a generated file with 200,000 directives took minutes. The time now grows with the length of the file.
- **Line continuations after a value with a backslash stay in place**: `ferron-fmt` moved the `\` at the end of a line to a later value if a value before it had a backslash.
- **Variables whose name ends with a brace**: `ferron-fmt` refused a file with a variable such as `"{{b} }}"` and called it a bug in itself, because it wrote the name without the space after it. It also did not escape a quote or a line break in such a name.
- **Sorting keeps comments with their directive**: `ferric-fmt --sort-directives` moved every comment on its own line to the top of the block. Such a comment now moves with the directive below it, and one at the end of a block stays there.
- **No comment is lost**: `ferric-fmt` removed the comment behind a `\` at the end of a line. Between the values of a directive, it stays there now. Elsewhere, it moves before the block. Before it writes anything, `ferric-fmt` checks that all comments are still there.
- **A comment behind a `{` stays there**: it moved to the next line, and `--sort-directives` then moved it together with the first directive of the block.
- **Continued lines are indented**: the line after a `\` had the indentation of its directive. It now has one level more.
- **`--no-normalize-quotes` keeps the quotes**: it put quotes around every text instead. It cannot be combined with `--quote-style` any more.
- **Contradicting options are errors**: `--check` ignored `-i` and `-o`, `-i` ignored `-o`, and `-i` without a file failed only after it had read the standard input.

#### CLI utilities

- **`ferron-serve --disable-brute-protection` starts**: the option wrote `brute_force_protection { enabled false }`, which fails configuration validation, so the server did not start. It now writes `brute_force_protection false`.
- **`ferron-serve` index names with backslashes**: a `\` in an `--index` name was written to the generated configuration unescaped, which changed the name or broke the string. It is now escaped.
- **`ferron-serve` credential checks**: a `--credential` without `:` was silently dropped, and a user name that isn't a valid directive name produced a configuration Ferron couldn't load. Both now stop `ferron-serve` with an error that names the credential by position without printing it.
- **`ferron-serve` takes `{{` literally**: a `--root`, `--index`, `--listen-ip` or `--credential` value with `{{...}}` was read as a variable of the configuration, so `ferron-serve -r '/srv/{{env.HOME}}'` served another directory. The value is now used as it is. A value with both `{{` and `"` is an error.
- **A closed pipe is no crash**: `ferric directives | head -1`, and `ferric adapt`, `version` and `validate --json`, reported a crash of the web server, and `ferric-passwd --stdin` failed. They end normally now. The server also goes on when the reader of its console log ends.
- **`-c` works together with `--config-params`**: with `ferric run -c site.conf --config-params drift_hints=false`, Ferric ignored `site.conf` and reported a missing `file` parameter. To name the file in both is an error.
- **Mistakes in `--config-params` are errors**: a part without `=`, an empty or repeated name, and a value of `drift_hints` other than `true`, `1`, `false` and `0` were accepted and ignored.
- **The Windows service reports its failures**: when the server failed, for example because of an error in the configuration, the service counted as stopped without an error, so Windows did not run the recovery actions. It now ends with the service-specific error 1 and an entry in the event log, and it counts as running only once it serves clients.
- **The server ends with `ferric-serve`**: `SIGTERM` or `SIGKILL` for `ferric-serve` left the server running, with its port in use, and its temporary configuration behind. On Unix, Ferric now replaces the `ferric-serve` process, and the file is always removed.

#### Trace ID header

- **An invalid `header_name` is an error**: with a name that no header can have, such as `"x trace"`, Ferric sent the trace ID in `X-Ferric-Trace-Id` without a word.
- **`ferric.traceid.injected` is right for aborted requests**: the span attribute was set although Ferric sent no response.
- **`header_name` can't break responses**: with a header that clients and proxies act on, such as `Content-Length`, `Transfer-Encoding` or `Content-Type`, the trace ID replaced its value, and clients could not read the response. Such a name is now a configuration error.

#### Response body replacement

- **No ranges of content that `replace` changes**: a `Range` request got a part of the original content, so a range that cut through a search string showed the text that `replace` hides, and `Content-Range` did not describe the body. Ferric now ignores `Range` where `replace` applies and sends the whole replaced content. If a backend sends `206 Partial Content` anyway, the client gets `502 Bad Gateway`. To keep ranges for large files, set `replace` in a `location` without them.
- **Validators and digests of replaced content**: `replace` kept the backend's strong `ETag`, which promises identical bytes, and its `Content-Digest` and `Repr-Digest`, which no longer matched the body. The `ETag` is now weak (`W/"v1"`), also on a `304`, and the digests are removed, also from the trailers (RFC 9110 section 8.8.3, RFC 9530). An `ETag` that is not a valid entity tag is removed.
- **Body order with `replace`**: with `once` set, up to the search string's length of bytes after the match were sent at the end of the body instead of in place. With or without `once`, held-back bytes could also be sent after the response trailers. Both now go out in order.
- **`replace` works whatever the client accepts**: a client that sent `Accept-Encoding: gzip`, as browsers do, got static files, pre-compressed files, dictionary deltas and compressed backend or cached responses without the replacement, so it could read the text that `replace` hides. Where `replace` applies, Ferric now serves static files uncompressed, sends `Accept-Encoding: identity` to the backend, and keeps one uncompressed response in the cache. Set `dynamic_compressed` to compress the replaced content. If a backend compresses a response anyway, Ferric passes it on without replacement, as before, and now logs a warning. Purge the cache after you add `replace` to a site.
- **`replace` rules run in the order of the configuration**: the last rule ran first, so `replace "foo" "bar"` and `replace "bar" "baz"` turned `foo` into `bar` and not into `baz`, as documented. Rules of outer blocks now run before those of inner ones.
- **`Content-Type: Text/HTML` is `text/html`**: the comparison with `replace_filter_types` depended on upper and lower case.
- **`replace` checks its arguments**: a third argument was ignored, and an empty search string or a type such as `text/*` never matched anything. All of them are now configuration errors.

#### TLS

- **Session ticket key rotation stopped after the first rotation**: the server didn't record the key file it had just written, so at the next interval it took its own key for one written by another server and rotated the same key into place instead of generating a new one. Rotation now generates a new key every interval.
- **Session ticket `max_keys` is honoured**: rotation always kept 3 keys in the file, the key file loader read at most 3, and only the current and one previous key decrypted tickets, while tickets were issued with a lifetime of 2 rotation intervals. Ferron now keeps `max_keys` keys in memory and in the file, decrypts with all of them, reads up to 5 keys, and issues tickets with a lifetime of `max_keys - 1` rotation intervals.
- **A session ticket can't replace a client certificate**: with `ticket_keys`, a client could connect without a certificate to a server that didn't ask for one, and use its session ticket on a server with `client_auth` for the same hostname, which then didn't ask for a certificate either. This was possible when both used the same key file: for example, two ports or nodes with different `client_auth` settings, or one server before and after `client_auth` was turned on or its CA was changed. Hosts with `client_auth` no longer accept any session ticket.
- **On-demand certificate requests are bounded**: with `on_demand`, the `acme` and `http` providers remembered every hostname that clients sent, also refused ones, so made-up hostnames could use up memory. They handled one hostname at a time without a time limit, so one approval or certificate request that hung stopped all further certificates. Ferron now handles up to 16 hostnames at the same time, limits the queue and the request times, and tries a refused or failed hostname again after one minute instead of never.
- **On-demand hosts of the `http` provider use their own endpoints**: with `on_demand`, all host blocks on one port used the `url` and `on_demand_ask` of the first one, so a host with a strict approval endpoint could get certificates that only another endpoint had approved. A changed endpoint had no effect after a reload. Each host block now uses its own settings and certificates, and a reload applies changes.
- **An empty `on_demand_ask` is a configuration error**: `on_demand_ask` without a value counted as no approval endpoint, so the `acme` and `http` providers requested a certificate for any hostname that a client sent. A missing or blank value, or a variable that is not set, now fails configuration validation.
- **A failed key write no longer breaks local TLS**: when the `local` provider renewed a certificate but could not save its key, for example on a full disk, the cache held the new certificate and the old key. After a restart, Ferron used this pair and every TLS handshake failed until someone deleted the files. Ferron now removes the certificate if its key can't be saved, and replaces a cached pair that does not match.
- **The warning about a certificate endpoint without HTTPS no longer misses cases**: with the `http` provider, `ferron doctor` gave no warning for a `url` such as `HTTP://certs.internal` or `http://{{env.CERT_HOST}}`, although the private keys travel in clear text.
- **A `client_auth_ca` without a usable value is refused**: `client_auth_ca` without a value, or with one that is not text, was accepted and replaced by the default `webpki`, so a host with `client_auth` accepted a client certificate from any public CA. `ferron validate` reported nothing, or only a recommendation. Startup, reload and `ferron validate` now refuse this, and also an empty value, a variable that is not set, and a `client_auth` or `client_auth_required` value other than `true` or `false`. A `client_auth_ca` that names `system`, `webpki` or a file works as before, and so does leaving it out, which means `webpki`. Set the variables that `client_auth_ca` uses also where you run `ferron validate`.
- **Recommendations for `tls` describe the settings in use**: `ferron doctor` read the last of several `client_auth_ca`, `client_auth_required`, `max_keys` or `rotation_interval` values, but the server uses the first one. It also gave no recommendation for a `client_auth_ca` whose variable is set to `system` or `webpki`. It now reads the same value as the server.
- **Extra `cipher_suite` and `ecdh_curve` values are refused**: of several values in one directive, such as `ecdh_curve x25519mlkem768 mlkem1024`, only the first one took effect, without a message, and a directive without a value allowed all of them. Startup, reload and `ferron validate` now refuse this. To allow several values, repeat the directive for each one.
- **Session ticket keys rotate on time with a relative `file`**: with a `ticket_keys` file name without a directory, such as `session_tickets.keys`, each rotation wrote the new keys but logged "Failed to persist rotated TLS session ticket keys". The next one then took the file for one that another server had rotated, so new keys came only every second `rotation_interval`.
- **Servers and hosts that share a session ticket key file don't damage it**: every writer used the same temporary file, so two rotations at the same time could install an empty or cut-off key file or fail, and key files that differ only in their extension shared one, too. The temporary file was also created with the default permissions before they were restricted, so another local user could open it before the keys were written. Ferron now writes to a temporary file with a unique name that only the server user can read.
- **Two connections can't rotate the session ticket keys at once**: when several connections found the `rotation_interval` expired at the same time, each generated a key and wrote it to the `ticket_keys` file, but only one of these keys was used. The file could then lack the key in use, so other servers that share it couldn't resume the sessions of this one until the next rotation. One connection now rotates the keys, and the others use the current ones meanwhile.
- **Clients are told to keep session tickets for at most 7 days**: with `ticket_keys` without `auto_rotate`, or with a long `rotation_interval`, Ferron sent clients a ticket lifetime of up to 136 years, but RFC 8446 forbids more than 7 days, and a client may treat such a ticket as invalid. Ferron itself doesn't check the age of a ticket.
- **`ticket_keys false` turns the key file off**: Ferron ignored `false` in `ticket_keys false { file ... }` and still read the session ticket keys from the file, and rotated them with `auto_rotate`. It now uses random keys in memory, as without the directive.
- **An unreadable session ticket `rotation_interval` is refused**: a value that isn't a duration, such as `12x`, and any value with a variable, such as `{{env.INTERVAL}}`, passed validation, and Ferron used 12 hours instead. The value of a variable now counts, and startup, reload and `ferron validate` refuse a `rotation_interval` that isn't a duration.
- **Zeroed session ticket keys are not used**: Ferron accepted a `ticket_keys` record with a name but an all-zero AES or HMAC key, so tickets could be encrypted with a key that everyone knows. It also skipped a record with an all-zero name without a message. It now skips records with any all-zero part and logs a warning. If no key is left, it uses random keys in memory.
- **A session ticket key rotation that fails is not reported as successful**: when the `ticket_keys` file couldn't be read or was damaged at a rotation, Ferron used a new key in memory, never wrote it to the file and logged that the rotation succeeded, so servers that share the file couldn't resume each other's sessions. It now logs a warning with the reason, also when the file can't be written. A missing file is created again with the new key.
- **`ticket_keys` settings that can't be applied are refused**: `ticket_keys` without `file`, or with a `file` that isn't text, used random keys without a message, so sessions couldn't be resumed after a restart or on another server. A `max_keys` that isn't a number became 3, zero became 2, and a `rotation_interval` below one second rotated the keys about every second. These are now errors in `ferron validate`, at startup and on reload.
- **Client certificates are checked on every connection**: a client that had connected once to a host with `client_auth` could resume its TLS session, with or without `ticket_keys`, and Ferron then didn't look at its certificate again. As each resumption gave it a new ticket, it could go on long after the certificate had expired. Ferron no longer resumes sessions on hosts with `client_auth`, also with `client_auth_required false`. Each new connection to them now costs a full handshake, and `ticket_keys` has no effect there.
- **A symbolic link to the session ticket key file stays**: when `file` in `ticket_keys` was a symbolic link, a key rotation replaced the link with a new file. Servers and tools that used the target of the link kept the old keys, so sessions couldn't be resumed between them. Ferron now replaces the target.
- **Servers and hosts that share a session ticket key file don't lose a new key**: when two of them rotated the keys at the same time, each wrote its own new key, and the file kept only one. Sessions with the other key couldn't be resumed elsewhere or after a restart. A rotation now holds a lock on `<file>.lock`, a new file next to the key file. Handshakes don't wait for the lock. If another server doesn't release it, Ferron keeps its current keys, and logs a warning after another `rotation_interval`.
- **Reloads don't put off the rotation of session ticket keys**: the `rotation_interval` started again at each start and reload, so a server that was reloaded more often than that never rotated its keys. The interval now starts when the `ticket_keys` file was last written. If the file is older than the interval, Ferron rotates the keys at the first ticket after the start. When another server has rotated the keys and the file still looks older than the interval, such as when the clock of a file server is behind, the interval starts when Ferron reads the new keys.
- **Errors about an unusable client CA file name the file**: when Ferron couldn't read the `client_auth_ca` file at startup or on reload, or when it held no valid certificate, the message was only, for example, `No such file or directory (os error 2)`. It now has the path of the file.
- **Servers that start together share their first session ticket keys**: when several servers started with `auto_rotate` before the shared `ticket_keys` file existed, each created it, and only the last one had the keys in the file. Clients couldn't resume a session on another server until the next rotation. One server now creates the file while the others wait briefly for it, once for each file.
- **Interrupted on-demand requests are tried again**: when the handling of an on-demand certificate request was cut off before it ended, the hostname counted as handled until a restart or a change of its settings, so it never got a certificate. It can now be tried again after a minute, like a refused hostname. This applies to `tls` with the `http` and `acme` providers.
- **System CA certificates count as configured**: for the certificate and approval endpoints of the `http` and `acme` providers, OTLP endpoints, OCSP responders and cache purge propagation, Ferron trusted the public CAs of Mozilla next to those of the operating system. One system certificate that couldn't be loaded made it ignore all of them. Ferron now uses every system certificate that loads, and those of Mozilla only when the system has no store. If no certificate in the store can be used, or none where `SSL_CERT_FILE` or `SSL_CERT_DIR` points to, these connections fail with an error that says why. If an endpoint has a certificate from a public CA that you removed from the system store, add the CA there again.
- **`provider http` checks its settings**: a `refresh_interval` that is not a duration was one hour, a malformed `url` was reported as missing, and a malformed `on_demand_ask` failed for every hostname at runtime. These are configuration errors now.
- **`provider http` reports every failed fetch**: some errors of on-demand fetches had no log entry, and the log of a failed TLS handshake never named the cause. Log entries now have the hostname. `ferric.tls_http.requests_total` counts failed requests with `status="error"`, and responses with a status other than 2xx no longer count as `success`.
- **`provider http` refuses unusable responses**: Ferric replaced a working certificate with a response that had no certificate, or a private key for another certificate. It now keeps the old one and logs a warning. A response can have up to 1 MiB.
- **No failed handshakes while `provider http` stores a certificate**: hostnames with a certificate could get none while Ferric stored that of another hostname.
- **`provider http` with `no_verification` connects to endpoints with an ML-DSA certificate**, such as those of the `local` provider.
- **The expiry metric covers every certificate**: `ferric.tls.certificate_not_after` was missing for certificates of the `manual` and `local` providers after a start, and went to the observability providers of the old configuration after a reload. On-demand certificates of `provider http` that stayed in use were missing after a reload too.
- **Clear errors for manual certificates**: a missing `key` was reported as a missing `cert`, a certificate file without a certificate as a key mismatch, and a file that cannot be read without its name.

#### Admin API and Prometheus endpoint

- **Accept errors no longer spin a CPU core**: the admin API and the Prometheus metrics endpoint retried a failed `accept` at once, in a loop, for example on `Too many open files`. They now log the error and wait before retrying, from 10 ms up to 1 second.
- **A reload closes the connections of the Prometheus endpoint**: a connection opened before a reload stayed open with the token of the old configuration, so a scraper whose token was removed or changed kept its access, and it got the metrics of the old configuration, which no longer changed. Ferron now closes these connections at the reload, after a response in progress.
- **Reloads in quick succession no longer delay the admin API and the Prometheus endpoint**: a listener whose port was still in use by the previous configuration went on waiting for it, up to 5 seconds, after yet another reload had replaced its own configuration. The listener of the newest configuration started only after that, and Ferron logged `Failed to bind admin API listener` for an address that was no longer configured. A replaced listener now stops waiting at once.
- **A reload no longer brings back the old Prometheus endpoint**: Ferron opened a missing metrics endpoint for every metric that belonged to it, not only when it loaded the configuration. After a reload that changed `endpoint_auth_token` or `endpoint_listen`, a request that was still running, or the process metrics, could therefore open the endpoint again with the old token or on the old address, until the next reload. The new token was then refused. The old address could also be missing for another listener, such as the admin API. A refused configuration could open its endpoint as well. Ferron now opens exactly the endpoints of the configuration in use, when it starts. A StatsD server that a reload has removed gets the metrics collected up to the reload, but no longer those of requests that end later.
- **A refused token is named as the reason**: without a valid token, both answered `401` with a bare `WWW-Authenticate: Bearer`, which RFC 6750 doesn't allow. The header now has a realm, `admin` or `metrics`, and `error="invalid_token"` when the request had a wrong token.
- **`bearer` in lowercase works**: a client that sent `Authorization: bearer <token>` got a 401 with the right token. The name of the scheme now matches in any case. The token itself still has to match exactly.
- **The check of a token no longer shows its length**: a client could learn from the time of a 401 whether its token was as long as `auth_token` or `endpoint_auth_token`.

#### Admin API

- **`admin false` disables the admin API**: Ferron ignored the value, so `admin false` started an unauthenticated admin listener on `127.0.0.1:8081`.
- **An admin token from an unset variable is a configuration error**: with `auth_token "{{env.ADMIN_TOKEN}}"` and the variable unset, the text `{{env.ADMIN_TOKEN}}` itself was the token, which anyone could guess. Such a token, or a blank one, now fails configuration validation.
- **`/config` hides more secrets**: the response showed ACME `eab` keys, `on_demand_ask_auth`, OTLP `authorization` values, `service_account_json`, the values of `request_header` and `environment`, and passwords in URLs such as the Valkey `url`. They are now redacted.
- **Unknown paths share one metric label**: `ferron.admin.request.duration` and `ferron.admin.request.count` used the path from the request as `url.path`, also without a valid token, so a client could create any number of metric series. Paths that are not endpoints are now reported as `_other`.
- **A second `admin` block is a configuration error**: Ferron read only the first `admin` block, so an `auth_token` in another one was ignored and the admin API had no authentication. Put all settings into one block.
- **An unusable `listen` is a configuration error**: with a value such as `listen "localhost:8081"`, `listen "0.0.0.0"` or an unset environment variable, the admin API listened on `127.0.0.1:8081` without a message. `listen` takes an IP address with a port, and anything else now fails configuration validation.
- **An address that the admin API cannot use is an error**: when another program had the port of `listen`, Ferric logged that and ran without the admin API. Ferric now does not start in this case, and it refuses a reload and keeps the previous configuration with its admin API.
- **`io_uring_supported` tells about the system**: `GET /runtime` and the metric `ferric.admin.runtime.io_uring_supported` said that a system does not support `io_uring` whenever the configuration left it off. `io_uring_runtime_enabled` is now true only if every primary thread runs on `io_uring`, and not if the last one that started does.

#### Password utility

- **`ferron-passwd --stdin` refuses unreadable and blank passwords**: a line that was not valid UTF-8 printed a valid hash of an empty password, so anyone could log in as that user without a password. Such a line, or a blank one, now ends the command with an error and exit code 1.

#### Configuration

- **A negative or huge decimal duration no longer stops the server**: a value such as `cors { max_age -1.5 }` passed validation and crashed the server on the first request. In other directives, such as `timeout` in `rate_limit_backend`, it crashed validation, including during a reload of a running server. Such a value now counts as an invalid duration, and an invalid `max_age` fails configuration validation.
- **Very long durations no longer stop the server**: a duration near the largest number, such as `http { timeout 9223372036854775807 }`, passed validation and crashed the server at the first request. The longest duration is now 100 years (`36500d`), and a longer one counts as invalid. A `timeout` in the `http` block that is not a duration or `false` is now a configuration error. Ferron used the default of 5 minutes for it before.
- **A refused reload no longer stops metrics and certificate polling**: Ferron stopped some work of the running configuration at the request to reload, before it checked the new configuration. After a refused reload, Prometheus and StatsD metrics did not change any more, and the `http` TLS provider polled the certificates of the refused configuration instead of the ones in use, which could then expire. This work now stops only once the new configuration is accepted.
- **Connection limits that can't work are refused**: a negative `limit` in `auth_to`, `fcgi` or `fcgi_php` stopped the server at the first request that used it, and with `limit 0` each request waited forever. Both are now configuration errors. `ferron validate` also no longer reports `limit` in `fcgi` as an unknown directive.
- **Conditions can use a variable on the right side**: the documented example `"en" in request.header.accept_language` never matched, because Ferron read the right side of a condition as plain text. Write such a variable as a quoted placeholder: `"en" in "{{request.header.accept_language}}"`. A name without braces is still text, so existing conditions keep their meaning. A missing value is equal to nothing, also not to another missing one, and an unset or empty `"{{env.NAME}}"` on the right side is a configuration error. A condition such as `request.header.x_api_key == "{{env.API_KEY}}"` can thus not be passed by leaving the header out. Ferron now logs a warning for a condition that compares with the name of a variable as text.
- **Host blocks that nothing serves are refused**: a host block with an unknown protocol, such as `https example.com { ... }`, was accepted and left out without a message. `ferron validate`, startup and reload now report an error that names the block. The protocol for HTTP and HTTPS is `http`.
- **Includes in a directory such as `/etc/ferron[prod]`**: a relative `include` read the brackets, `*` and `?` in the name of the configuration directory as a pattern. It loaded nothing, or files of another directory, without an error. These characters now stand for themselves. An `include` with the exact name of a file loads this file, also with these characters in it. In a directory with a name that isn't valid UTF-8, a relative `include` is an error.
- **A missing include is an error**: `include "access.conf"` loaded nothing when the file didn't exist, for example because of a typing error, so Ferron started without the hosts and access rules in it. Ferron now refuses such a configuration. A pattern such as `conf.d/*.conf` can still match nothing.
- **`use` without a known snippet is an error**: a misspelled snippet name, a `use` without a name or with two, and a file name in an `include` inside a block were ignored without an error. The host then ran without the directives of the snippet, such as its access rules. Ferron now refuses such a configuration. As a result, `use` and `include` can no longer be user names in `basic_auth`; `ferron-serve` refuses them, too.
- **On and off settings accept only booleans**: `no_verification` of OTLP, `brute_force_protection` and `abuse_protection` took any other value, such as `"false"` or `0`, as `true`. For `no_verification "false"`, this turned the certificate check of the OTLP endpoint off. Such a value is now an error, as it already was for other settings.
- **Lists of hosts are read in full**: Ferron read `localhost, localhost:82 { ... }` as the host `localhost:82` with the protocol `localhost`, so the first host was missing, and `[::1], 127.0.0.1:81 { ... }` got the port `127`. The same happened with other names without a dot and IP addresses in a list. Each host in a list now means the same as in a block of its own, with or without a port. A protocol, as in `http a.example, b.example`, still belongs to the host it is in front of.
- **Of a repeated directive, the last one counts**: for many directives with one value, such as `root` in a host block, `proxy`, or the settings in `proxy`, `tls`, `admin`, `cache` and `cors`, Ferron used the first one in a block. For others it already used the last. It now uses the last one, so a directive after `use <snippet-name>` overrides the one of the snippet. There are exceptions: Ferron refuses a second block of `admin` and similar directives and a second, different value of some `tls` settings, as described in other entries, and of several `canary` blocks in one scope, the first one counts. **Check your configuration** if it repeats such a directive, also in several files for the same host.
- **A backslash at the start of a value is kept with what follows**: Ferron dropped the character after a backslash that starts a value without quotes, so `root \srv\www` was read as `\sv\www`. The value is now read as written.
- **Comments in a list of hosts are accepted**: a comment after a host, as in `a.example, # main site` with the next host on its own line, was a syntax error. `ferron-fmt` puts such comments before the block.
- **Values after brackets or a variable stay apart**: Ferron joined a value in brackets with the next one, so `allow [::1] 192.0.2.1` meant the text `[::1]:192.0.2.1`, and `http://[::1]:80 b` meant `http://[::1]:80b`. After `{{variable}}`, a value without quotes was read as a new directive, and a path after an address without a port, as in `http://[::1]/path`, was lost. Such values are now read as written. Text that directly follows `}}` without quotes, brackets without an end and `[::1]80` without a colon are syntax errors.
- **Text that Ferron cannot read is an error**: Ferron left out characters that it did not expect, so `_admin` in a block with user names became the user `admin`, `john.doe` became the user `john`, and `:8080 { ... }` became a host with the name `8080`. A string without a closing quote went on to the end of the file. All of these are now syntax errors. **Check your configuration** with `ferron validate` before you upgrade.
- **Very deep nesting is an error**: a configuration file with thousands of nested blocks, or a chain of thousands of snippets that use each other, ended Ferron with a stack overflow, also at a reload. Blocks, including those of the snippets used in them, can now be nested up to 100 levels deep, and up to 100 files can include each other in a chain.
- **Snippets and files that multiply are an error**: a few dozen short snippets that each use the next one twice, or files that include each other in this way, filled the memory. One `use` can now add up to 100,000 statements, and files can be included again up to 10,000 times.
- **Long files with top-level directives are read in time**: for each directive without a value, the parser looked through the rest of the file for a host block, so a generated file with 200,000 of them took minutes to read. The time now grows with the length of the file.
- **Exact numbers**: A number with many digits after the point, such as `3.14159265358979323846`, and the smallest integer `-9223372036854775808` are accepted. Decimals are rounded to the nearest value that can be stored.
- **Parts of host names were lost**: `http a b.example { }` was read as the host `b.example` with the protocol `a`, and `a:80.b { }` as `a.b:80`. The first is now `http a` and `b.example`, and the second is an error. Brackets around something other than an IPv6 address are an error too. Check your configuration with `ferron validate`.
- **Semicolon before a host block**: `include conf.d/a.conf; example.com { }` on one line is accepted. The semicolon was taken for a part of the host list, which was then an error.
- **Comments after a brace**: A comment on the same line as a `{`, after a semicolon, or behind an expression of a `match` block no longer makes the file invalid.
- **Host names that start with a digit**: `1and1.example { }` was read as the host `and1.example` with the protocol `1`, and then refused or left out. It is one host now. Names with characters that a host cannot have, such as `www*.example.com` or `a/b`, are an error with their position.
- **Syntax errors**: A syntax error names what stands in the file, for example `Expected '{', got ';'`, and not the internal name of the token.
- **`include` before a host block**: `include /etc/ferron/a.conf` without quotes, followed by a host block, was read as a part of the list of hosts. The file was not included, or the configuration was refused. The end of a line ends a list of hosts now, unless a comma stands there.
- **Variables without quotes**: `{{ a b }}` was read as the variable `a.b`, and `{{ }}` as one without a name. Both are errors now.
- **Names of variables start with a letter**: `{{*}}`, `{{1}}` or `"{{a b}}"` was accepted as a variable that never has a value, so the text stayed as it is. Now it is an error. To write braces as text, use `"\{{*}}"` or a raw string.
- **Host named `true` or `false`**: `http true { }` is the host `true` with the protocol `http`, not two hosts.
- **Text on the line after an operator**: In a `match` block, text without quotes on the line after its operator is an error. It was read as a variable there, but as text on the line of the operator.
- **A host without its comma is an error**: when the comma after `localhost` was missing in a list of hosts that goes on in the next line, Ferron read `localhost` as a directive and `example.com { ... }` as a block for `example.com` alone. `localhost` then ran without the settings of the block, such as its access rules, and only `ferron validate` mentioned an unknown directive. A name that stands alone before a host block is now a syntax error that says to add the comma, and so is a comma directly after the name of a directive. **Check your configuration**: a top-level directive without a value needs a semicolon when a host block follows.
- **A block of settings no longer replaces another one**: of two `tcp`, `http`, `forward_proxy`, `cors` or `abuse_protection` blocks in the same block, or two `purge_propagation` blocks in `cache`, only the last one counted, so `listen 127.0.0.1` or `deny_ips` in the first one was lost. The same happened if the second one came from a snippet, an included file or another block for the same host. Ferron now refuses the second block. `forward_proxy false` and `cors false` can still follow to turn the directive off. **Check your configuration** with `ferron validate` and put all settings in one block.
- **A global block after an `include` counts**: Ferron took a `{ ... }` on the line after `include "conf.d/*.conf"` for a part of the `include`. It dropped the block and its settings, such as `tcp { listen }`, if no file matched, and added them once per file otherwise. After `include one.conf` without quotes, it read the block as one for a host. An `include` or `use` now ends at the end of its line. **Check your configuration** with `ferron validate`: a `{` on the same line as an `include` is an error.
- **A backslash joins lines in files with Windows line ends**: a `\` at the end of a line had no effect if the line ended with CRLF, so text without quotes on the next line was read as another directive or was an error.
- **A comma at the start of a line is an error**: Ferron ignored it in most places. In a value or a list of hosts, it belongs at the end of the line before. **Check your configuration** with `ferron validate`.
- **The last `error_page` and canary `cookie` setting counts**: of two `error_page` directives for the same status code in a block, and of a repeated setting in the `cookie` block of `canary`, Ferron used the first one. It now uses the last one, as for other directives, so one after `use <snippet-name>` overrides the one of the snippet. **Check your configuration** if it repeats them.
- **An unknown directive at the top level is an error**: with `localhost www` on the line before `example.com { ... }`, or `localhost` at the end of an included file or before an `include`, Ferron read `localhost` as a directive that no module knows. It logged a warning, and `localhost` ran without the settings of the block, such as its access rules. Ferron now refuses a directive in a global block or at the top level that no module knows. In a host block, it still gives a warning. **Check your configuration** with `ferron validate`: this also applies to directives of modules that your build of Ferron does not have.
- **Every `listen` in `tcp` counts**: of several `listen` directives in a `tcp` block, Ferron used only the last one, and older versions only the first one. It now listens on the addresses of all of them, as for `listen 127.0.0.1 127.0.0.2`. A `listen` without an address, which opened the ports on every address, is an error. **Check your configuration**: with several `listen` directives, Ferron opens more addresses than before.
- **A second `listen` in `admin` is an error**: the admin API listens on one address, and Ferron ignored all but the last one. **Check your configuration** with `ferron validate`.
- **A second `purge_propagation` in another `cache` block is an error**: of two `cache` blocks in the same block that each have `purge_propagation`, only the last one counted, so a `shared_secret` in the first one was lost and Ferron refused the purge requests of its peers. **Check your configuration** with `ferron validate` and put all settings in one `purge_propagation` block.
- **A second `trace` block in `http` is an error**: only the last one counted, so `generate false` in the first one was lost. **Check your configuration** with `ferron validate` and put all settings in one `trace` block.
- **A warning for settings that a block with a port replaces**: if `*` and `*:80`, or `example.com` and `example.com:80`, both have `forward_proxy`, `cors` or `abuse_protection`, only the one in the block with the port counts on that port, and a setting such as `deny_ips` in the other one has no effect. Ferron now logs a security warning, also in `ferron validate` and `ferron doctor`. The same applies to two `location` blocks for the same path.
- **A block on the line after a directive is an error**: in a host block with `root /srv` and `{ block 0.0.0.0/0 }` on the next line, Ferron took the block for a part of `root` and ignored it. If the block belongs to the directive, the `{` must be on its line now. If it does not, the directive needs a semicolon. **Check your configuration** with `ferron validate` if you write the `{` of directives such as `location` on a line of its own. The blocks of hosts, `match` and `snippet` are not affected.
- **A comment ends at a lone carriage return**: in a file with old Mac line ends, or with a stray carriage return, the lines after a comment were a part of the comment, so `root /srv` or an access rule on them was lost without an error. `ferric-fmt` wrote them that way too. A lone carriage return now ends a comment, as it already ended other lines, and it counts as a line in error messages.
- **Two dots in a row in a name are an error**: `a..example.com { ... }` was read as `a.example.com`, and `request..path` or `{{env..NAME}}` as the variable with one dot, so a typing error went unnoticed. One dot at the end of a host name, as in `example.com.`, is still accepted. **Check your configuration** with `ferric validate`.
- **Variables in quotes follow the same rules as others**: `"{{}}"` and `"{{env..NAME}}"` were accepted and stayed in the value as text, because no variable has such a name. They are errors now, as without quotes. For braces that are not a variable, use a raw string: `r"{{}}"`. **Check your configuration** with `ferric validate`.
- **IPv4 addresses with zeros before a number are an error**: `010.0.0.1 { ... }` was read as the address `10.0.0.1`, although other programs read `010` as the octal number 8. Write the address without the zeros. **Check your configuration** with `ferric validate`.
- **A port has only digits**: `example.com:+80 { ... }` was accepted as port 80. The sign is an error now.
- **A `*` inside a host name is an error for every protocol, with its position**: Ferric refused names such as `www.*.org` and `*.*.example.org` only in blocks for HTTP. In a block for another protocol, such as `tcp`, such a name was accepted. `ferric-fmt` now refuses them too.
- **Host names that are not ASCII are an error**: `münchen.example { ... }` was accepted, but no request ever matched it, because clients send such a name in its `xn--` form. The error asks for this form: `xn--mnchen-3ya.example`. **Check your configuration** with `ferric validate`.
- **`{{` can be text in a string with quotes**: a normal string always read `{{` as the start of a variable, and a raw string cannot have quotes, so text with both could not be written. `\{` is now a brace that starts no variable, as in `"\{{name}} is \"text\""`. It was a syntax error before. In a condition, `"\{{request.host}}"` is this text and not the variable.
- **Hot reload sees every change, and only changes**: with `watch=1`, reading the configuration, for example with `cat` or a backup, reloaded it. A new file that matches an `include`, such as a new site in `conf.d`, did not. After a refused reload, Ferric no longer saw changes to a file that an editor replaces when it saves. An edit while Ferric read the configuration could be lost. All of this works now.
- **Unknown values of `watch` are errors**: `watch=yes` or `watch=TRUE` in `--config-params` turned hot reload off without a message. The values are `true`, `1`, `false` and `0`.
- **A deleted configuration file is drift**: Ferric did not report configuration drift when an included file was deleted or could no longer be read, or when it was replaced by an older one, although the next reload would fail or change the configuration.
- **An unknown modification time is not 1970**: if the system does not tell the modification time of a configuration file, `config_file_mtime` in `GET /status` is `null`, and the metric `ferric.admin.config_mtime` is missing.
- **A directive without its value is an error**: many directives that need a value, such as `host` of StatsD, `authorization` of OTLP, `buffer_request`, `mime_type`, `cert` in `tls` or `cache` of ACME, were accepted without one and then ignored. Only a directive that can be `true`, such as `compressed`, may stand without a value. **Check your configuration** with `ferric validate`.
- **An invalid value that `ferric validate` reports stops the start**: some reports of the kind "Invalid configuration", such as a wrong `port` or `prefix` of StatsD, did not refuse the configuration, so `ferric validate` ended without an error and the server used a default value.
- **A provider that is no name is an error**: `format 5` or `provider 5` counted as missing, so Ferric used the default format.
- **More control plane mistakes are errors**: Ferric accepted a `span_links` block without a `trace_id` or `span_id`, or with an ID of only zeros, and left the link out without a message. It also ignored all but the first value of a key in `metadata`.
- **Extra values of on and off settings are errors**: `gzip true 5` in the `logs`, `metrics` and `traces` blocks of OTLP was accepted.
- **`early_hints` in an `http` block is reported as unknown**: it had no effect there. Put it into the host block.
- **Negative IDs in `cpu_affinity` are errors**: Ferric ignored them.
- **The limit for the path of a Unix socket is that of the system**: on macOS and BSD, a path of 104 to 107 bytes passed validation and failed at the start.
- **The error for a duration names the units**: for `10ms`, it said that `10m` is not a number of seconds.
- **`ferric validate` checks the `tcp` block**: a wrong address in `listen`, another port than that of the hosts, and a `backlog`, `send_buf` or `recv_buf` that is out of range were errors only at the start or reload.
- **Two listeners on one port are an error at once**: if, for example, a host and the admin API need the same port, `ferric validate` reports it and names both. Before, a reload failed or logged it only after 5 seconds.
- **The order of validation errors is fixed**: with hosts of several protocols, `ferric validate` and `ferric doctor` reported them in another order each time.

#### Abuse protection

- **`abuse_protection` without a block enables the defaults**: `abuse_protection` or `abuse_protection true` passed validation but banned no one, although the documentation says it uses the default thresholds.
- **Thresholds without a block are configuration errors**: `rate_limit_threshold`, `brute_force_threshold`, `custom_threshold` and `error_rate_threshold` without a block were accepted and counted nothing.
- **Abuse events count for their whole window**: an error response counted with a 60 second window deleted the events that a 300 second threshold still needed, so a client that also caused errors might never be banned. A shorter window on another host had the same effect. Each count now keeps its own window.
- **Repeated thresholds each apply, and count an event once**: with two `error_rate_threshold` blocks for the same status codes, each response counted twice, so clients were banned too early. Of several `rate_limit_threshold`, `brute_force_threshold` or `custom_threshold` blocks, only the first one had an effect.
- **`ban_duration` and `window` are checked**: a very large `ban_duration` crashed the server at the first ban, and a value below one second gave bans or windows that had no effect. Values must now be from 1 second to 100 years, otherwise configuration validation fails.
- **Expired bans no longer pile up in memory**: a ban was only removed when the banned client came back after it expired, so an attack from many addresses kept its memory in use until a restart. New bans now clear out expired ones.
- **Every spelling of the whole address space gives a warning**: an `allowlist` such as `::0/0` exempts all clients as `::/0` does, but `ferron doctor` reported only the exact texts `0.0.0.0/0` and `::/0`.
- **Events no longer scan all clients**: each rate limit violation, failed login or counted error response looked at every client with recent events, so an attack from many addresses made each of its requests more expensive. An event now removes at most 32 clients whose events have expired.
- **`status` rules ban nobody**: the answer of a `status` rule with a `body`, such as a maintenance page with `status 503`, counted for `error_rate_threshold`, so clients that asked for it got banned. Ferron no longer counts the answer of a `status` rule.
- **`handle_error` does not count an event twice**: with a `handle_error` block, Ferron handles a failed request again and counted its error response or `abuse_event` a second time. With `error_rate_threshold { events 4 }`, a client was banned from its third `404` on instead of its fifth request. A request now counts once for each threshold. A threshold that is only in the `handle_error` block still counts.
- **IPv4-mapped ranges work in `allowlist`**: an address or range such as `::ffff:192.0.2.0/120` matched no client, so Ferron could ban clients that it should exempt. It now counts as the IPv4 range.
- **Every expired ban is reported**: the `Ban expired` log, `ferric.abuseban.expired` and `ferric.abuseban.active_bans` missed bans of clients that never came back, and bans whose expiry was first noticed by an event such as a failed login. Ferric now reports each expired ban once, with the next request to a host with abuse protection.
- **One ban at a time**: concurrent requests of one client could trigger a ban several times, each with a log and a metric. Only the first one now does.
- **`ferric.abuseban.reason` has the documented values**: metrics, log attributes, access log fields and spans had the text of the reason, which contains details such as the limit, so that a metric could get many series. The value is now `rate_limit`, `brute_force`, `error_rate` or `custom`. The message of the log still has the text.

#### Rate limiting

- **`rate_limit` without a block is a configuration error**: `rate_limit` or `rate_limit 100` was accepted and limited nothing.
- **Rejection logging uses bounded memory**: Ferron remembers the keys whose rejection it logged. Requests with many different keys, for example different `X-Api-Key` values, could grow that list without limit. It now holds at most 10,000 keys.
- **A host with its own `rate_limit` keeps its own buckets in locations**: with a global `rate_limit`, such a host opts out of the global zone. Requests that matched a `location` without a `rate_limit` of its own still used the global buckets, so other hosts could use up their limit and the reverse. They now use the buckets of the host.
- **An unreadable key header no longer escapes the limit**: with `key request.header.X-Api-Key`, a request whose header value had a non-ASCII byte skipped the rule, so any client could avoid the limit with such a value. It now has its own bucket like any other value. A request without the header still skips the rule, and the documentation shows how to limit those by address as well. A header name that no request can have, such as one with a space, is a configuration error; it gave a rule that never applied.
- **Rules with different keys never share buckets**: a rule with `key request.header.ip` or `key request.header.uri` used the same buckets as an otherwise equal rule with `key remote_address` or `key uri`, so a client could use up the limit of another one by sending its address in that header. With Valkey, the names of all keys change, so counts start again after the update.
- **Zones never share buckets in Valkey**: a named zone and a host with the same name, or a zone called `global` and the global zone, used the same Valkey keys, so requests to one counted for the other. The keys now contain the kind of the zone. They change once with this update, so counts start again, and instances of the old and the new version count separately until all are updated.
- **Valkey checks no longer run one at a time**: every request with a rate limit waited for the Valkey check of the request before it, so the time to Valkey limited the whole server, and under load checks failed with a timeout. With `fail_open`, those requests then passed without a limit. Checks now run at the same time over the shared connection.
- **A full rate limiter no longer scans all its buckets for each request**: once a rule had `max_buckets` buckets, every request with a new key looked at all of them, 100,000 by default, so a flood of new addresses or header values cost much CPU time. A request now looks at more than 32 buckets only while it finds no stale one, at 10,000 at most, and never twice at a bucket that was not used in between. Concurrent requests can no longer create more buckets than `max_buckets` either.
- **Valkey limits hold when clocks differ**: with several Ferron instances on one Valkey server, each switch between instances with different clocks added tokens. At 200 ms difference, a limit of 10 requests per second let 1,000 requests per second through. The buckets now use the clock of the Valkey server. If you restrict the Valkey user with an ACL, allow the `TIME` command.
- **A repeated header no longer avoids the limit**: with `key request.header.<name>`, only the first line of the header counted. A client could send a random value first and its real one second, and had no limit if the backend read the second. A request now needs a token for each different value of the header, and uses none if one of the values has no token left. Requests with more than 3 different values share one bucket. **Before you upgrade**, check for rules with `key request.header.X-Forwarded-For` or `Forwarded`: if a proxy adds its own line to the header, all clients share the limit of that line now. Use `client_ip_from_header` with `key remote_address` instead. Ferron logs a warning for such rules.
- **A Valkey server that hangs delays a request only once**: with several `rate_limit` rules, each of them waited for the full `timeout`. Each rule still has its own `timeout`. After the first rule that times out, Ferron does not ask Valkey for the remaining rules of the request, and `fail_open` decides about them. A `timeout` above 500 ms now also works. The names of the keys in Valkey have changed, so all buckets start full after the upgrade.
- **Rate limits that can't work in Valkey are reported at startup**: if the Valkey user may not run the script for the limits, every request passed without a limit with `fail_open`, which is the default. Ferron now runs the script once at startup and after a reload, and logs an error if it can't.
- **Rate limits work again soon after a Valkey failover**: when the Valkey server or a firewall in between went away without closing the connection, Ferron kept waiting on the old connection for up to about 15 minutes, and with `fail_open`, which is the default, all requests passed without a limit. If a check times out and the server then gives no answer for 3 seconds, Ferron now opens a new connection. A Valkey server that is only slow keeps its connection. All rules on one Valkey server now share a connection; before, each rule had its own.
- **`handle_error` does not use a second token**: a request that a `handle_error` block handled again took two tokens from the bucket of the same `rate_limit`, so clients that ran into errors got a `429` after about half of the allowed requests. It now takes one. A limit that is only in the `handle_error` block still applies.
- **A second zone in a block is reported**: all `rate_limit` rules of a host use the first `zone` of the block. `ferron doctor` now warns when a rule names another one, which has no effect.
- **Durations in `bucket_ttl`**: values such as `"10m"` were refused, although the documentation of the directive allows them.
- **Rate limit settings without effect are errors**: these are arguments of `rate_limit` itself, more than one value for a directive, `key` and `deny_status` without a value, and `timeout 0`, with which every check in Valkey failed. A global `rate_limit` with a `zone` is now checked completely.
- **Every rejected request is recorded**: requests that were refused because of an error of Valkey or because all buckets were in use could be missing from `ferric.ratelimit.rejected`, the trace and the access log.
- **A reload closes unused connections to Valkey**: after a change of `rate_limit_backend`, Ferric kept the connection to the old server until a restart. It also drops the buckets of rules that no longer exist.
- **Equal rules take one token**: a host with the same rule as the global `rate_limit` got only half of its limit, because each request took two tokens from one bucket.
- **A refused configuration no longer resets rate limits**: when a reload failed late, for example in another module, Ferric had already dropped the buckets of the rules that the new configuration doesn't have, although the old one stayed in use.
- **A reload closes old Valkey connections for good**: a request that began before the reload could open the connection to a removed server again, which then stayed open until the next reload.

#### Local TLS

- **A local CA that cannot be read is not replaced**: if `ca.crt` or `ca.key` existed but could not be read, for example after a permission change, Ferron created a new CA over it, and every client that trusted the old CA rejected the new certificates. It now reports an error that names the file and leaves both files unchanged.
- **Cached private keys always get `0600` permissions**: a key file that already existed with wider permissions kept them when Ferron wrote a new key into it.
- **The `cache` directive of `provider local` works**: the documentation described it, but Ferric reported it as unused and kept the default directory. A directory that cannot be created is an error.
- **`provider local` in a block for all hosts is a configuration error**: its certificate named no host, so every client refused it.
- **The temporary CA directory of `provider local` exists**: without a data directory for the user, Ferric deleted the temporary directory at once and created it again with default permissions. Ferric now logs a warning about the temporary CA and deletes it when it stops.
- **Cached local certificates survive an update of Ferric**: the names of the cache files could change with each release, and Ferric then issued new certificates.
- **`ferric doctor` warns about `provider local` for hosts such as `localhost.example.com`**, and no longer for `app.localhost`.

#### HTTP headers

- **`header` and `cors` in an inner block win over outer ones**: a global or host `header` ran after the one of a `location`, and an outer `cors` replaced the inner one. A broad `origins "*"` policy therefore also applied to locations with a stricter policy. The most specific `cors` block now applies, and inner `header` directives run last.
- **`cors false` turns CORS off**: Ferron ignored the value and sent CORS headers, also for `cors "false"`. `cors false` now turns CORS off, also in a `location` when the host has a policy. Every value other than `true` and `false` is an error.
- **Preflight responses have the headers of `header`**: headers such as `Strict-Transport-Security` were missing from the responses that Ferric gives to CORS preflight requests.
- **Preflight requests of other origins reach the application**: Ferric answered each of them with `204 No Content`, also if `origins` did not list the origin or was not set. It now passes them on.
- **Values that cannot work are configuration errors**: an origin such as `https://example.com/` never matched, and a method or header name with a space or a control character removed the whole CORS header without a message. Extra arguments of `header` were ignored.
- **`Vary` of the application stays as it is**: with `origins`, Ferric rewrote the `Vary` header and left out values with bytes that are not UTF-8. It now adds a second `Vary: Origin`.

#### URL rewriting

- **`rewrite` works with variables in the replacement**: Ferric ignored such a rule without a word. A regular expression with variables, which was ignored too, is now a configuration error.
- **`file false` and `directory false` find files with escaped names**: Ferric looked for `/my%20page.html` instead of `my page.html`, so a fallback rule replaced files that exist.
- **`//` in the query stays**: a request for `/login?next=https://example.com` that a rule changed got the query `next=https:/example.com`. A rule that does not match no longer changes the slashes for the rules after it.
- **`OPTIONS *` with `rewrite`**: Ferric answered it with `400`, also when no rule matches it.
- **Invalid results name their rule**: a rewrite to a URL that is not valid, for example with a space, gave a `400` without a metric or a span attribute. `rewrite_log` now logs it, too.
- **A group reference ends before a variable**: in the replacement of a `rewrite` such as `/$1{{request.header.x}}`, the first characters of the value counted as a part of the name of the group. With the value `a`, Ferric looked for a group `1a`, and the path lost what `$1` stands for. The same applied to `map`.

#### Variable setting

- **`set_var` and `log_field` of inner blocks win**: of several rules for one variable or field, the one of the outermost block won, so a `location` could not change a value of its host.
- **`value` can have variables**: `value "{{request.host}}"` set the variable to `1`. The source of `set_var` can now be an interpolated string, too.
- **Rules that never worked are configuration errors**: Ferric ignored a `set_var` whose regex or variable name has a variable, and a `log_field` whose field name has one. It also accepted a source such as `request.path`, which is always empty, and variables such as `request.host`, which only Ferric sets.

#### Variable mapping

- **The innermost `map` wins**: when `map` blocks at several levels had the same destination variable, the outermost one set it. The value now comes from the innermost block, as documented.
- **Results of `exact` and `regex` can have variables**: Ferric ignored an entry whose result has one, such as `exact /a "{{request.host}}"`. A variable in a pattern or in the destination, which was ignored too, is now a configuration error.
- **The longest wildcard wins**: each `*` and each character with a meaning in regular expressions, such as `.`, counted twice, so a shorter pattern could win. `*` now also matches line breaks.
- **Typing errors in variable names are configuration errors**: a source such as `request.path` was always empty, and a destination such as `request.host` was never used.
- **`map` and `set_var` compile their regular expressions once**: Ferric compiled every expression for every request. It now does so when it loads the configuration. An expression that is too large with `case_insensitive` is a configuration error, and no longer a rule that never applies.
- **The span of `map` names all variables**: `ferric.map.variable` had only the last of several. The attribute is now `ferric.map.variables`, with all names separated by a comma and a space.

#### JSON errors

- **A more specific `json_errors` wins**: a global or host-wide `json_errors` turned a `json_errors false` in a location back on, and its `format`, `type_uri` and `trace_id` replaced those of the location. The most specific block now wins, option by option.
- **An unknown `format` is a configuration error**: with a typo such as `format simpel`, Ferric sent the `problem` format.
- **JSON errors have a trace span**: `ferric.json_error.format` and `ferric.json_error.status_code` were documented, but never sent. The stages that write error responses now have spans of their own, such as `ferric.stage.json_error`.
- **JSON errors describe a status in the same words as the error pages**: `detail` now also has a text for the statuses 497, 598 and 599, and a longer one for 418, 428, 503 and 510.

#### HTTP canary

- **The affinity cookie no longer removes cookies of the application**: with `set_cookie`, each response that set the affinity cookie lost its other `Set-Cookie` headers, such as a session cookie.
- **A more specific `canary` wins**: a `canary` block in the global or host scope was used instead of the one in a location or host block below it, and the last of several blocks in one scope instead of the first. Ferron now uses the first block of the most specific scope that has one. If a scope has several `canary` blocks, check that the one that should apply comes first.

- **The affinity cookie is checked when the configuration loads**: a `;` in the `path` or `domain` of the `cookie` block, or in the cookie name with `set_cookie`, added other attributes to the cookie. With a control character or a character that is not ASCII, Ferron never set the cookie, and browsers refuse `samesite none` without `secure`, so clients got another variant with each request. All of these are now configuration errors. So is a name with the prefix `__Secure-` or `__Host-` without what browsers require for it. If you use `samesite none`, add `secure`.
- **Names with variables are refused**: Ferron ignored a `canary` block whose name has a variable, and used the client IP address instead of an `affinity` whose cookie, header or variable name has one. Both are now configuration errors.
- **`affinity hash` uses the variable**: with a built-in variable such as `request.cookie.user_id`, the canary always used the client IP address. It now uses the value, so clients can get another variant than before. A name that is not a built-in variable is a configuration error, because `set_var` and `map` run later.
- **High weights keep their ratio**: every weight above 100 counted as 100, so `variant stable 900` and `variant next 100` shared the requests half and half. They now get 90% and 10%. With all weights at 100 or less, clients keep their variant.
- **`canary` checks its switches and the `cookie` block**: `set_cookie "false"`, `secure 0` and similar values turned the setting on, and an argument of `cookie` was ignored. All of them are now configuration errors, and so is a `cookie` without a block.

## Ferron 3.0.0-rc.11

**Released in November 8, 2026**

### Added

#### Reverse proxy

- **Custom CA trust anchors**: added support for custom CA bundle paths (`ca`) in reverse proxy configurations for verifying TLS certificates not trusted by standard CA stores (which are often used in internal or private networks). ([GitHub issue](https://github.com/ferronweb/ferron/issues/978))

#### TLS

- **Support for unauthenticated requests for mTLS**: added `client_auth_required` subdirective for `tls` block, which can allow unauthenticated connections even if mTLS is enabled.

#### Automatic TLS

- **Control over TLS certificate key algorithms**: added support for `key_algo` and `key_size` configuration options in ACME automatic TLS configurations. They can be used to configure TLS certificate key (for example, it could be set to RSA with 2048-bit keys or ECDSA). ([GitHub issue](https://github.com/ferronweb/ferron/issues/976))

#### Configuration

- **Strict host definitions**: added the global `strict_hosts` directive. When it's turned on, a host defined by host blocks in more than one configuration file fails validation instead of being merged. This is useful when each site lives in its own included file. ([thank you, @SridharRG](https://github.com/ferronweb/ferron/pull/1004))

### Changed

#### Reverse proxy

- **Improved keep-alive handling for intercepted responses**: when HTTP response status code interception is enabled, the backend server connection is now reused.

#### Automatic TLS

- **Certificate orders survive reloads**: a configuration reload no longer cancels an ACME order in progress. The order finishes (for up to 5 minutes), and with a file-based cache the reloaded configuration uses its certificate, so frequent reloads no longer stall certificate issuance. ([thank you, @neurekadev](https://github.com/ferronweb/ferron/pull/994))
- **Concurrent certificate provisioning**: the ACME background task now obtains and renews up to 4 certificates at once instead of one after another, so servers with many hosts get their certificates much sooner. ([thank you, @neurekadev](https://github.com/ferronweb/ferron/pull/992))
- **Faster DNS-01 challenges**: instead of always waiting 60 seconds after creating each DNS-01 record, Ferron now asks the CA to validate as soon as the zone's authoritative nameservers serve the record when queried from Ferron, still waiting at most 60 seconds. With providers that publish records quickly, each challenge now takes a few seconds. ([thank you, @neurekadev](https://github.com/ferronweb/ferron/pull/990))

### Fixed

#### HTTP server core

- **Many HTTP correctness improvements**: improved HTTP/3 correctness, as well as fixed HTTP/2 graceful shutdown stall bug, and more (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-0415)).

#### Automatic TLS

- **Fixed TLS parameter support for ACME**: the server now accepts TLS cryptographic parameters and client certificate authentication settings for ACME TLS provider. ([GitHub issue](https://github.com/ferronweb/ferron/issues/986))
- **Orphaned provisioning locks after reloads**: when a configuration reload cancelled an ACME order in progress, its `lock_certificate_*` lockfile stayed in the cache, and the domain got no certificate until the 5-minute lock lease expired. The lockfile is now removed when the order is cancelled. ([thank you, @neurekadev](https://github.com/ferronweb/ferron/pull/988))

#### OCSP stapling

- **Android and old Firefox compatibility**: for improved compatibility with Android and old Firefox versions, OCSP stapling functionality now uses SHA-1 issuer name and key hashes instead of SHA-256 by default, if possible.

#### Forward proxy

- **IP blocklist hardening**: IP addresses are now canonicalized before checking against the deny list, ensuring consistent matching across IPv4 and IPv6. Also, "current network" server addresses are now blocked by default.

## Ferron 3.0.0-rc.10

**Released in October 23, 2026**

### Breaking changes

#### Observability

- **`EventTraceContext` API change**: the `EventTraceContext` struct for `ferron_observability` has been updated to include `tracestate`. If your custom Ferron modules rely on the `EventTraceContext` struct, you may need to update it to include `tracestate` (you can use `tracestate: None`).

### Added

#### Runtime

- **Support for pinning into specific CPU cores**: Ferron now supports pinning worker threads to specific CPU cores (for asymmetric CPU cores and NUMA). This can be configured via the `cpu_affinity` directive in the global configuration block.

### Changed

#### HTTP server core

- **HTTP body buffering**: added support for disabling request and response body buffering using `Incremental: ?1` or `X-Accel-Buffering: no` headers.

#### Observability

- **`http.route` is now a route template**: previously, the `ferron.request` span reported `http.route` as the requested hostname (or `"*"`). It now reports the matched route template built from the configured `location` block names, for example `/api/users/:id`, and is omitted when no `location` block matched.
- **`ferron.host` added to request spans**: the requested virtual host is now reported as `ferron.host` on the `ferron.request` span. It uses the same attribute name as the TLS metrics, so traces and metrics join on the same key. `server.address` is unchanged and still reports the bound socket address.
- **Sampling probability reported in `tracestate`**: when Ferron starts a trace itself and `trace_sampling` uses a ratio, the request's trace context now carries the OpenTelemetry `ot` `tracestate` entry (for example `ot=0.1`), on the propagated headers and on the exported span. Backends that extrapolate sampled traces can scale counts back up; previously a ratio sampler silently reported only the sampled fraction of traffic. No `ot` entry is written for `always_on`, `always_off`, `parentbased_always_on`, a ratio of `1.0` or `0.0`, or `attribute_based` sampling. An incoming `tracestate` is passed through unchanged.
- **Active health checking metric attributes**: the metrics related to active health checking now have resolved IP address attributes when `metrics_resolved_ip` is enabled (similarly to circuit breaker metrics).
- **Aggregate active health checking partial success metrics**: added a `ferron.proxy.health.partial_success` metric that reports health check probe results that succeeded only for some backend servers (percentage of successes in 0.0-1.0 scale).
- **Circuit breaker and active health check status metrics for multi-address upstreams**: improved overall metric clarity and reduced ambiguity when `metrics_resolved_ip` is disabled.
- **TLS and HTTP protocol error log improvement**: when server is logging to text-format application logs (not JSON structured ones), it now logs client IP address and port for TLS and HTTP protocol error logs.

#### HTTP server core

- **`request.uri.path` improvement**: the `request.uri.path` variable is now resolving to URL-decoded value for more consistent matching. `request.uri` and `request.uri.query` are documented as not necessarily URL-decoded.

### Fixed

#### HTTP server core

- **`trace.id` and `span.id` resolution fix**: previously, `trace.id` and `span.id` variable interpolations resolve to a doubly hex-encoded IDs, not proper single hex-encoded values.
- **`HEAD` request response body discard**: When sending a response for an HTTP `HEAD` request, the response body is now discarded instead of being sent to the client, improving HTTP spec compliance (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-0412)).
- **Conditional configuration validation**: the server is now reporting (via `ferron validate`) invalid forms of `if`, `if_not`, `location` and `handle_error` directives.
- **HTTP/3 protocol hardening**: hardened the HTTP/3 implementation against potential QPACK decoding vulnerabilities (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-0414)).

#### Observability

- **`tracestate` is now exported on spans**: the OTLP exporter wrote an empty `trace_state` on every span, discarding the W3C `tracestate` that Ferron parses and propagates to upstreams. The span now reports it.
- **Span trace flags follow the sampling decision**: the OTLP exporter hardcoded the "sampled" flag on every span. The flag sent to the OTLP backend or collector now reflects the recorded decision.
- **Prometheus scrape error metric**: previously, `ferron_prometheus_scrape_errors_total` metric didn't increase at all. This has been fix to increase when an internal error with Prometheus endpoint occured.
- **Connection pool metric fix**: previously, outstanding connection count measured from exported metrics (like Prometheus or OTLP) was bogus, it didn't decrease properly due to a logic bug.

### Reverse proxying

- **Strict-DNS URL resolution fix**: previously, strict-DNS URL resolution dropped the upstream path prefix (like `/api` in `http://backend.example/api`). This has been fixed to preserve the upstream path prefix.

## Ferron 3.0.0-rc.9

**Released in October 4, 2026**

### Breaking changes

#### Static file serving

- **`ferron.static.bytes_sent` and `ferron.static.files_served` metrics**: these metrics are no longer emitted by the static file serving stage. This is to reduce noise in the metrics output. Check your observability workflows.

### Added

#### Observability

- **Response header fields in access logs**: HTTP access logs now include response header fields, allowing visibility into HTTP response headers, for example for HTTP redirects.

#### HTTP server core

- **Support for interpolated string sources in `map`**: added support for interpolated string sources (in addition to variable name sources) in `map` directive, allowing mapping multiple values at once into one value.

### Changed

#### HTTP server core

- **`http` block inheritance**: a host block now inherits each global `http` directive that it does not set itself. Configurations that relied on a host block replacing the global `http` block see the global values apply again for directives the host omits.

#### Gateway interfaces

- **`REMOTE_ADDR` and `SERVER_ADDR` environment variables**: `REMOTE_ADDR` and `SERVER_ADDR` environment variables are now set to the canonical IPv4/IPv6 representation of the client and server IP addresses, respectively, so that they can be used for access control and logging consistently.

#### Reverse proxying

- **Forwarded header client IP canonicalization**: the client IP in `X-Forwarded-For` and `Forwarded` headers is now canonicalized to the standard IPv4/IPv6 representation, so that it can be used for access control and logging consistently.

#### Automatic TLS

- **Reduced span attribute noise**: request spans related to HTTP-01 challenge no longer include attributes that are not useful for observability, reducing noise in observability pipelines.

### Fixed

#### HTTP server core

- **Early hints header fix**: previously, when `early_hints` block was configured with multiple `Link` header values, only the last one would be sent in the response. This has been fixed to send all header values.
- **Variable resolution fix**: previously, if Ferron cannot resolve a variable, it kept the placeholder as `name` (instead of documented `{{name}}`).
- **Per-host `trace` and `trace_sampling` fix**: previously, `http { trace { generate, trust_request } }` and `http { trace_sampling ... }` were silently ignored in host blocks and were only read from the global block, so per-host trace-header trust and per-host sampling did not work. Ferron now resolves both from the matched host block, falling back to the global block.
- **`protocol_proxy` fix**: previously, `http { protocol_proxy true }` in the global configuration block had no effect unless the configuration also had a host block without a hostname, and the `ferron doctor` check for it never ran. Ferron now reads the setting from the global `http` block or from the host block without a hostname, and reports the best-practice violation.
- **`protocols` validation fix**: `ferron validate` did not check `http { protocols }` values because it looked for the directive in the enclosing block instead of the `http` block. Invalid values such as `h4` are now reported as a configuration error.
- **`options_allowed_methods` fix**: the directive never reached the response.
- **`options_allowed_methods` response header fix**: previously, a resolved value that could not be sent as an `Allow` header, such as an interpolated value carrying a line break, panicked the worker task and dropped the connection for every `OPTIONS *` request. Ferron now falls back to the default method list and reports an unusable configured value with `ferron validate`.
- **`control_plane.span_links.sampled` boolean flag fix**: previously, the bare directive form read as `false` instead of `true`, and `ferron validate` rejected it. Ferron now reads the flag like every other boolean directive.
- **`basic_auth` realm response header fix**: previously, a `realm` value containing a control byte or a line break panicked the worker task on every `401` or `407` response, because the value is embedded in the authentication challenge header. Ferron now answers without a challenge header and reports an unusable `realm` with `ferron validate`.
- **Conditional response header fix**: previously, a `file_cache_control` value that could not be sent as a `Cache-Control` header panicked the worker task on the `304` and `412` precondition paths. Ferron now omits the header and reports an unusable value with `ferron validate`. It lives inside the `http` block, but Ferron read it as a top-level directive of the resolved configuration, so every `OPTIONS *` response used the built-in default `Allow` list. `ferron validate` and `ferron doctor` accepted the directive, which made the failure silent.
- **`http` block inheritance fix**: a host block that set any `http` directive replaced the whole global `http` block, so every global setting the host did not repeat was dropped. For example, a host that only set `timeout` lost the global `protocols`, `h1_enable_early_hints`, and HTTP/2 and HTTP/3 settings. Ferron now layers the two blocks per directive, matching how directives in every other block inherit.
- **HTTP/2 setting range validation**: `h2_max_frame_size` and `h2_initial_window_size` accepted values outside the ranges that HTTP/2 requires, so Ferron could advertise a `SETTINGS` frame that conforming clients reject. `ferron validate` now reports these values.
- **`h3_qpack_blocked_streams` usage fix**: the directive takes a stream count, but `ferron directives` reported it as a boolean flag.

#### Observability

- **Baggage with `trust_request false` fix**: previously, when `trust_request false` was set, the server would still propagate baggage from incoming requests to outgoing requests. Now, baggage is not propagated when `trust_request false` is set.
- **Host `observability` block fix**: previously, when specifying multiple `observability` blocks inside a host block with IP address or hostname, only the last one was effective. This has been fixed to use all `observability` blocks, just like with wildcard host blocks.
- **Prometheus scrape metrics fix**: the `ferron_prometheus_scrape_total` and `ferron_prometheus_scrape_errors_total` metrics have been renamed to `ferron_prometheus_scrape` and `ferron_prometheus_scrape_errors`, respectively (previous behavior would involve `_total_total` suffix).
- **Circuit breaker metric types fix**: `ferron.proxy.circuit.open_total` and `ferron.proxy.circuit.half_open_timeouts` were reported with a signed value on a counter metric. No observability backend supports that combination, so both metrics were silently dropped and never reached Prometheus or OTLP. `open_total` now reports as a gauge that rises when a circuit opens and falls when it closes or moves to HalfOpen, and `half_open_timeouts` reports as an unsigned counter.
- **Active health check state per resolved address fix**: previously, health check state was keyed by the configured upstream URL, so every address behind one hostname shared a single state entry. One unreachable address marked all of them unhealthy, which returned `503` for every request while healthy capacity was still available. Ferron now tracks health state per resolved address, the same way it already tracks circuit breaker state, and probes each address on its own connection.
- **`ferron.proxy.dns_status` attribute consistency fix**: previously, backend scoped proxy metrics were emitted with different attribute sets depending on the code path. `ferron.proxy.circuit.state` and `ferron.proxy.circuit.flapping` were exported as two separate Prometheus series for the same backend, one with `ferron.proxy.dns_status` and one without, so any aggregation over the metric counted a backend twice and the two series could disagree. Ferron now always reports `ferron.proxy.dns_status` on backend scoped proxy metrics and only gates `ferron.proxy.backend_resolved_ip` behind `metrics_resolved_ip`, matching what the directive documents.
- **Active health check probe metrics fix**: previously, the probe duration, success, and failure metrics were emitted through a process wide sink built from the global configuration, so they were discarded unless an observability provider was configured globally. The probe metrics now go to the sink of the host that owns the upstream, so a provider configured in a host block receives them. The process wide connection pool and DNS result cache metrics are unchanged, and the documentation now states that they need a globally configured provider.
- **Prometheus exporter histogram buckets fix**: previously, metric-specific histogram buckets were ignored, leading to default histogram buckets being used instead and possible incorrect bucket values being reported.

#### Access control

- **`bcrypt` password hash fix**: Ferron 3.0.0-rc.8 added support for `bcrypt` password hashes, however it could not be used due to configuration validation errors. The validator has been now updated too.

#### HTTP caching

- **Cache configuration fix**: previously, `cache { }` didn't enable caching (but `cache` and `cache { ... }` did), which could cause debugging friction.
- **`ferron.cache.evictions{reason="expired"}` metric fix**: previously, the `ferron.cache.evictions{reason="expired"}` metric was not emitted when cache entries expired, which could cause debugging friction.
- **Cache purge scope fix**: previously, cache purge requests with `X-LiteSpeed-Purge: *` header would purge all cache entries, even those that were not created by the current host when configured in a block with ambiguious hostname.
- **Cache hostname fix for wildcard host blocks**: previously, cache entries created by a wildcard host block (like `*.example`) would be incorrectly stored, leaking cache entries across hosts.
- **Cache purge host fix**: previously, `PURGE` requests could miss matching entries because the request host was read after the proxy stage consumed the request. The host is now taken from the request headers saved before proxying.

#### Static file serving

- **`mime_type` response header fix**: previously, a `mime_type` value that could not be sent as a `Content-Type` header, such as one containing a line break or a control byte, caused every static file response for the matching extension to panic and the connection to drop without a response. `ferron validate` accepted such a value. Ferron now reports the value as a configuration error, ignores the mapping when it is still reached at request time, and never panics while building a static file response.
- **`multipart/byteranges` part header fix**: previously, the `mime_type` value was written into the `content-type` line of each `multipart/byteranges` part as given, so a value containing a line break could inject extra lines into the response body.
- **`If-None-Match` wildcard fix**: the server now responds with a 304 response when a `If-None-Match: *` request header is sent, instead of a 200 response.
- **HTTP ranges with precompression support**: previously, when precompressed file was present and precompression was enabled, a range request would lead to a response with parts of compressed file, which could be malformed.
- **`If-Modified-Since` and `If-Unmodified-Since` malformed date fix**: the server now ignores malformed date values in `If-Modified-Since` and `If-Unmodified-Since` request headers instead of responding with a 400 (Bad Request) error.
- **HTTP range `bytes=-0` fix**: the server now correctly handles `bytes=-0` range requests, treating them as unsatisfiable (416) instead of invalid syntax (ignored).
- **ETag + Date conditional request precedence fix**: previously, `If-Modified-Since` was evaluated even if `If-None-Match` was present, which could lead to incorrect behavior. Similar happened with `If-Unmodified-Since` and `If-Match`.
- **Windows directory listing fix**: previously, the server would respond with a 403 Forbidden response when trying to access a directory from HTTP client when the server is running on Windows, even when the directory listings are enabled. ([GitHub issue](https://github.com/ferronweb/ferron/issues/962))

#### HTTP compression

- **304 Not Modified fix**: HTTP dynamic content compression is no longer applicable for 304 (Not Modified) HTTP responses.
- **`Accept-Encoding` wildcard fix**: the server now correctly handles `Accept-Encoding: *` request headers, selecting the most appropriate compression algorithm from the server's supported ones.

#### Reverse proxying

- **`Connection: upgrade` header fix**: previously, when there was a request header with `Upgrade` inside the `Connection` header value (if the header wasn't exactly `Upgrade`), it would erroneously set to `upgrade`.
- **Request body chunked encoding fix**: previously, when the request body was chunked-encoded, the server would wrongfully strip `Transfer-Encoding` header from the request before sending it to the upstream server, which could cause issues with some upstream servers that expect the header to be present.
- **Retry budget fix**: previously, cross-backend failovers could consume a retry token before checking whether another backend was available, and `max_retry_rate` was accepted but not enforced. The budget now charges only retries that can be attempted and enforces the configured retry-rate share.
- **Circuit breaker half-open timeout fix**: previously, the circuit breaker would not transition from half-open to closed when the HTTP pipeline timeout occurred, which could cause the circuit breaker to remain half-open until the process restart.

#### URL rewriting

- **Bare boolean subdirective fix**: fixed bare form of `once` (and similar) boolean flags not being effective.

#### Content replacement

- **`replace_last_modified` flag**: fixed bare form of `replace_last_modified` flag not being effective.

## Ferron 3.0.0-rc.8

**Released in September 28, 2026**

### Breaking changes

#### Configuration

- **Host-isolated handler directives**: backend/handler selectors (`proxy`, `fcgi`, `fcgi_php`, `cgi`, `scgi`, `forward_proxy`, `root`, `index`, `basic_auth`, `rate_limit_backend`, static-file tunables, `client_ip_from_header`, `trace_id_header`, `https_redirect`, `trailing_slash_redirect`, `disable_symlinks`, `directory_listing`) no longer inherit from the wildcard `*` host into named hosts, while global-scope defaults and `location`-from-host inheritance keep working. Previously, `* { proxy ... }` would unexpectedly reverse-proxy a named host that only set `root`. Note: a named host no longer inherits `root` from `*`, so give each host its own `root` (or set it globally).

### Added

#### Access control

- **Basic auth bcrypt hashes**: bcrypt hash formats `$2a$`, `$2b$`, `$2x$`, `$2y$` are now supported for Basic Auth. This allows using Ferron with control planes and services that expect bcrypt password hashes.

### Changed

#### HTTP cache

- **Zero-result cache purge metric**: purges with zero results are now visible via a `ferron.cache.zero_purge` metric, which can help debug or monitor cache purge requests that did not match any entries.

### Fixed

#### Configuration

- **Spurious configuration file hot-reload fix**: previously, the server would sometimes hot-reload the configuration even when no changes were made to the configuration file (something would just read the file). This has been fixed.

#### Admin API

- **Admin API listen fail fix**: previously, when configuration is reloaded very frequently, the admin API listener would sometimes fail to bind to the configured address due to a race condition.

#### Observability

- **Prometheus reload listen fail fix**: previously, when configuration is reloaded very frequently, the Prometheus listener would sometimes fail to bind to the configured address due to a race condition.

## Ferron 3.0.0-rc.7

**Released in September 24, 2026**

### Breaking changes

#### Reverse proxy

- **Shorter breaker and timeout defaults**: `circuit_breaker.open_duration` default is now `5s` (was `30s`) and upstream `connection_timeout` default is now `2s` (was `5s`), so brief Docker Compose recreates and Apache graceful reloads recover quickly. Increase them explicitly if you need the old behavior.

#### Forwarded authentication

- **Forwarded auth URI behavior change**: Ferron no longer appends the original URI path to the redirect URL by default, instead relying on `X-Forwarded-Uri` header. Use the `append_uri` subdirective to restore the previous behavior.

#### HTTP response control

- **`ferron.rule_id` no longer duplicates the status code**: the `ferron.response.status_rule_matched` metric now labels each match with the rule's `name` when set, or `status-<code>-rule-<n>` (1-based rule position) otherwise. Update dashboards that filter `ferron.rule_id` by bare status code to use `http.response.status_code` or the new identifiers instead.

#### URL rewriting

- **`rewrite_log` logs `DEBUG` instead of `INFO`**: the `rewrite_log` directive now logs each rewrite operation to the error log at `DEBUG` level instead of `INFO`, so that it does not pollute normal logs. Update log-level filters to include `DEBUG` for rewrite logs, or use the new structured log attributes instead.

### Added

#### Reverse proxy

- **`retry_interval` directive**: delay between same-upstream retry attempts plus up to 25% jitter (default `200ms`, `"0s"` disables waiting). Masks brief backend restarts such as Docker Compose recreates or Apache graceful reloads.

#### Forwarded authentication

- **`append_uri` subdirective**: when enabled, the original URI path is appended to the redirect URL. This can be used to restore the previous default behavior before this version.

#### Observability

- **HTTP/2 and HTTP/3 stream error logging**: stream failures (for example malformed requests, flow-control violations, or resets) are now logged to the configured observability sinks with client and server addresses, similarly to connection errors. HTTP/2 stream errors use `error.type` `tcp_stream_error` or `unix_stream_error`, and HTTP/3 stream errors use `quic_stream_error`.
- **Clearer HTTP/2 and HTTP/3 connection errors**: connection-level protocol violations are now returned as errors (instead of closing silently), so they are logged as connection errors with a descriptive message.

#### HTTP cache

- **LSCache staleness suffix support**: `~s` staleness suffix is now parsed in LSCache compatibility, allowing stale cache entries to be purged by single tag or URL.
- **`X-LiteSpeed-Vary: value=` support via request variables**: responses declaring `value=<name>` are now stored instead of bypassed, partitioned per request by the `set_var` variable `<name>` (empty when unset). Only one value dimension is supported (last wins); values are normalized and truncated past 256 characters.

#### HTTP response control

- **`name` subdirective for `status` rules**: `status` blocks accept an optional plain-string `name`, surfaced as the `ferron.rule_id` metric label so same-code rules can be told apart in dashboards.

#### URL rewriting

- **`name` option for `rewrite` rules**: `rewrite` blocks accept an optional plain-string `name`, surfaced as `ferron.rewrite.rule_name` across rewrite metrics, spans, logs, and access-log fields.
- **Per-rule rewrite attribution**: `ferron.rewrite.rewrites_applied` and `ferron.rewrite.invalid` now carry `ferron.rewrite.rule_index` (1-based rule position); spans, access logs, and `rewrite_log` output additionally report matched-rule counts and per-step from/to URLs for chained rewrites.

#### Abuse protection and rate limiting

- **`log_rejections` option**: `abuse_protection` and `rate_limit` blocks accept an optional `log_rejections` flag that re-enables per-request rejection debug logs for forensics (default off).

### Changed

#### Reverse proxy

- **`localhost` exception from strict DNS resolution**: `localhost` URLs are no longer resolved via strict DNS; they are treated as local addresses and bypassed to avoid unnecessary DNS lookups.
- **Stale pooled-connection forgiveness**: a first failure on a reused keepalive connection (`SendRequestError`) is no longer counted toward the circuit breaker when a same-upstream retry will be attempted. This prevents one dead socket closed during reloads from tripping the breaker when the retry succeeds.

#### URL rewriting

- **`ferron.rewrite.rewrites_applied` counts rule firings**: the counter now increments once per matched rule (instead of once per rewritten request), so chained rewrites contribute one increment per step. Single-rule rewrites are unaffected.

#### Abuse protection and rate limiting

- **Transition-only rejection logging**: ban rejections and rate-limit rejections no longer emit a debug log per request, which could exhaust the observability pipeline under abuse waves. Bans now log `Ban triggered` / `Ban expired` transitions plus a `ferron.abuseban.active_bans` gauge; rate limiting logs the first rejection per key (then at most once per minute) without the raw key value. Set the new `log_rejections` option to restore per-request debug logs for forensics.

### Fixed

#### Abuse protection and rate limiting

- **Ban eviction race fix**: observing an expired ban and evicting it is now atomic, so concurrent requests can no longer delete a freshly re-triggered ban, and each ban expiry is reported exactly once.

#### HTTP cache

- **LSCache `stale` purge now serves stale**: purge operations carrying the `stale` marker expire matching entries in place instead of deleting them, so they keep serving stale while revalidating (or on error) when a stale window applies, and miss otherwise.

#### HTTP server core

- **Jammed unquoted IP address fix**: previously, unquoted IP addresses in `ferron.conf` files could be jammed together leading to unexpected behavior.
- **HTTP/2 flow control fixes**: fixed a flow-control bug that caused stream resets when downloading large response bodies with `hyper` (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-048)).
- **HTTP/2 and HTTP/3 hardening**: improved robustness of HTTP/2 and HTTP/3 server implementation (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-0410)).
- **Active request metric decrement fix**: previously, canceled HTTP/2 connections caused active request metric to not be decremented properly, leading to incorrect active request counts.

#### Admin API

- **Admin API listen fail fix**: previously, when configuration is reloaded, the admin API listener would sometimes fail to bind to the configured address due to a race condition.

#### Observability

- **Prometheus reload listen fail fix**: previously, when configuration is reloaded, the Prometheus listener would sometimes fail to bind to the configured address due to a race condition.
- **Global span links fix**: the server now fallback back into global span links (control plane metadata) properly.

#### Reverse proxying

- **Reverse proxy stall fix**: fixed stalls on some connections caused by aborted connections when the reverse proxy was waiting for a response from an HTTP/1.x upstream server.
- **Circuit breaker metric fix**: fixed missing circuit breaker metrics when circuit breaker is enabled but not yet opened, so that the `ferron.proxy.circuit_breaker.state` metric is always emitted.
- **Reverse proxy canceled span fix**: the server now emits span attributes even when the reverse proxy request is canceled (due to timeout or explicit cancellation), so that the span is not empty and can be correlated with the request.

## Ferron 3.0.0-rc.6

**Released in September 13, 2026**

### Changed

#### HTTP server core

- **HTTP/2 and overall memory usage optimizations**: optimized both reverse proxying and HTTP/2 for lower memory usage, and fine-tuned default `jemalloc` memory allocator settings.

### Fixed

#### Observability

- **Lazy observability event channels**: the console, file, OTLP, Prometheus, and StatsD backends now allocate their event channels only when selected by the configuration, instead of pre-allocating ~4 MB each at startup. Idle servers without observability configured use ~20 MB less memory.

#### Admin API

- **Access control bugfix**: fixed access control bug that allowed unauthorized access to the admin API (`/reload` was gated by `reload_get` instead of `reload` before the bugfix).

#### HTTP server core

- **Routing bypass fix**: previously, a specially-crafted request (with URL-routing) could bypass routing and access files on unintended paths.

#### Reverse proxying

- **Connection pool memory leak fix**: fixed connection pool memory leak that occurred when connection is returned to the pool (after proxy received the initial response from an upstream).

#### Gateway interfaces

- **`PATH_INFO` fix**: a bug introduced in 3.0.0-rc.4 caused `PATH_INFO` to not be sent at all by default due to an incorrect check.

#### Forward proxy

- **`http_version` subdirective fix**: the `http_version` subdirective now correctly sets the HTTP version for forwarded requests.
- **DNS rebinding protection fix**: the forward proxy now rejects with `403` (instead of passing the request through to the normal pipeline) when a destination hostname resolves to a denied IP or DNS resolution fails, on both the `CONNECT` tunnel and absolute-URI forwarding paths. The stage also fails closed with an error status if any other proxy error leaves no response set.
- **Hop-by-hop header stripping fix**: hop-by-hop headers are now stripped from forwarded requests per RFC 7230 section 6.1, so to not forward them to the upstream server.

## Ferron 3.0.0-rc.5

**Released in September 10, 2026**

### Added

#### TLS

- **Distributed ACME via shared cache**: when `cache` points at a shared filesystem, Ferron now syncs HTTP-01 / TLS-ALPN-01 challenge data (`challenge_http_*`, `challenge_tls_*`) so any node can answer CA validation, and serializes orders with `lock_certificate_*` lockfiles (heartbeat + 5-minute stale-break, thundering-herd damping).

### Changed

#### TLS

- **Automatic STEK rotation improvements**: automatic STEK rotation feature now checks if the key file has been changed on the disk, allowing for distributed STEK rotation without race conditions.

### Fixed

#### Forwarded auth

- **Forwarded auth bugfix**: improved handling and checking the authentication status when using forwarded authentication, to improve security (thank you, [@impietic](https://github.com/impietic)).

## Ferron 3.0.0-rc.4

**Released in September 8, 2026**

### Added

#### Rate limiting

- **Distributed rate limiting with Redis/Valkey**: the `rate_limit` module now supports a `rate_limit_backend` block with `type redis` for shared token-bucket limits across Ferron instances. The block is inherited from global scope when not set per host/location.

### Fixed

#### HTTP server core

- **HTTP/1.x multiple request parsing fix**: fixed HTTP/1.x requests being rejected with 400 Bad Request after multiple requests in one connection. (see [`zincio-http` changelog](https://github.com/ferronweb/zincio-http/blob/main/CHANGELOG.md#zincio-http-046))
- **HTTPS redirect fix**: `https_redirect` directive is now effective for block levels above host block (like location or conditional blocks) if specified in the host block.

#### Gateway interfaces

- **CGI and FastCGI `PATH_INFO` fix**: previously, `PATH_INFO` was not set correctly in CGI requests (stray leading slash, if `PATH_INFO` is about to be set). Now, `PATH_INFO` is set correctly in both CGI and FastCGI (often PHP-FPM) requests.

## Ferron 3.0.0-rc.3

**Released in September 6, 2026**

### Added

#### FastCGI

- **Support for multiple FastCGI backends**: multiple FastCGI backends can now be configured using multiple `fcgi` or `fcgi_php` directives.

### Changed

#### HTTP cache

- **Automatic `_lscache_vary` vary cookies**: request cookies with names starting with `_lscache_vary` (or the `_litespeed_vary` alias) are now part of the cache key without explicit configuration, matching LiteSpeed behavior. `X-LiteSpeed-Cache-Control: no-vary` disables all cookie-based vary dimensions for the response.

#### FastCGI

- **`fcgi_php` subdirectives**: the `fcgi_php` directive now supports same subdirectives as `fcgi` (except `extension` and `pass`). This allows for more fine-grained control over PHP FastCGI requests.

### Fixed

#### HTTP cache

- **HTTP cache coalesce timeout fix**: coalesce timeout in HTTP cache no longer causes server crashes.
- **Default HTTP cache TTL fix**: default HTTP cache TTL is now 10% of the time since the resource was last modified (RFC 9111) or disabled (LSCache compatibility). This improves cache consistency.

#### HTTP compression

- **HTTP upgrade fix**: HTTP dynamic content compression is no longer applicable for 101 (Switching Protocols) responses for HTTP upgrades to work correctly.

## Ferron 3.0.0-rc.2

**Released in September 4, 2026**

### Fixed

#### HTTP server core

- **HTTP/2 empty body error fix**: HTTP/2 requests with empty bodies no longer cause server errors. This is the only significant change in the emergency Ferron 3.0.0-rc.2 release.

## Ferron 3.0.0-rc.1

**Released in September 4, 2026**

### Changed

#### Automatic TLS

- **ACME fallback improvements**: Ferron now tries each configured fallback provider when the primary provider fails when provisioning a certificate (not just on account creation).
- **ACME certificate installation**: Certificates are now reused from cache early before ACME provisioning cycles to mitigate TLS certificate errors after reloading the configuration.

#### OCSP stapling

- **OCSP status logging and metrics**: added `ferron.ocsp.cert.status` attribute to log records and metric labels, allowing the certificate's OCSP status (`good`, `revoked`, `unknown`) to be logged and monitored.

#### Observability

- **No metric exemplars linking to sampled-out traces**: metric exemplars are no longer linked to traces that are sampled out (and thus not exported) to avoid misleading observability tools and reduce debugging friction.

#### Reverse proxy

- **Connection pool racing improvements**: when the connection pool is racing and multiple connections are being established simultaneously, the connection pool now selects the connection that is ready first, avoiding unnecessary delays and improving overall performance.

### Fixed

#### HTTP server core

- **Backlog size fix**: the default backlog size is now 4096 on Linux, and -1 on Windows, *BSD, and macOS. It was -1 on all platforms before this change (which would be equivalent to 0 on Linux).
- **Response body streaming fix**: response body streaming is now fixed to avoid buffering instead of streaming, improving performance and memory usage. This also allows Ferron to be used as a reverse proxy for web applications that use SSE (Server-Sent Events). ([GitHub issue](https://github.com/ferronweb/ferron/issues/899))

#### Automatic TLS

- **Automatic renewal info fix**: fixed an issue where automatic renewal information was not applied correctly, leading to confusion about certificate expiration.

## Ferron 3.0.0-beta.11

**Released in August 31, 2026**

### Added

#### HTTP server core

- **Support for listening to multiple IP addresses**: multiple IP addresses can now be specified in the `listen` subdirective in `tcp` block for TCP and QUIC, allowing the server to listen on multiple selected network interfaces.

#### Forwarded auth

- **Forwarded auth `intercept_errors` subdirective**: added `intercept_errors` subdirective to forwarded auth stage, allowing custom handling of upstream error responses, similarly to `intercept_errors` subdirective for reverse proxying.
- **Forwarded auth `request_header` subdirective**: added `request_header` subdirective to `auth_to`, allowing headers to be added (`+Name`), removed (`-Name`), or replaced (`Name`) on the request sent to the auth backend, mirroring the reverse proxy's `request_header` subdirective.

### Changed

#### Runtime

- **`io_uring` disabled by default**: `io_uring` is now disabled by default in the runtime configuration, as small static file serving and reverse proxying performance turned out to be slower than with `epoll`.

#### Static file serving

- **Symlink check performance optimizations**: optimized symlink check performance by caching the results in file open cache along with opened files.

#### HTTP caching

- **HTTP caching performance optimizations**: performed multiple internal throughput optimizations to the in-memory HTTP cache store, especially on the cache hit path.
- **Cache key fingerprinting improvements for observability**: truncated cache key (up to 48 characters) with the query string removed, useful for diagnosing why a specific request missed. Optionally with a short non-reversible tag (`q=<16 hex chars>`), and if the base itself had to be truncated, a second tag (`h=<16 hex chars>`).
- **Cache metrics improvements**: cache decision reasons are now attached to access log entries and cache metrics.

#### Forwarded auth

- **Forwarded auth `X-Real-IP` header**: added `X-Real-IP` header to forwarded auth requests, with same value as reverse-proxied requests.

### Fixed

#### Configuration

- **Empty configuration validation**: added a check for empty configurations (no ports, no global directives/matchers) to return an error instead of silently starting.
- **Protocol + IP + port host block split fix**: previously, the protocol+IP+port combination was not properly split when used as a host block (for example, `http 127.0.0.1:18081` lead to two host blocks: `http 127` and `0.0.1:18081`).

#### HTTP server core

- **`request.uri` interpolation fix**: previously, `request.uri` interpolation included the full request URL, including the `http`/`https` scheme and hostname. This had been changed to only include the path and query string.
- **HTTP status code for overlong paths**: previously, overlong file paths led to 500 Internal Server Error status code to be returned. This has been changed to return 400 Bad Request instead.

#### Logging

- **Reduced startup logs**: removed multiple startup logs for various features to reduce noise in the logs.

#### Static file serving

- **Static file serving symlink settings fix**: previously, symlink mode (follow or not) was not properly respected when serving precompressed static files.

#### TLS

- **Certificate and private key mismatch fix**: previously, when a certificate and private key did not match for a given host, this was silently allowed. This has been changed to error out on the startup of the server.

## Ferron 3.0.0-beta.10

**Released in August 27, 2026**

### Breaking changes

#### HTTP server core

- **Linear-time regular expression engine**: The regular expression engine used by Ferron has been replaced by one using a linear-time algorithm, which means that backtracking regex patterns are no longer supported. This change was made to avoid potential ReDoS and catastrophic backtracking issues. If you are using syntax such as `(?= ...)`, `(?! ...)`, `(?<= ...)`, `(?<! ...)`, or `\1`, you need to rewrite the regexes.
- **Symlink following disable by default for webroots**: following symlinks during static file resolution from webroot is now disabled by default for symlink attack prevention. Check if web application uses symlinks (if it uses, use `disable_symlinks false` or a similar setting).

#### Automatic TLS

- **DNS provider support reduced**: The DNS provider support for automatic TLS DNS-01 challenge has been reduced to a minimal set of providers, to keep Ferron lightweight and lean. Supported providers are `rfc2136`, `route53`, `bunny`, `digitalocean`, `cloudflare`, `dnsimple`, `googlecloud`, `ovh`, `spaceship`, `porkbun`, and `desec`.

#### Configuration

- **`enabled true` no longer effective**: `tls { ocsp { enabled true } }` and `basic_auth { brute_force_protection { enabled true } }` are no longer effective and are replaced with `tls { ocsp }` and `basic_auth { brute_force_protection }` respectively, to improve consistency across configuration directives.

### Added

#### CLI utilities

- **`ferron-passwd --stdin`**: `ferron-passwd` can now read passwords from the standard input when not using TTY. Passwords should be one per line.

#### HTTP server core

- **Unix domain socket listeners (Unix only)**: added support for listening on Unix sockets for HTTP server, which can be configured using global `unix` directive. If Unix sockets are configured, Ferron disables TCP and QUIC listeners.
- **Support for h2c listeners**: added support for h2c (HTTP/2 cleartext) listeners on top of the existing HTTP/1 and HTTP/2 implementations.

#### Reverse proxy

- **Same-upstream retries**: new `max_retries_per_upstream <count>` directive controls how many times the proxy retries the same upstream on a transport or connection failure before it falls back to another backend via `retry_connection`. The retry applies only to idempotent requests with a replayable body and, when `retry_budget` is enabled, each same-upstream retry consumes a retry-budget token. Default: `max_retries_per_upstream 1`.

#### DNS / Automatic TLS

- **`command` DNS provider (external hook)**: the new `dns-command` module provides a `command` DNS provider for the ACME DNS-01 challenge. It runs an external program for each record change, passing the record details through environment variables (`FERRON_DNS_ACTION`, `FERRON_DNS_DOMAIN`, `FERRON_DNS_RECORD_TYPE`, `FERRON_DNS_RECORD_VALUE`, `FERRON_DNS_RECORD_TTL`). The program must exit `0` on success. Configure with `provider command` and the `command` directive (with optional `min_ttl`, default `60`). This delegates DNS updates to any DNS server or automation that Ferron does not support natively.

#### Observability

- **Baggage key promotion for StatsD**: the `observability-statsd` module now supports the `baggage` directive, which promotes W3C Baggage keys into DogStatsD tags (requires `datadog` mode). This matches the existing OTLP and Prometheus baggage promotion support.

### Changed

#### HTTP canary

- **Persistent affinity cookie by default**: the `canary` module now writes a persistent affinity cookie (7-day `Max-Age`, `HttpOnly`, `SameSite=Lax`) when `set_cookie` is enabled, instead of a browser-session cookie. A new `cookie` block lets you configure the cookie lifetime and attributes (`ttl`, `path`, `domain`, `secure`, `httponly`, `samesite`), matching the HTTP proxy's affinity cookie settings.

#### HTTP server core

- **HTTP/3 enabled by default**: HTTP/3 is now enabled by default in Ferron, as it's also no longer declared experimental (it was declared such, because the previous HTTP/3 implementation, `h3`, was declared experimental as well).
- **Interpolations allowed in static error page paths**: interpolations are now supported in static error page paths served by the HTTP server, allowing for using them with A/B testing.

#### Observability

- **Server and client port in error logs**: the `client.port` and `server.port` attributes are now included in error log messages, so you can easily identify which client and server ports are involved in a given error.
- **Baggage key promotion max cap more effective**: when baggage values exceed the maximum distinct value cap, they are dropped instead of being hashed (cardinality would be the same when hashed, except for hash collisions, so hashing would be ineffective).

#### Reverse proxy

- **HTTP error resilience**: when a backend fails while HTTP request is sent, if the request method is idempotent and body is not sent yet, Ferron will retry the request instead of bailing out.

### Fixed

#### HTTP cache

- **HTTP cache `Vary` correctness fix**: a bug introduced in Ferron 3.0.0-beta.9 led to some header names in `Vary` header values (`If-Match`, `If-Modified-Since`, `If-None-Match`, `If-Range`, `If-Unmodified-Since`, `Range`) being ignored by the cache, which might lead to wrong 304 responses being served. This has been fixed to properly handle these headers in `Vary` values.

#### HTTP server core

- **Configured HTTP responses after HTTP -> HTTPS redirects**: HTTP responses configured to be served after the `https_redirect` stage will now only be served after a successful HTTP-to-HTTPS redirection. This ensures that these responses are not served before the client is redirected, which could lead to unexpected behavior or security issues.
- **Webroots with interpolations in URL rewrites**: webroot paths can now contain string interpolations when using with URL rewrite rules.
- **Less QUIC packet loss and retransmissions**: previously, QUIC packet loss and retransmissions were higher due to improper routing of packets by the QUIC transport. This has been fixed to improve packet routing (via IP hashing when initializing and connection ID hashing later on) and reduce packet loss.
- **HTTP/3 stream reset errors fixed with curl**: fixed `curl: (18) HTTP/3 stream 0 reset by server (error 0x0 unknown)` on `curl` for HTTP/3 in underlying HTTP server library used by Ferron. ([GitHub issue](https://github.com/ferronweb/ferron/issues/887))
- **IPv4 host blocks never matching**: fixed IPv4 host never matching due to IP address canonicalization issues and IPv4-mapped IPv6 addresses.
- **Best practice diagnostics for `location` blocks**: the best practice diagnostics for `location` blocks with duplicate pathnames are now emitted correctly.

#### Configuration

- **Stray `}` fix**: earlier, stray `}` characters in `ferron.conf` files could cause an infinite loop. These are now properly handled by erroring out.

#### Admin API

- **Improved config redaction**: `users` subdirective used by HTTP basic auth functionality is now redacted properly in the config JSON output.

#### TLS

- **Local TLS with ALPN + OCSP**: local TLS now supports ALPN and OCSP stapling properly, for HTTP/2 to work properly.
- **OCSP stapling verification fix for some CAs**: OCSP stapling verification now works properly for some CAs that have non-standard DER encoding of `tbsResponseData` (like Actalis).

#### Observability and tracing

- **High-cardinality metric removed**: the `ferron.proxy.lb.selections` with high-cardinality `ferron.proxy.lb.score` attribute has been removed to prevent exhaustion of metric storage.

#### Forward proxy

- **Fixed `deny_ips` bypass using non-canonical IP representations**: previously, `deny_ips` could be bypassed using non-canonical IP address representations (such as `0x7f.0.0.1` or `2130706433`). This has been fixed to normalize the IP addresses first.

#### Static file serving

- **Ranges beyond the end correctness**: the server now returns `416 Range Not Satisfiable` when a range request start exceeds the available content length.

## Ferron 3.0.0-beta.9

**Released in August 16, 2026**

### Added

#### CLI

- **`ferron directives` subcommand**: new CLI subcommand that prints every registered configuration directive as structured JSON, grouped by section. Useful for tooling, editor integrations, and inspecting the directive schema of the running binary.
- **FIPS build indication**: a build compiled with the `fips` feature prints `This build is configured to use FIPS-certified cryptography.` in its version output.

#### Build & packaging

- **FIPS-certified cryptography builds**: the `fips` Cargo feature enables FIPS-certified cryptography via AWS-LC and rustls. When enabled, OCSP stapling, TLS cipher suites and key exchange groups are restricted to FIPS-approved algorithms, and HTTP basic auth password verification supports only PBKDF2 (Argon2 and scrypt hashes are rejected). You can enable the feature with `cargo build --features=fips`, or through the build tooling: `just build fips=true`, `cross-build/build.sh --fips`, the `FIPS=1` Docker build argument, and the FIPS packaging scripts for archive, Debian, RPM, and Windows installer artifacts. FIPS artifacts are named with a `+fips` suffix (for example, `ferron+fips-<version>-<target>.tar.gz`), and FIPS Docker images use the `-fips` tag suffix.
- **SBOMs for release archives**: every release now ships a software bill of materials (SBOM) archive next to the binary archives, named `ferron-<version>-<target>-sbom.tar.gz` (or `.zip` for Windows). Each archive contains CycloneDX documents in JSON and XML format that list the third-party Rust crates compiled into the binaries. FIPS releases ship matching SBOM archives with the `+fips` suffix. You can generate SBOMs locally with `just package-sbom <target> [fips=true]`.

#### Observability & tracing

- **Configuration drift hints**: new `ferron.admin.config_drift` Gauge metric and `config_drift` / `config_drift_hints_enabled` fields on the `/status` Admin API endpoint detect when configuration source files have changed on disk but have not been reloaded. Drift is detected via periodic lightweight mtime comparison (no re-parsing). Enabled by default; disable with `drift_hints false` in config adapter params (e.g., `--config-params "drift_hints=false"`). A warn-level log is emitted when drift is detected, and an info-level log when drift resolves after reload.
- **StatsD metrics export**: new `provider statsd` in `observability` blocks sends Ferron metrics to a StatsD server over UDP, with `host`, `port` (default `127.0.0.1:8125`), `prefix`, and `datadog` directives. The optional `datadog true` toggle enables DogStatsD extensions: metric tags rendered from metric attributes (and control-plane metadata) and the `h` histogram type. Without it, histograms are sent as `ms` timers (with seconds-to-milliseconds conversion). The `prefix` directive prepends a namespace to every metric name (e.g., `myapp.ferron.http.server.request_count:1|c`). Each metric event is sent as a separate UDP datagram. (`observability-statsd`)
- **OTLP metric exemplars**: the OTLP observability sink now supports exemplar attachments on metric data points, allowing the last sampled value to be attached as an exemplar. This allows for better trace correlation and debugging by attaching relevant historical context. Previously, this wasn't supported due to OpenTelemetry SDK limitations, but the limitation was removed by replacing OpenTelemetry SDK with a custom OTLP exporter implementation.
- **OTLP export batching tuning**: the `logs` and `traces` OTLP signal sub-blocks now accept `export_interval <duration>` and `export_batch_size <number>`, and the `metrics` sub-block accepts `read_interval <duration>`. This controls how often partially full batches flush and how many finished items trigger an export.
- **OTLP gzip compression**: the `logs`, `metrics`, and `traces` OTLP signal sub-blocks now accept `gzip [bool]` (default `false`). When enabled, export requests are compressed with gzip (HTTP `Content-Encoding: gzip`, gRPC gzip compression).
- **OTLP exemplar toggle**: the `metrics` sub-block now accepts `exemplars [bool]` (default `true`). Set it to `false` to stop attaching the last sampled measurement per series as an exemplar.
- **OTLP native histogram toggle**: the `metrics` sub-block now accepts `native_histograms [bool]` (default `true`). Set it to `false` to aggregate histograms with explicit bucket boundaries instead of the exponential layout.
- **Variable interpolation in log filenames**: the `access_log` and `error_log` directives now support `{{variable}}` interpolation in file paths. Access log filenames use the `accesslog.` prefix (e.g. `{{accesslog.header_host}}`) and resolve against access log event fields. Application log filenames use the `log.` prefix (e.g. `{{log.level}}`, `{{log.error.type}}`) and resolve against log event attributes. Environment variables are also available via the `env.` prefix. This enables use cases like per-host access logs (`access_log /var/log/ferron/{{accesslog.header_host}}/access.log`). ([GitHub issue](https://github.com/ferronweb/ferron/issues/442))

#### HTTP server core

- **Variable interpolation in map results**: variable interpolations (`{{name}}`) in map result values are now resolved at runtime.
- **`request.uri.query.<param>` variables**: the `request.uri.query.<param>` variables are now available for string interpolations, so to not manually create a regular expression for extracting query parameter value from a query string.
- **`request.cookie.<name>` variables**: the `request.cookie.<name>` variables are now available for string interpolations, so to not manually extract cookie values from the request.
- **CORS origin interpolations**: CORS origin values can now be interpolated using `{{name}}` variable syntax (previously they were declared invalid).
- **Request `Cache-Control` directives**: Ferron now honors the RFC 9111 §5.2.1 request directives on cache lookups. `max-age=<n>` and `min-fresh=<n>` revalidate a stored response that does not satisfy the requested freshness window, and `only-if-cached` returns `504 Gateway Timeout` on a miss instead of contacting the origin. `no-transform` is accepted and has no effect. `no-cache` (and `Pragma: no-cache`) already forced revalidation; `no-store` already bypassed the cache.
- **Canary deployments without a reverse proxy**: new `canary` directive (`http-canary`) assigns each request a weighted variant with consistent-hash sticky affinity, for canary rollouts and A/B testing of static content. Affinity is `ip` by default and can be based on a cookie, a request header, or a built-in request variable (`hash`). With the `set_cookie` sub-directive, Ferron generates a random sticky key and writes it to the affinity cookie itself when the request has none, so assignments survive client IP changes without help from the web application. Variants are exposed as `canary.variant`, `canary.weight`, and `canary.key` variables, so a document root like `root "/srv/www/{{canary.variant}}"` serves each variant its own content. Weights and variant lists can change on reload; clients near variant boundaries may move, other clients keep their variant. Observability includes the `ferron.canary.requests` counter (with `ferron.canary.name` and `ferron.canary.variant` attributes), span attributes on the `ferron.stage.canary` span, and the `ferron.canary.variant` custom access log field. (`http-canary`)
- **HTTP/3 protocol configuration directives**: added several new `h3_*` subdirectives in `http` directive for fine-tuning HTTP/3 protocol configuration.

#### HTTP caching

- **On-disk cache persistence**: the HTTP cache can now survive process restarts. Set `persist <dir>` in a cache block to write cache mutations to a journal and periodic snapshots under `<dir>/<zone>`. On startup, Ferron replays the snapshot and journal back into memory. `persist_interval <duration>` (default `30s`, minimum `1s`) controls how often Ferron flushes queued mutations. By default only public entries are persisted; `persist_private` opts into persisting private entries. Deletions are always persisted. The persistence directory is single-process only — do not share it between instances. A SIGHUP config reload does not touch the on-disk cache.

### Changed

#### HTTP server core

- **PGO for GNU/Linux and some Linux with musl**: PGO (profiled-guided optimization) is now enabled for GNU/Linux targets and some Linux targets with musl libc (64-bit x86, ARM64), for pre-built Ferron binaries. This mainly improves tail (p90/p99/max) latency for web requests.
- **`.ferron` file extension**: `.ferron` files are now supported as an alternative to `.conf` (which is a generic file extension) files for configuration ([GitHub issue](https://github.com/ferronweb/ferron/issues/838)).
- **Panic hook improvements**: panic hook has been simplified (removing backtraces that are likely unhelpful), and it now logs the Ferron version and build target.
- **HTTP/2 and HTTP/3 implementations**: HTTP/2 and HTTP/3 functionality in Ferron now depends on `vibeio-http`'s in-house protocol implementations instead of `h2` and `h3` from Hyperium. New HTTP/2 implementation features higher space savings for headers (~95%, versus ~91% with the previous implementation for a "Hello World" application), while new HTTP/3 implementation features improved protocol compliance (47/49 on `h3spec`, versus 44/49 with the previous implementation).
- **QUIC performance optimizations**: QUIC "endpoints" are now per-thread instead of single-threaded, improving throughput and tail (p90, p99) latency for HTTP/3 requests.

#### Observability & tracing

- **Non-existent directory handling for log files**: when a log file path contains a non-existent parent directory, Ferron now creates it automatically before writing to the log file.

#### Configuration validation

- **Diagnostic span location improvements**: diagnostic span location in error messages is now more accurate, showing the exact line and column where the error occurred in the configuration file.

#### Container images

- **"Slim" Debian-based Docker images**: `ferronserver/ferron:3-debian` (and other Debian-base image tags) now are based on a "slim" variant of Debian instead of the full Debian image, making the image smaller and removing unnecessary packages. The slim variant is still compatible with the full Debian image, so it should not break existing deployments.

#### Access control

- **Interpolated strings as password hashes (HTTP basic auth)**: interpolated strings can now be used as password hashes for HTTP basic authentication (for example when moving from a static password to an environment variable).
- **Password hashing backends for HTTP basic auth**: password verification no longer depends on the `password-auth` crate. PBKDF2 verification now uses aws-lc-rs, scrypt uses AWS-LC (`EVP_PBE_scrypt`), and Argon2 uses argon2-rs (the Argon2 C reference implementation) with constant-time comparison. Newly supported hash formats: `$pbkdf2-sha384$` and `$pbkdf2-sha512$`. Base64 salt and hash fields now accept both padded and unpadded encodings. PBKDF2 hashes accept a bare iteration count (`$pbkdf2-sha256$600000$...`) or the PHC parameter form (`$pbkdf2-sha256$i=600000,l=32$...`).

### Fixed

#### HTTP server core

- **Trailing slash redirects**: trailing slash redirection logic now correctly handle index files (e.g., `index.html`) and redirects to the correct URL (with trailing slash) rather than serving two URLs (both with and without trailing slash)
- **Connection accept fix for `poll`**: previously, connections at TCP listeners (including HTTP/1.x and HTTP/2) accepted only a single connection when using `poll` (not `epoll`), stalling afterwards. This has been fixed to be able to accept multiple connections (see [`vibeio` changelog](https://github.com/ferronweb/vibeio/blob/main/CHANGELOG.md#vibeio-0217)).
- **HTTP/2 host header handling correctness**: previously, if both `host` and `:authority` HTTP/2 headers were present, the web server would return a 400 error, which might not be correct according to the HTTP/2 specification (RFC 9113, section 8.3.1). This has been fixed to override `Host` header value with `:authority` header value instead of appending a new value.
- **Symlink ownership check**: previously, symlink ownership check (`disable_symlinks if_not_owner`) was effectively a stub that effectively disabled all symlinks. This has been replaced with a proper implementation.
- **Conflicting Alt-Svc headers for HTTP/3**: the server now rewrites Alt-Svc header values to remove conflicting HTTP/3 port definitions.

#### HTTP caching

- **RFC 9111 compliance**: updated freshness lifetime precedence, 304 revalidation header merging, `must-revalidate` handling, `no-cache="field-names"` support, and `206 Partial Content` cacheability to align with RFC 9111.
- **Cache key & scope**: cache keys now use resolved vhosts, normalize whitespace/sorting in `Vary` values, and exclude client IPs for private responses. Added cardinality bounds for private keys and query string stripping from fingerprints to prevent cache fragmentation and information leakage.
- **Purge & security**: scoped `PURGE` requests to requesting hosts, added constant-time `X-Purge-Secret` authentication for propagated purges, and ensured `Set-Cookie` headers are never stored verbatim.
- **SWR & performance**: improved `stale-while-revalidate` with SWR leader fresh response delivery, singleflight coalescing with timeouts, and throttled expired-entry sweeps.
- **Request handling**: `no-store` requests now serve fresh entries (but don't store), hop-by-hop headers are stripped, and fresh hits now answer client conditionals (e.g., `If-None-Match`) with local 304s.
- **Metrics & diagnostics**: corrected `Cache-Status` labels for `stale-if-error` and fixed double-counting in cache request metrics.

#### Observability

- **OTLP gRPC `no_verification` TLS handshake**: previously, when an OTLP gRPC endpoint was configured with `no_verification true` and used HTTPS, TLS handshakes failed because the custom certificate verifier rejected TLS 1.2/1.3 handshake signatures. This has been fixed to return assertion-based verification results (matching the HTTP exporter behavior).
- **`ferron.ocsp.stapling.hit_total` metric emission fix**: previously, the `ferron.ocsp.stapling.hit_total` metric emission didn't function at all. It has been fixed to emit the metric to global observability sinks correctly.
- **ACME TLS resolution errors**: previously, TLS resolution errors were always logged into the console when using automatic TLS via ACME. This has been changed to log them into configured observability sinks.
- **Spurious abrupt connection termination error logs**: earlier, some abrupt connections termination log were logged (`Reverse proxy: HTTP upgrade tunneling failed: peer closed connection without sending TLS close_notify: https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#unexpected-eof`), even if the connection was idle. This has been fixed along with an update to the HTTP server library used by Ferron (see [`vibeio-http` changelog](https://github.com/ferronweb/vibeio-http/blob/main/CHANGELOG.md#vibeio-http-035)).

#### Configuration validation

- **JSON configuration parse error reporting**: previously, configuration parse errors were reported using human-readable error messages (even if the `--json` flag was used). This has been fixed to report parse errors in JSON when configured to do so.

#### Reverse proxy

- **Config reload cleanup**: on configuration reload, old reverse proxy health check probe tasks are now aborted and per-config caches (resolved upstreams, retry budgets, unhealthy backend counters) are invalidated. Previously these accumulated on every reload, leaking background tasks and memory.
- **Upstream resolution cache fix** - in earlier versions of Ferron 3 beta, stale upstream resolution cache (with infinite TTL) could have caused upstream connection errors, due to drift between cached state and actual DNS state. This has been fixed by removing the infinite-TTL internal upstream resolution cache.
- **`X-Forwarded-For` and `Forwarded` header value fix**: previously, `X-Forwarded-For` and `Forwarded` header values were truncated to 256 bytes maximum, which could lead to incorrect (or even malformed) client IP values in the proxy request. This has been fixed to set the header values correctly without truncation.

#### Static file serving

- **`Range` request correctness**: previously, weak ETags were included with `206 Partial Content` responses (and some other responses with `Range` request header), which is a violation of HTTP spec (RFC 7232, RFC 7233). This has been fixed to remove ETags from responses to range requests.

#### CORS

- **CORS `Vary` header correctness** - previously, if response `Vary` header was set upstream, it would be overwritten by `Vary: origin` header, which might lead to incorrect caching. This has been fixed to append `origin` to the list of header names in `Vary` header value instead.
- **CORS `Vary: Origin` header**: the `Vary: Origin` header is now always added to CORS responses (instead of selectively).
- **CORS `Origin` request header fix**: previously, if `cors` directive contained non-`*` origin, Ferron didn't add CORS headers at all. This has been fixed to add CORS headers for non-`*` origins as well.

#### CLI utilities

- **`ferron-fmt` duration string formatting fix**: previously, `ferron-fmt` formatted short duration strings (like `1s`) without quotes, which caused subsequent parse errors. This has been fixed to always quote this kind of strings.

## Ferron 3.0.0-beta.8

**Released in July 15, 2026**

### Breaking changes

#### Configuration format

- **Invalid escape sequences in quoted strings are now parse errors** — previously, unknown escape sequences (e.g., `\z`, `\$`) were silently passed through. They now produce a lexer error. Use raw string literals (`r"..."`) if you need literal backslashes in values (e.g., regex patterns).

### Added

#### Configuration format

- **Raw string literals** — new `r"..."` syntax for strings with no escape processing. Raw strings are ideal for regex patterns where backslashes should be treated literally (e.g., `r"^/api/v1(?:/|$)"` instead of `"^/api/v1(?:/|$)"`). Raw strings do not support interpolation.
- **Line continuation** — a backslash (`\`) at the end of a line joins it with the next line, allowing long directives to be split across multiple lines (e.g., `proxy http://localhost:3000 \` followed by `http://localhost:3001`).
- **Semicolons as optional delimiters** — semicolons (`;`) can now appear between statements and between host patterns as optional delimiters, providing compatibility with tools that generate semicolon-terminated output.

### Changed

#### Configuration format

- **Idiomatic configuration style** — documentation now uses the new ferronconf idiomatic style: bare strings without quotes, bare boolean flags (e.g., `io_uring` instead of `io_uring true`), raw string literals for regex patterns (`r"..."`), and consistent 4-space indentation.
- **Expanded bare string character set** — bare strings now accept `.`, `:`, `*`, `-`, `+`, `/`, `%`, `&`, `?`, `@` directly without quoting, reducing the need for quoted strings in directive values.

#### Default pages

- **Redesigned default error and directory listing pages** — the built-in error pages and static directory listings have been redesigned to match new Ferron 3 branding (see <https://ferron.sh/blog/ferron-new-look>). The installation landing page (`wwwroot`) has also been refreshed to match.

### Fixed

#### Configuration validation

- **Duplicate `observability` block warning fix** — fixed duplicate `observability` block warnings (they're now only displayed once) for `ferron doctor`.

## Ferron 3.0.0-beta.7

**Released in July 11, 2026**

### Added

#### Observability & tracing

- **Prometheus native histogram support** — the Prometheus observability backend now supports OpenMetrics native histograms alongside classic bucket histograms. Enable with `endpoint_native_histograms true` in the `observability.prometheus` block. Native histograms are only available in protobuf format; the text format continues to expose classic bucket histograms. Note that native histograms and exemplars are mutually exclusive for histograms — when native histograms are enabled, histogram exemplars are disabled.
- **Prometheus metric exemplars** — the Prometheus observability backend now emits OpenMetrics exemplars on counter and histogram metrics when request trace context is available. Each exemplar carries the `trace_id` and `span_id` of the request that triggered the observation, enabling direct correlation between metric spikes and distributed trace flame graphs in compatible observability backends (Grafana, Prometheus 2.23+). Exemplars are enabled by default for counters. For histograms, exemplars are active only when `endpoint_native_histograms` is `false` (the default), since native histograms and exemplars are mutually exclusive.
- **Configuration content hash** — new `ferron.admin.config_mtime` Gauge metric and `config_file_hash` / `config_file_mtime` fields on the `/status` Admin API endpoint expose the xxh3 content hash and last-modified time of the loaded configuration files. This enables rapid cluster-wide drift detection via a single PromQL query checking for hash mismatch across instances.
- **DNS cache TTL remaining gauge** — new `ferron.proxy.dns.cache_ttl_remaining_seconds` Gauge metric exposes aggregated remaining TTL for DNS cache entries (`min`, `max`, `avg` aggregation via `aggregation` attribute). A companion `ferron.proxy.dns.cache_entries` Gauge tracks the number of active cache entries. This allows operators to alert on impending DNS record expiration before backend connections break.
- **Pool connection limit metrics** — the `ferron.proxy.pool.local_limit` and `ferron.proxy.pool.global_limit` pool metrics are now available for monitoring connection pool usage.
- **Method and idempotency labels on retry metrics** — the `ferron.proxy.retry.count` Counter and `ferron.proxy.retry.final` Gauge now include `http.request.method` (categorized: `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`, `CONNECT`, `TRACE`, `_other`) and `ferron.proxy.method_idempotent` (bool per RFC 9110 §9.2.2) labels, enabling zero-delay alerting on non-idempotent retry anomalies that indicate potential state corruption.
- **Selected backends per request metric** — the `ferron.proxy.backends.selected_per_request` Counter metric is now emitted for every proxied request, with `backend_url` and `backend_unix_path` attributes. This allows operators to see traffic amplification effects when multiple backends are selected for a single request.

#### Security

- **Rate limit throttling** — the `rate_limit` directive now supports a `throttle` subdirective that allows rate-limited requests to be delayed instead of rejected. When enabled, requests exceeding the configured rate limit are queued before being processed. This reduces the likelihood of client-side errors and improves user experience during temporary traffic spikes.

#### Reverse proxying

- **Token-bucket retry budget** — the new `retry_budget` directive implements a token-bucket-based retry budget that limits retries to a configurable fraction of steady-state traffic. When enabled alongside `retry_connection true`, retries consume tokens from a shared pool that is replenished by successful requests. If the retry budget is exhausted, further retries are refused and the request immediately returns `503 Service Unavailable`, preventing cascading retry storms from amplifying backend failures into a self-inflicted DDoS. Supports `max_retry_rate` (default: 10%), `max_tokens` (default: 10), and `refill_rate` (default: 2.0 tokens/sec) subdirectives. New metrics: `ferron.proxy.retry.budget_exhausted` (Counter) and `ferron.proxy.retry.budget_tokens_available` (Gauge).

#### HTTP server core

- **JSON error responses** — the new `json_errors` directive in the `http-jsonerror` module enables structured JSON error responses for HTTP 4xx/5xx errors. Supports both RFC 9457 `application/problem+json` (with `type`, `title`, `status`, `detail`, and optional `trace_id` fields) and simple `application/json` output formats. The `type` URI is configurable (default: `about:blank`), with support for `{status}` placeholder substitution (e.g., `https://http.dev/{status}`). Use `location /api { json_errors true }` to scope JSON errors to REST API endpoints. (`http-jsonerror`)
- **Client certificate common name variable** — the `mtls.cn` variable is now available for interpolations in the server configuration, allowing to use the client certificate's common name in routing rules and conditionals.
- **HTTP error page placeholders** — custom error page files now support optional placeholder substitution. Enable with `error_page_placeholders true`; the `{{trace.id}}` and `{{trace.spanid}}` placeholders are then replaced with the current request's trace ID and span ID before the page is served. Substitution reads the file into memory, bypassing the zerocopy/sendfile optimization for those responses.
- **Static file resolution tracing** — the file resolution process now emits a dedicated `ferron.pipeline.file_resolve` trace span with `ferron.file_resolve.request_path`, `ferron.file_resolve.root_path`, `ferron.file_resolve.outcome`, and `ferron.file_resolve.resolved_path` (success) or `ferron.file_resolve.last_candidate_path` (error) attributes. Resolution error paths (403 Forbidden, 400 Bad Request) now include `ferron.file_resolve.*` fields in access logs, replacing the previous "black box" behavior where the file resolution process produced no observability signals. Directory listings now emit `dir_path` trace span and access log attributes, and contribute to the `ferron.static.responses` counter metric with `ferron.static.outcome` values `"listing"`, `"listing_disabled"`, `"method_not_allowed"`, or `"options"`.

### Changed

#### Default pages

- **Redesigned default error and directory listing pages** — the built-in error pages and static directory listings have been redesigned with a modern, minimal, neutral style (system fonts, subtle accent gradient, responsive layout, and automatic light/dark mode). All styling remains inlined with no external assets. Default error pages now display the request's trace ID when trace context is available, improving debuggability. The installation landing page (`wwwroot`) has also been refreshed to match.

#### HTTP caching

- **Unified cache eviction log summaries** — the cache eviction log summaries are now unified to not include eviction reasons (they're already in log attributes).

#### Observability & tracing

- **Prometheus text format content-type** — the Prometheus text endpoint now serves `application/openmetrics-text; version=1.0.0` instead of `text/plain; version=0.0.4`, matching the OpenMetrics specification used by prometheus-client. Prometheus scrapers that do not support OpenMetrics content negotiation may need to be updated.
- **Native exponential histograms for OTLP latency metrics** — all OTLP histogram metrics now use Base2 Exponential Histograms instead of fixed linear buckets. This provides high-resolution percentile data across deep orders of magnitude (1ms to 100s), eliminating the need for manual bucket allocation and preserving tail-latency outliers that were previously masked by coarse bucketing. Affected metrics include `ferron.proxy.upstream.duration`, `ferron.proxy.pool.wait_time`, `ferron.proxy.tls.handshake_time`, `ferron.proxy.connect.latency`, `ferron.proxy.ttfb`, `http.server.request.duration`, and all other histogram instruments exported via OTLP.
- **QUIC client/server address logging** — QUIC connection error logs now include the client and server IP addresses, making it easier to trace connections and identify potential bottlenecks.
- **`stage.name` in traces renamed to `ferron.stage.name`** — renamed `stage.name` to `ferron.stage.name` traces to ensure consistency with other Ferron-specific attributes.

#### Reverse proxying

- **DNS thundering herd prevention** — the DNS resolver now uses a singleflight mechanism to prevent multiple concurrent DNS queries for the same hostname, reducing load on DNS servers and improving performance.
- **DNS resolution status metric attribute** — the `metrics_resolved_ip` directive now also emits a `ferron.proxy.dns_status` attribute on all proxy metrics and access logs when enabled. Values: `"resolved"` (DNS succeeded), `"nxdomain"` (domain not found), `"dns_error"` (other DNS failure), `"logical_dns"` (resolution deferred to connect time), `"static"` (DNS not applicable). This provides visibility into DNS resolution outcomes without requiring per-IP label explosion.

### Fixed

#### HTTP caching

- **Duplicate eviction metrics** — eviction metrics (and logs) were being emitted twice for cache hits, leading to incorrect metric values. This has been fixed.

#### Observability & tracing

- **Prometheus endpoint is no longer on-demand** — the Prometheus endpoint is now always available on the configured port, regardless of the number of active connections.
- **Reverse proxy metric naming consistency** — the `ferron.proxy.backend.excluded` metric name has been renamed to `ferron.proxy.backends.excluded` for consistency with other reverse proxy metrics.

## Ferron 3.0.0-beta.6

**Released in July 8, 2026**

### Added

#### Security

- **Admin API bearer token authentication** — the `admin` block now supports an `auth_token` directive for bearer token authentication on all admin API endpoints except `/health`. Clients must send `Authorization: Bearer <token>` header. The `/health` endpoint is exempt to allow load balancer and orchestrator probes.
- **Prometheus endpoint bearer token authentication** — the `observability.prometheus` block now supports an `endpoint_auth_token` directive for bearer token authentication on the `/metrics` scrape endpoint. Scrapers must send `Authorization: Bearer <token>` header.

#### Networking

- **Multipath TCP (MPTCP) support** — the `tcp` block now supports a `multipath` directive that enables Multipath TCP on the HTTP listener. MPTCP allows a single TCP connection to use multiple network interfaces simultaneously, improving throughput and connection resilience. When enabled, Ferron attempts to create an MPTCP socket; if the kernel does not support MPTCP or it is disabled, a warning is logged and the listener falls back to standard TCP. ([GitHub issue](https://github.com/ferronweb/ferron/issues/619))

#### Observability & tracing

- **Admin API request metrics** — the admin API now emits per-request metrics (`ferron.admin.request.duration`, `ferron.admin.request.count`) for all endpoints except `/health`, with `http.request.method`, `url.path`, and `http.response.status_code` attributes. A dedicated `ferron.admin.reload.count` counter tracks reload attempts.
- **Admin API structured logs** — the admin API now emits structured log events through the observability pipeline for config reloads (Info/Error) and config queries (Info). Health checks and status queries are not logged to avoid noise.
- **Prometheus scrape self-metrics** — the Prometheus endpoint now emits `ferron_prometheus_scrape_duration_seconds` (Histogram), `ferron_prometheus_scrape_total` (Counter), and `ferron_prometheus_scrape_errors_total` (Counter) for monitoring scrape performance.
- **Process identity in OTel resources** — the OTLP resource now automatically includes `process.pid` and `process.start_time` attributes, allowing observability backends to distinguish between concurrent and sequential process lifetimes. This prevents cumulative counters from adjacent process lifetimes from being visually interleaved in dashboards.
- **Status-code labels on cache store counters** — the `ferron.cache.stores` metric now includes an `http.response.status_code` attribute, allowing operators to directly query whether error responses are entering the cache layer without correlating timing across separate request and error series.
- **Cache key fingerprint in access logs** — the cache module now contributes a `ferron.cache.key_fingerprint` field to HTTP access log lines, containing a truncated representation of the cache key. This simplifies debugging why a specific request resulted in a cache miss.
- **Singleflight coalescing traceability in access logs** — the cache module now contributes `ferron.cache.coalesced` (bool) and `ferron.cache.coalesce_wait_duration_ms` (float) fields to HTTP access log lines, providing direct visibility into how long client requests are queuing inside the proxy during concurrent upstream revalidation.
- **Cache key components in OTel trace attributes** — the `ferron.stage.cache` span now includes `ferron.cache.key.uri`, `ferron.cache.key.method`, and `ferron.cache.key.evaluated_cookies` attributes, making trace flame graphs instantly diagnostic when evaluating hit-rate degradation caused by high-cardinality metadata variations.
- **Singleflight coordination metrics** — new `ferron.cache.coalesced_requests` (Counter) and `ferron.cache.singleflight_active_locks` (Gauge) metrics expose the efficiency of the request deduplication layer, providing visibility into how effectively singleflight handles concurrent thundering herds.
- **Eviction reason structured logs** — cache eviction events now emit debug-level structured log entries with `eviction.reason` (`ttl_expired` or `capacity_reached_lru`), `eviction.count`, and `ferron.cache.zone` attributes, providing precise eviction timelines alongside the existing cumulative metrics.
- **Cross-plane traceability** — the new `control_plane` directive allows embedding arbitrary key-value metadata and static OpenTelemetry span links in the server configuration at global, host, or location levels. Metadata values are automatically included as `ferron.control_plane.*` attributes on all observability signals (OTLP traces, logs, metrics, access logs) and as `[key=value]` prefixes in console and file logs. Span links establish causal relationships between control plane events and data plane traces without requiring a parent-child relationship. The most specific level wins (location > host > global), and metadata values support variable interpolation.

#### HTTP caching

- **`vary_cookies` directive** — the cache module now supports a `vary_cookies` directive that accepts an explicit list of cookie names for cache key differentiation. When set, only the listed cookies are included in the cache key, preventing high-entropy tracking or session cookies from fragmenting the cache and collapsing hit rates.

### Changed

#### Reverse proxy

- **`localhost` resolution in reverse proxy** — `localhost` is no longer exempt from STRICT_DNS-style DNS resolution; it is treated as a regular hostname and resolved via A and AAAA records.

### Fixed

#### Reverse proxy

- **Circuit breaker recording fix** — recent failures are now recorded correctly in the circuit breaker state, allowing circuit breaker logic to function as expected.

## Ferron 3.0.0-beta.5

**Released in July 5, 2026**

### Added

#### Security

- **Configurable symlink traversal protection** — the new `disable_symlinks` directive allows configuration of symlink handling during static file serving (`false`, `true`, or `if_not_owner` on Unix). When enabled, symlinks are detected without following them during path traversal, preventing symlink-based escape attacks from outside the configured webroot. Defaults to `false` for backward compatibility.
- **Error rate threshold** — the `abuse_protection` directive now supports an `error_rate_threshold` sub-directive that monitors HTTP response status codes. When a client triggers an abnormal number of configured error responses (e.g., 404, 403) within a time window, their IP is temporarily banned. This detects hostile scanning behavior such as probing for old vulnerabilities or non-existent plugin paths.

#### Observability & tracing

- **Per-host TLS handshake metrics** — new per-host metrics for TLS handshake duration (`ferron.tls.handshake.duration` histogram), handshake count (`ferron.tls.handshake.total` counter), and active connections (`ferron.tls.connections.active` up-down counter). Each metric carries `ferron.host`, `tls.protocol.version`, and `tls.cipher_suite` attributes, enabling per-host visibility into TLS performance and client compatibility.
- **TLS attributes on request traces** — the `ferron.request` root span now includes `tls.protocol.version` and `tls.cipher_suite` attributes for HTTPS connections, correlating TLS parameters with individual requests without requiring a separate TLS span.
- **Per-host OCSP metrics** — OCSP fetching metrics (`ferron.ocsp.fetches_total`, `ferron.ocsp.fetch_duration_seconds`) now include a `ferron.host` dimension, and a new `ferron.ocsp.stapling.hit_total` counter tracks per-request OCSP stapling outcomes per host.
- **Client and server IPs in error logs** — structured error logs for bad requests (400), request timeouts (408), TLS handshake failures, and TCP connection errors now include `client.address` and `server.address` attributes, enabling IP-based correlation and troubleshooting.
- **Load-balancer selection score metric** — new `ferron.proxy.lb.score` Gauge metric exposes the combined selection score used by the `two_random` and `p2c_ewma` load-balancing algorithms. For P2C-based algorithms, the two candidate scores compared during selection are captured and the winner's score is emitted per request. Lower scores indicate more preferred backends, enabling direct visibility into traffic distribution without manual TTFB correlation.
- **Upstream response truncation detection** — new `ferron.proxy.upstream.response_truncated` Counter metric and structured warning log detect when an upstream backend closes the response stream before the declared `Content-Length` bytes have been forwarded. The proxy tracks bytes received during body streaming and flags truncation when the stream ends prematurely. A structured warning log includes the backend URL, bytes received, and expected content length, enabling immediate visibility into backend issues that return partial responses with valid HTTP status codes. This does not capture response bodies; only the byte count and content length are tracked.
- **Latency-aware circuit breaker** — the `circuit_breaker` directive now supports an optional `latency_threshold` sub-directive. When configured, upstream responses exceeding this duration count as failures toward tripping the circuit, alongside transport failures and (optionally) `5xx` responses. This allows circuit breakers to eject pathologically slow backends that return successful status codes.
- **Circuit breaker flapping detection** — the `circuit_breaker` directive now supports `flapping_transitions` and `flapping_window` sub-directives for detecting rapidly oscillating upstream backends. When an upstream transitions between circuit breaker states more than `flapping_transitions` times (default: 3) within `flapping_window` (default: `10s`), a single warning log is emitted and the `ferron.proxy.circuit.flapping` Gauge metric is set to 1. Individual transition logs are suppressed while the upstream is flapping. When transitions stabilize, a recovery log is emitted and the metric resets to 0.
- **Circuit breaker slow-start** — the `circuit_breaker` directive now supports a `slow_start` duration sub-directive. When a backend transitions from half-open to closed (recovers), the load balancer applies a temporary virtual connection penalty that linearly decays over the configured duration (e.g., `slow_start 10s`), preventing thundering herd by preventing the recovered backend from being immediately overwhelmed with new connections.
- **Configurable metric cardinality control** — the `metrics_resolved_ip` directive (default: `false`) controls whether `ferron.proxy.backend_resolved_ip` is included in proxy metrics attributes. When disabled, metrics identify backends only by their configured URL, keeping cardinality low for environments with ephemeral IP addresses (e.g., Kubernetes). When enabled, each resolved IP becomes a distinct metric label value. This replaces the previous behavior of always emitting resolved IPs, which could cause cardinality explosion.

#### Reverse proxy

- **Weighted load balancing for all algorithms** — `random`, `two_random`, and `p2c_ewma` now support per-upstream `weight` directives for proportional traffic distribution, joining `round_robin` and `least_conn`. Higher weight values receive proportionally more requests across all five load balancing algorithms and session affinity.
- **Priority-based failover** — backends can now be assigned numeric priority values to implement tiered failover. Lower values indicate higher priority. When all backends in a tier are unavailable, the next tier is used as a fallback. SRV upstreams support priority via an additive offset applied to DNS SRV priorities.
- **SRV native weight support** — DNS SRV record weights are now used for weighted load balancing within priority tiers. Each backend's effective weight is `dns_weight × config_weight`. The config `weight` subdirective acts as a multiplier on top of DNS weights.
- **Strict DNS (A/AAAA) resolution** — static upstreams with hostnames now resolve A/AAAA records via Hickory DNS by default, creating a separate backend per resolved IP for per-IP load balancing, circuit breaking, and health checking. IP literals, `localhost`, Unix sockets, and `logical_dns true` upstreams are unaffected. Use `dns_servers` to specify custom resolver IPs.
- **DNS result caching** — resolved DNS results for both strict DNS (A/AAAA) and SRV upstreams are cached in memory with TTL-based expiry derived from the DNS response TTL. This avoids redundant DNS resolution and lock contention for high-traffic hostnames. Cache entries expire based on the minimum TTL from the DNS response records, with a 30-second fallback when no TTL is available.
- **HTTP upstream connection timeout** — the `connection_timeout` subdirective is now available for all upstreams, allowing configuration of the maximum time to establish a TCP connection to a backend. This prevents long hangs when backends are unreachable or slow to accept connections.
- **Health check logging** — health check initialization logs now include the HTTP method and URI in the log output, making it easier to debug and understand which health checks are being performed.
- **Upstream circuit transition logging** — circuit breaker state transitions (open/half-open/closed) now log the upstream address and duration of the open circuit, making it easier to diagnose and troubleshoot circuit breaker behavior.

#### Observability & tracing

- **Per-stage span attributes** — all HTTP pipeline stages now emit stage-specific span attributes on their `ferron.stage.<name>` spans, enabling detailed flame graph analysis without requiring metric export. Each module's per-stage span carries module-specific context such as upstream backend URLs, cache results, rate limit decisions, authentication outcomes, and response status codes. See each module's documentation for the full list of attributes and the [tracing reference](/docs/configuration/observability/tracing#per-stage-spans).
- **Upstream state in client traces** — the `ferron.stage.reverse_proxy` span now includes upstream runtime state attributes (`ferron.proxy.upstream.circuit_state`, `ferron.proxy.upstream.is_flapping`, `ferron.proxy.upstream.health_status`, `ferron.proxy.upstream.consecutive_failures`, `ferron.proxy.upstream.active_connections`) correlating the selected backend's health, circuit breaker, and connection state with individual client requests for OTLP trace debugging.
- **Resolved IP address attributes** — reverse proxy metrics now include resolved IP addresses when strict DNS (A/AAAA) resolution is enabled. The `connect_to` field of `UpstreamInner` is exposed as `ferron.proxy.backend_resolved_ip` metric attribute for all backend-related metrics, allowing observability of the actual IP addresses backends are connected to. This complements existing `backend_url` and `backend_unix_path` attributes.
- **Module-injected access log fields** — all HTTP pipeline modules now emit debuggability attributes directly in access log lines, not just as trace span attributes. Proxy requests include `ferron.proxy.backend_url`, `ferron.proxy.connection_reused`, and `ferron.proxy.retry_count`. Cache results include `ferron.cache.result` and `ferron.cache.zone`. Rate limit decisions include `ferron.ratelimit.result` and `ferron.ratelimit.zone`. Auth outcomes include `ferron.basicauth.result` and `ferron.fauth.result`. Abuse protection includes `ferron.abuseban.action`. Static files include `ferron.static.file_path`. CGI/FastCGI/SCGI backends include their respective `backend_url` and `script_path` fields. See the [logging reference](/docs/configuration/observability/logging#access-log-fields) for the full list.
- **Circuit breaker state in access logs** — access log lines for proxied requests now include `ferron.proxy.circuit_breaker_state` (`closed`, `open`, or `half_open`), and the `ferron.proxy.circuit.state` gauge is now emitted on every proxied request instead of only on state transitions. This ensures circuit breaker visibility in both log queries and metric dashboards.

### Changed

#### Static file serving

- **FD-based metadata and file handle reuse** — static file metadata is now obtained via `fstat`-like system calls instead of a separate `stat`-like calls, closing the TOCTOU window between path validation and metadata read. A per-thread file descriptor reuse pool with preemptive bulk expired removal eviction is implemented for handle reuse, improving performance. `HttpFileContext` now carries `file: ReusedFile` instead of `metadata: Metadata`, so all consumers derive metadata from the validated file handle.
- **Path resolution without canonicalization** — static file path resolution now uses component-level validation with simple PathBuf checks instead of costly filesystem canonicalization. This improves performance, eliminates path canonicalization overhead, and reduces the TOCTOU window by validating paths before symlink traversal checks. Combined with `disable_symlinks`, this implements nginx-style defense-in-depth protection.

#### Reverse proxy

- **Circuit breakers enabled by default** — the `circuit_breaker` directive is now enabled by default for all `proxy` configurations. Circuit breakers track transport failures (TCP connect errors, TLS errors) and optionally upstream `5xx` responses (when `record_5xx true`), then temporarily eject unstable backends from the load balancer. This change improves resilience by protecting against cascading failures without requiring explicit configuration. To disable circuit breakers, set `circuit_breaker false`.
- **`ferron.proxy.requests` metric with backend URL** — the `ferron.proxy.requests` counter metric now includes a backend URL (and related) attribute for all upstream requests, allowing observability of which backend URL handled each request.

#### Observability

- **Canonical IP addresses in logs and traces** - `client_ip_canonical` and `server_ip_canonical` are now available as OpenTelemetry-style log attributes and trace span attributes, replacing the legacy `client_ip`/`server_ip`.
- **Custom log fields** - custom log fields that have `.` in their names are used as-is in OTLP logs instead of being converted to `_` in the log attribute name. This allows for more flexible log field naming and avoids conflicts with existing attribute names.

### Fixed

#### Observability

- **Consistent log targets** - `tls-acme` and `tls-http` now use `ferron-tls-acme` and `ferron-tls-http` log targets respectively instead of `ferron_tls_acme` and `ferron_tls_http`.
- **Circuit breaker gauge value fix** - the `ferron.proxy.circuit.state` gauge now correctly uses `1` for `open` and `2` for `half_open`, matching the constant definitions. Previously these values were swapped.

## Ferron 3.0.0-beta.4

**Released in June 28, 2026**

### Added

#### HTTP caching

- **Cache zones** — the `cache` directive now supports a `zone` subdirective at host scope, allowing multiple hostnames to share a single in-memory cache store. Named zones can be pre-configured at global scope with custom `max_entries` capacity. When a global `cache { max_entries }` block exists without explicit `zone` blocks, all hosts share a global zone by default. Hosts can opt out with an explicit `zone` directive.
- **Generation-aware cache capacity** — `max_entries` is now only evaluated on configuration reload instead of on every request, preventing premature LRU eviction when different host blocks specify different capacities for the same zone.
- **Zone attribute in cache metrics** — all cache metrics (`ferron.cache.requests`, `ferron.cache.entries`, `ferron.cache.stores`, `ferron.cache.evictions`, `ferron.cache.purges`) now include a `ferron.cache.zone` attribute identifying the zone the request belongs to.

#### Rate limiting

- **Rate limit zones** — the `rate_limit` directive now supports a `zone` subdirective at host scope, allowing multiple hostnames to share the same rate limit token bucket registries. Named zones can be defined at global scope. When a global `rate_limit` block exists without explicit `zone` blocks, all hosts share a global zone by default. Hosts can opt out with their own `rate_limit` block.
- **Key extractor in fingerprint** — the rate limit fingerprint now includes the key extractor type (`ip`, `uri`, `header`), so rules with different key types no longer share the same registry.
- **Zone attribute in rate limit metrics** — rate limit metrics (`ferron.ratelimit.rejected`, `ferron.ratelimit.allowed`) and structured log events now include a `ferron.ratelimit.zone` attribute identifying the zone the request belongs to.

#### Static file serving

- **`If-Range` support** — The `If-Range` header is now supported for conditional range requests (RFC 7233 §3.2), allowing clients to receive a partial response when the entity tag or modification date matches, or a full response when the representation has changed.

### Fixed

#### Reverse proxy

- **SRV priority/weight swap fix** — SRV upstream resolution was reading the priority and weight fields in the wrong order, causing traffic to be routed to the wrong priority group. Priority and weight are now correctly interpreted per RFC 2782.
- **Upgrade connection pool leak fix** — HTTP 101 upgrade connections (WebSocket, etc.) were not decrementing the pool outstanding counter, permanently reducing available pool capacity by one per upgrade. The pool item now drops correctly, releasing the slot.
- **Hop-by-hop header stripping on requests** — the outgoing proxy request now strips hop-by-hop headers (`Connection`, `Keep-Alive`, `Transfer-Encoding`, `TE`, `Trailer`, `Proxy-Authorization`, `Proxy-Authenticate`) per RFC 7230 §6.1, preventing clients from injecting these headers to influence backend behavior.

#### Static file serving

- **HTTP range requests fix** — HTTP range requests now correctly handle out-of-bounds ranges, returning `206 Partial Content` with the available range instead of `416 Range Not Satisfiable` (per RFC 7233 §2.1).
- **On-the-fly compression allowed while using precompressed files** — When serving precompressed files, the content is now compressed on-the-fly if precompressed files are not available, improving performance and reducing disk usage.
- **Multipart byterange fix** — Multipart range responses now include the required `bytes` prefix in `Content-Range` part headers (per RFC 7233 §4.1) and correctly serve one additional byte per range to match inclusive-to-exclusive bounds (`is_end_stream` no longer signals end-of-stream while the last range's data is still being streamed).
- **`If-None-Match` POST fix** — POST requests with a matching `If-None-Match` header now correctly return `412 Precondition Failed` instead of `200 OK` (per RFC 7232 §4.2).
- **`If-Match: *` with non-GET/HEAD fix** — `If-Match: *` now correctly passes for POST and other non-GET/HEAD requests when a representation exists, per RFC 7232 §3.1.
- **Invalid Range header handling** — Syntactically invalid `Range` headers are now treated as absent (returning `200 OK`) instead of `416 Range Not Satisfiable`, per RFC 7233 §3.1.
- **`file_cache_control` panic fix** — Malformed `file_cache_control` config values can no longer panic the request handler; a validation warning now catches invalid characters.
- **Missing `Content-Length` for compressed responses** — Non-identity (compressed and precompressed) file responses now include the correct `Content-Length` header.
- **`bytes_sent` metric fix** — The `bytes_sent` metric now reports the actual compressed file size for precompressed responses instead of the original file size.

#### HTTP caching

- **Cache revalidation fix** - when a cached response is revalidated, the HTTP status code is now preserved from the cached response instead of always using `200 OK`.
- **Abuse protection fix** - 403 Forbidden responses generated by abuse protection module are no longer cached (as they are served before the cache).
- **Cache scope fix** - in the previous version (Ferron 3.0.0-beta.3), caches were per-host instead of global, even when maximum cache items subdirective was global-only. This has been fixed to restore the behavior before 3.0.0-beta.3.
- **Stale-while-revalidate inflight request fix** - when a stale response is revalidated, the inflight request handling no longer causes possible hangs.
- **`Expires` header in past edge case fix** - a response with a past `Expires` header and no `Cache-Control` directives was incorrectly cached for 5 minutes. This has been fixed to cache the response for 0 seconds (expires immediately) instead.
- **Stale-if-error correctness fix** - a stale response is no longer served when `must-revalidate` is set, per RFC 9111 §4.3.4.
- **Cache key fix** - an attacker could craft a cookie value containing `&cookie:` to collide with another user's cache key. This severe cache collision was fixed by using `\0` as the separator instead of `&` in the cache key.
- **304 revalidation TTL fix** - when a cached response is revalidated via a `304 Not Modified` response, the stored response's TTL, `stale-while-revalidate`, `stale-if-error`, and `must-revalidate` directives are now updated from the 304 response's `Cache-Control` headers per RFC 9111 §4.3.4. Previously only `ETag` and `Last-Modified` validators were updated, causing the original TTL to persist even when the upstream sent a different `max-age`.
- **Cache variant metadata leak fix** - the `variants_by_base` map used for cache lookups previously grew without bound, retaining variant records for all URLs ever cached even after entries were purged. This map is now cleaned up when all entries for a base key are removed via purge.

## Ferron 3.0.0-beta.3

**Released in June 26, 2026**

### Breaking changes

If you are upgrading to this beta version, you must update your configuration files to accommodate the following syntax refactors:

- **Removed `force_trace` directive** - the `force_trace` directive has been removed as trace context creation is now always enabled for every request. Configurations using `force_trace true` should remove the directive; configurations using `force_trace false` should also remove it since the behavior now matches the default.
- **Default text log format changed** - the default text access log format has been changed from Combined Log Format to Enhanced Combined Log Format, which adds `Host` header and trace ID fields. If you rely on the default text log format and want to keep the previous behavior, explicitly set the pattern to the Combined Log Format using `access_pattern "%client_ip - %auth_user [%t] \"%method %path_and_query %version\" %status %content_length \"%{Referer}i\" \"%{User-Agent}i\""` in your `log` block.
- **Circuit breaker `5xx` responses no longer counted by default** - upstream `5xx` responses no longer trip the circuit breaker unless `record_5xx true` is explicitly set. This makes the circuit breaker purely transport-failure-based by default, giving operators explicit control over Layer 7 error sensitivity.
- **`passive_check` directive removed** - the `passive_check` directive has been replaced with a more generic `circuit_breaker` directive that supports passive health checking and circuit breaking for both HTTP and gRPC services.

### Added

#### Modules

- **`http-variables`** - a new module for setting interpolation variables based on request conditions and mapping variables to custom access log fields.

#### Security

- **Custom abuse event registration** - it's now possible to register custom abuse events, for example, for honeypots.

#### Observability & metrics

- **Reload metrics and logs** - the new `metrics-reload` module emits application log events and a `ferron.reloads` counter metric around configuration reloads, with a `ferron.reload.successful` attribute indicating success or failure and an `error.message` attribute on failures.
- **Abuse ban logging** - the abuse ban logger now logs at the WARN level when an IP is triggered for banning, including the banned IP address and reason.

#### HTTP server core

- **`set_var` directive** - new directive for setting interpolation variables based on regex matching against request attributes, with optional `value`, `case_insensitive`, and `negate` subdirectives. (`http-variables`)
- **`log_field` directive** - new directive for mapping any resolvable variable (including interpolated strings) to custom access log field names, evaluated after the response is generated. (`http-variables`)
- **Support for date-based caching** - the `If-Modified-Since` header is now supported for static file responses, allowing clients to cache responses and avoid unnecessary re-downloads when the file has not been modified.
- **Auth user variable support** - the `auth.user` variable is now available in variable interpolations for the HTTP server.
- **Trace ID and span ID variable support** - the `trace.id` and `trace.spanid` variables are now available in variable interpolations for the HTTP server.

#### HTTP caching

- **RFC 9111 conditional request revalidation** - when a client sends `Cache-Control: max-age=0` or `no-cache`, the HTTP cache now performs conditional revalidation using stored `ETag` and `Last-Modified` validators instead of bypassing the cache entirely. If the upstream returns `304 Not Modified`, the cached response body is served with fresh headers. If the upstream returns `200 OK` (content changed), the cached entry is replaced. (`http-cache`)
- **`stale-while-revalidate` support** - when a cached response's `max-age` has expired but a `stale-while-revalidate` directive is present, the stale response is served immediately to the client while the cache entry remains available within the stale window. This avoids latency spikes for expired cache entries. (`http-cache`)
- **`stale-if-error` support** - when an upstream revalidation request returns a `5xx` error and a `stale-if-error` directive is present on the cached response, the stale cached response is served instead of the error. This provides resilience against backend failures. (`http-cache`)
- **`must-revalidate` and `proxy-revalidate` enforcement** - entries with `must-revalidate` or `proxy-revalidate` directives (or `s-maxage`, which implies `proxy-revalidate`) are never served stale, even within `stale-while-revalidate` or `stale-if-error` windows. (`http-cache`)
- **Ignore request cache control** - when `ignore_request_cache_control` in `cache` is enabled, request-based cache control (e.g., `Cache-Control: no-cache`) is ignored in favor of the configured cache policy.
- **Cache purge propagation** - when a cache purge occurs (via `PURGE` method or `X-LiteSpeed-Purge` header), the purge can be propagated to other instances via an external control-plane service. Edge instances send webhook POST requests to a configured control-plane URL, which broadcasts `PURGE` requests to all other registered edges. Loop prevention is handled via the `X-Purge-Source: propagation` header and origin exclusion. (`http-cache`)

#### Automatic TLS

- **HTTP auth for on-demand ask endpoint** - when `on_demand_ask_auth` is configured, HTTP Basic Auth credentials are used for the on-demand ask endpoint, allowing for secure access to the endpoint.
- **Fallback ACME providers** — the `fallback` directive allows configuring multiple ACME providers with sequential failover. When the primary provider fails (e.g., CA outage), Ferron automatically tries the next configured fallback. Each provider maintains its own cached credentials. (`tls-acme`)

#### HTTP TLS provider

- **On-demand certificate fetching** — the `tls-http` module now supports on-demand (lazy) certificate retrieval. When `on_demand true` is set in a wildcard host block (e.g., `*:443`), certificates are fetched on the first TLS handshake for each SNI hostname, rather than polling a single endpoint at startup.
- **On-demand approval endpoint** — the new `on_demand_ask`, `on_demand_ask_auth`, and `on_demand_ask_no_verification` directives control an authorization endpoint that is consulted before fetching a certificate for a hostname. The hostname is sent as a `?domain=<encoded>` query parameter.
- **Per-SNI certificate refresh** — on-demand fetched certificates are individually refreshed at the configured `refresh_interval`, ensuring certificate rotation is applied per hostname without affecting other SNIs.

#### Utilities

- **Formatter utility** - a new `ferron-fmt` command-line tool is available for formatting and validating Ferron configuration files.

### Changed

#### Admin API

- **Reload failure status** - the `/reload` endpoint now returns an error message in the response body when reload fails. Previously, it only indicated that reloading was initiated without any details about why it failed.

#### Observability & logging

- **Improved error reporting in structured logs** - reverse proxy, HTTP, TCP and QUIC error logs now include an `error.message` attribute when available. Also, some of the reverse proxy error log summaries being overly long have been fixed.
- **OCSP response caching log improvements** - OCSP response caching logs are now emitted at info level by default. The `ferron.ocsp.cert.primary_san` attribute is also included in the log message when available.
- **Trace context always enabled** - the `force_trace` directive has been removed, as trace context creation is now always enabled for every request. Additionally, when no tracing export is configured, Ferron will not generate a new span ID for incoming requests, avoiding unnecessary overhead.

#### TLS & ACME

- **ACME provisioning cycle log improvements** - ACME provisioning logs are now no longer emitted at debug level when a certificate is still valid or loaded from cache, as these messages were redundant with the `ferron.acme.domains` attribute already included in the main log message.

#### Proxying

- **Forward proxying CONNECT cycle log improvements** - CONNECT connection closure logs are now no longer emitted at debug level when a tunnel is closed to reduce noise in the application logs.
- **Circuit breaker `record_5xx` toggle** - the `circuit_breaker` directive now supports a `record_5xx` subdirective (default: `false`) to control whether upstream `5xx` responses count toward tripping the circuit.

### Fixed

#### Observability & logging

- **HTTP/2 and /3 host header log visbility fix** - HTTP/2 and HTTP/3 requests now log the `host` header correctly, ensuring visibility into the host name of the server that handled the request.

#### TLS

- **OCSP stapling ECDSA issuer fix** - when using ECDSA certificates for OCSP stapling, the issuer OID was not being correctly extracted from the certificate, leading to incorrect validation. This has been fixed to ensure the issuer OID is extracted correctly and used for OCSP validation.
- **TLS certificate provider inheritance fix** - When using TLS certificates provided by a parent configuration, the certificate provider was incorrectly inherited, leading to errors when attempting to use these certificates in child configurations. This has been fixed to ensure that the certificate provider is correctly inherited and available for use in all child configurations.

#### HTTP server core

- **Error configuration routing fix** - error configuration routing were resolved with a wrong configuration, when using a wildcard hostname in the configuration, even when no error configuration is set. This has been fixed to ensure wildcard hostnames are correctly handled.

#### Server startup

- **Critical Unix daemon initialization failure fix** - when initializing as a Unix daemon, the forked process would exit due to logging re-initialization issues. This has been fixed to ensure that the parent process continues running even in such cases. ([GitHub issue](https://github.com/ferronweb/ferron/issues/774))

## Ferron 3.0.0-beta.2

**Released in June 14, 2026**

### Breaking changes

If you are upgrading to this beta version, you must update your configuration files to accommodate the following syntax refactors:

- **Rate limit windows** - syntax updated to enforce standard duration strings (e.g., `10s`, `5m`, `1h`).
- **OTLP verification** - `no_verify` has been renamed to `no_verification` and now operates strictly as a configuration flag.
- **OTLP defaults** - OTLP sink now uses `log_style modern` default, which may break existing configurations with custom OTLP log formats.
- **Proxy configuration** - syntax for passive/active health checks, load balancing algorithms, and connection retries has been unified into a cleaner, more consistent format.
- **Incoming trace context discarded by default** - Ferron no longer trusts incoming `traceparent`, `tracestate`, or `baggage` headers unless `trust_request true` is explicitly set in the `trace` block. Previously, incoming trace context was always parsed and used as the parent span. To restore the old behavior, add `trust_request true` to your `http { trace { ... } }` block.

### Added

#### Modules

- **`http-abuseban`** - a new module for lightweight, native Fail2ban-like IP banning with temporary lockouts based on rate limit breaches and brute-force failures.
- **`http-traceid`** - a new module that injects the current request's trace ID into HTTP response headers (configurable header name, optional on-demand reflection via `X-Ferron-Trace-Reflect`).
- **`tls-http`** - support for obtaining TLS certificates from a remote HTTP endpoint, featuring automatic refresh cycles and dedicated observability metrics.
- **OS metrics** - added Windows support for native process metrics in the `metrics-process` module.

#### Reverse proxy & load balancing

- **`circuit_breaker`** - new directive with rolling failure windows, temporary backend ejection, and half-open recovery states.
- **`p2c_ewma`** - a new adaptive, latency-aware load balancing algorithm combining Power of Two Choices with Exponentially Weighted Moving Average (EWMA) latency scoring.
- **Session affinity (sticky sessions)** - native support for `cookie`, `header`, `ip`, and `hash` types utilizing a Ketama-style hash ring for deterministic backend routing.
- **String interpolation** - upstream URLs and Unix socket paths now support interpolated strings.
- **SRV routing** - added active health check support for SRV upstream URLs.
- **Outbound mTLS** - reverse proxy upstreams now support presenting client certificates (`cert` and `key` subdirectives) for mutual TLS authentication with HTTPS backends, including per-upstream credential scoping and SRV upstream support.

#### DNS & ACME

- **58 new DNS providers** - native ACME DNS-01 challenge support expanded to include Alibaba Cloud DNS, Azure DNS, ClouDNS, Hetzner DNS, Oracle Cloud DNS, Vercel, Vultr, Yandex Cloud DNS, and 50+ others.
- **CLI arguments in post-obtain command** - added support for passing CLI arguments to the post-obtain command in automatic TLS configurations.

#### HTTP server core

- **`basic_auth_concurrency`** - global directive to limit concurrent, resource-heavy password verification tasks across all `basic_auth` blocks.
- **Cache purging** - native `PURGE` HTTP method support for targeted cache invalidation via the `purge_method` and `purge_allowed_ips` subdirectives.
- **`force_trace`** - global directive to force trace context creation for every request even when tracing is not explicitly enabled by a module, useful for debugging or log correlation.
- **`trust_request`** - new directive in the `trace` block to accept incoming `traceparent`, `tracestate`, and `baggage` headers as the parent trace context. Default: `false`. When disabled (default), incoming trace headers are discarded and Ferron generates a fresh trace ID for each request.
- **Optimal server-preferred compression algorithm** - now supports automatic detection of the optimal compression algorithm based on client preferences ([GitHub issue](https://github.com/ferronweb/ferron/issues/709)).

#### Authentication

- **Forwarded authentication backend chaining** - the forwarded authentication module now supports chaining multiple backends together, allowing for flexible and secure multi-backend authentication scenarios.

#### Observability & metrics

- **Edge-case visibility** - granular HTTP observability metrics for pre-handler failures, server redirects, client-IP rewrites, CORS preflights, connection lifecycle failures, forward-proxy outcomes, reverse-proxy failures, and static-file response outcomes.
- **Admin sinks** - added a dropped-events admin metric for non-blocking observability sinks.
- **Unix file descriptor metrics** - added `process.unix.file_descriptor.count` (UpDownCounter) to track the change in number of unix file descriptors since the last measurement. (Linux only)
- **Backend exclusion tracking** - new `ferron.proxy.backend.excluded` counter that records each exclusion event with `backend_url` and `reason` attributes, covering passive-check failures, open circuit breakers, retry exclusion, and overloaded backends.
- **Retry observability** - new `ferron.proxy.retry.count` counter and `ferron.proxy.retry.final` gauge to track retry attempts and whether the final attempt succeeded.
- **Connection pool metrics** - new `ferron.proxy.pool.hit` and `ferron.proxy.pool.miss` counters, plus `ferron.proxy.pool.idle` and `ferron.proxy.pool.outstanding` worker-scoped gauges for per-upstream connection pool depth monitoring.
- **Connect latency & TTFB** - new `ferron.proxy.connect.latency` and `ferron.proxy.ttfb` histograms measuring TCP connection establishment time and time to first response byte.
- **Health check instrumentation** - new `ferron.proxy.health.success`, `ferron.proxy.health.failure`, and `ferron.proxy.health.duration` metrics for active health probe outcomes.
- **Circuit breaker metrics** - new `ferron.proxy.circuit.state` gauge (0/1/2 for Closed/HalfOpen/Open) and `ferron.proxy.circuit.open_total` counter tracking circuit breaker state transitions.
- **Unified certificate expiration gauge** - a single `ferron.tls.certificate_not_after` gauge is emitted by every TLS provider (`manual`, `acme`, `http`, `local`) whenever a certificate is mounted into the in-memory rustls context. The value is the certificate `notAfter` field as Unix epoch seconds; attributes are `ferron.host` (SNI hostname or IP), `ferron.tls.provider` (provider name), and `crypto.certificate.serial_number` (lowercase hex). Replaces the previous provider-specific expiration gauges.
- **Baggage promotion** - new `baggage` sub-directive in observability backend blocks (`otlp`, `prometheus`) to promote specific W3C Baggage keys into telemetry attributes for logs, metrics, and traces. Supports per-signal filtering and a `max_distinct` cap to prevent high-cardinality metric label explosion.
- **Baggage propagation** - Baggage is now propagated from incoming requests to outgoing ones, allowing distributed tracing context to be preserved across service boundaries.
- **CGI/FastCGI/SCGI observability metrics** - added request count, failure count, upstream duration, and stderr error metrics for the `http-fcgi`, `http-cgi`, and `http-scgi` modules. FastCGI also exposes connection pool wait and upstream duration metrics; CGI exposes process duration and exit code metrics; SCGI exposes upstream duration metrics.
- **`log_style` directive** - new `log_style legacy|modern` directive in the OTLP observability backend block to opt into OTEL-style structured logs. In `modern` mode, each log record publishes a short `summary` body plus typed per-event attributes (string, bool, integer, float) instead of the human-readable message. Access logs are remapped to OTEL semantic conventions (`url.path`, `http.request.method`, `http.response.status_code`, `client.address`, `http.server.request.duration`, etc.). The default `legacy` mode preserves existing behavior.
- **Application log formatters via `error_format`** - the `error_log` directive and `provider file` now support an `error_format` subdirective to choose how application (error) log messages are formatted. The `text` formatter (default) produces human-readable lines with timestamp, level, optional trace ID, and message. The `json` formatter produces structured JSON records with `summary`, `level`, `target`, `attributes`, and `trace_context` fields. Formatter implementations are provided by the `logformat-text` and `logformat-json` modules respectively.
- **Logs for OTLP errors** - Errors with the logs, metrics and traces providers are now logged.

#### Admin API

- Added `GET /reload` and `GET /runtime` endpoints to the admin listener.

#### Configuration syntax

- **Globs in `include` directives** - `include "path.conf"` now supports glob patterns, e.g. `include "/etc/ferron/conf.d/**/*.conf"`.

#### Configuration validation

- **Best-practice enforcement** - `ferron doctor` subcommand for validating best practices across the configuration.
- **Print "all good" message** - a message is now printed when the configuration is valid with no diagnostics.
- JSON configuration validation results are now printed to stdout when `--json` is specified, improving observability for automated tools and CI/CD pipelines.
- Unused subdirectives are now reported as well as directives.

#### Docker

- **Entrypoint configuration** - Docker images now include a dedicated entrypoint config with JSON console logging, trace ID forcing, and an `include /etc/ferron/conf.d/**/*.conf` directive for user-provided split configurations.

### Changed

#### Reverse proxy

- **Weighted load balancing** - both `least_conn` and `round_robin` algorithms now support per-upstream `weight` directives for proportional traffic distribution.
- **Metric attributes** - multiple HTTP reverse proxy metrics now embed the specific backend URL or Unix socket path as a context attribute.

#### DNS & TLS

- **Early OCSP verification** - OCSP responses are now strictly verified before being cached and stapled.
- **Verbose errors** - significantly improved error reporting layouts for local automatic TLS and specific TLS handshake failures.
- **`/var/cache/ferron-acme` prioritized over user's cache dir** - for Docker images with Ferron running as `root`, the ACME cache directory is now `/var/cache/ferron-acme`, which takes precedence over user's ACME cache directory.

#### HTTP server core

- **Safe configuration reloads** - configuration failures during a live reload no longer crash or stop the server; errors are logged, and execution safely continues using the previous valid configuration.
- **Smarter brute-force locking** - protection now locks by **IP address** instead of username, preventing malicious actors from intentionally locking out legitimate users.
- **Accurate status codes** - refactored error handling to return context-aware status codes over generic `500` or `404` errors:
  - File pipeline returns `408 Request Timeout` if a request takes too long (instead of `404`).
  - Basic Auth returns `429 Too Many Requests` when max failed attempts are reached.
  - File serving errors return `403 Forbidden` (permissions) or `400 Bad Request` (invalid filenames) instead of `500`.
- **Support for multi-range partial static file serving** - now supports serving multiple ranges from a single request, improving efficiency and reducing latency.
- **String interpolation** - forwarded authentication now supports interpolated string values for backend URLs.
- **Security tightening** - URL canonicalization now strictly rejects paths containing null bytes (`\0` or `%00`).
- **Cache cleanliness** - `X-LiteSpeed-Cache` headers are no longer emitted by default; can be re-enabled via the `emit_litespeed_headers` subdirective.

#### Observability & tracing

- **Unified request tracing** - HTTP tracing now rolls up into a single `ferron.request` root span with nested child spans for pipelines, stages, file-serving, and error pipelines.
- **Log correlation** - OTLP request and access logs now include the active request span context out of the box.
- **Backend exporting** - admin API metrics are now also pushed directly to configured observability backends, not just the local admin endpoint.
- **Cardinality control** - Prometheus label values are now sanitized to heavily reduce high-cardinality label inflation.
- **Structured log events** - every log emission site now carries a short OTEL-friendly `summary` plus typed `attributes`, enabling downstream OTLP consumers to receive structured events without changing existing console or file log output.
- **Trace ID in console and file logs** - console and file loggers now prefix log messages with `[trace=<span_id>]` when a trace context is available, enabling grep-based filtering by trace ID.
- **Trace context injection for CGI/FastCGI/PHP-FPM/SCGI** - trace context headers are now automatically propagated to the backend environment via CGI/FastCGI/PHP-FPM/SCGI.
- **Incoming trace context discarded by default** - Ferron now generates a fresh trace ID for every request by default, discarding incoming `traceparent`/`tracestate`/`baggage` headers unless `trust_request true` is configured. Existing deployments relying on incoming trace context must add `trust_request true` to the `trace` block.
- **Sanitized trace header injection** - `inject_trace_headers` now removes any existing `traceparent`, `tracestate`, and `baggage` headers before injecting new values, preventing header duplication or conflicts.

#### Core runtime

- **Unified durations** - improved configuration-wide consistency for duration formatting values.
- **Graceful shutdown** - the server process now handles standard Unix `SIGTERM` signals for seamless graceful shutdowns.
- **Frictionless local TLS** - the server now issues a clean warning if local automatic TLS is configured but the cache directory isn't writable, instead of refusing to boot.

#### Docker

- **Split configuration layout** - Docker images now use a two-file layout: `/etc/ferron/ferron.conf` as the entrypoint config and `/etc/ferron/conf.d/` for user configuration files. Docker Compose bind mounts now target the `conf.d/` directory.

#### Package configuration

- **Log rotation and structured logging** - Default package configurations now include log rotation settings and commented-out structured logging and trace ID format options.

### Fixed

#### Reverse proxy

- Fixed a bug where pool limits weren't being respected when pulling connections from the pool, leading to possible handle exhaustion.
- Fixed a bug where reverse proxy boolean subdirectives with empty values (implying `true`) were being ignored.
- Fixed an issue where the proxy failed to strip headers specified by the `Connection` header per RFC 7230.

#### DNS & ACME

- Fixed an "invalid socket address" error that broke RFC 2136 dynamic DNS updates for the ACME DNS-01 challenge.
- Resolved an edge case where OCSP stapling failed to immediately fetch the response after new certificates were registered.

#### HTTP server core

- **Auth bypass closed** - fixed a critical flaw where a misconfigured forwarded authentication block could result in bypassing authentication entirely.
- **Cache thundering herd fixed** - implemented request coalescing for cache misses to prevent thundering herd scenarios when multiple requests hit the same uncached resource simultaneously.
- **Several HTTP/1.x protocol handling bugs fixed** - fixed chunked-length encoding DoS vulnerability and other protocol-related issues (see [`vibeio-http` changelog](https://github.com/ferronweb/vibeio-http/blob/main/CHANGELOG.md#vibeio-http-032)).
- Fixed a `500 Internal Server Error` when using the `auth_to { ... }` syntax inside forwarded authentication blocks.
- Fixed a bug where case-insensitive HTTP cache control directives were not recognized correctly.
- Fixed a bug where CONNECT requests with authority-form URIs were erroneously blocked by the URL canonicalizer.
- Fixed a bug where HTTP connections couldn't be accepted on 32-bit Windows (see [`vibeio` changelog](https://github.com/ferronweb/vibeio/blob/main/CHANGELOG.md#vibeio-0213); [GitHub issue](https://github.com/ferronweb/ferron/issues/662)).
- Fixed a bug where HTTP connections were accepted by only one OS thread on Windows.
- Fixed a bug where HTTP timeout durations were not being respected correctly.
- Fixed a bug where TLS certificate resolver from domain name level higher (non-wildcard) was incorrectly used for TLS handshakes if the one from the domain name level matching the requested SNI isn't present.
- Fixed HTTP-to-HTTPS redirects to correctly target the original requested URL rather than internal rewritten URLs.

#### Observability

- **Log injection fixed** - implemented strict sanitization of log fields to prevent potential log injection attacks for plain-text logs via malicious header values or other user input.
- Fixed a data blind spot where malformed and timed-out requests rejected before normal handler completion went uncounted by the observability pipeline.
- The server now removes sensitive HTTP headers from access logs (such as `cookie`, `authorization`), to prevent sensitive data exposure in log output.
- Corrected inaccurate memory metrics that were calculating values relative to initial memory usage instead of absolute usage.

#### Security

- **DNS rebinding fixed** - closed a vulnerability where forward-proxy DNS validation could be bypassed via a race condition combined with a DNS rebinding attack.
- Fixed an issue where forward-proxy allowed ports and denied IP addresses were being treated as additive rather than strictly respecting user configuration overrides.

#### Runtime operations

- Fixed an Admin API-initiated reload loop that caused infinite configuration reload loops.
- Fixed admin API over-redacting configuration directives in `/config` endpoint responses, which could lead to confusion when verifying configuration values.
- Eliminated a rate limiting race condition when initializing a brand new key bucket, which previously allowed traffic to briefly exceed configured capacities.
- Fixed manual TLS session ticket key rotation to properly read from configured key files instead of silently falling back to in-memory generation.
- Fixed a bug on Linux where `io_uring` could not be explicitly disabled through the server configuration file.
- Fixed an edge case where cached responses replaced by non-cached default error pages could be returned stale.

## Ferron 3.0.0-beta.1

**Released in May 5, 2026**

### Added

- CLI utility for hashing passwords.
- CLI utility for pre-compressing static files.
- CLI utility for translating Ferron 2 configurations into Ferron 3 ones.
- CLI utility for zero-configuration serving.

### Changed

- Non-existent webroots now lead to 404 Not Found errors instead of 500 Internal Server Error errors.

### Fixed

- Partial hostname resolution match in HTTP server could lead to incorrect routing.
- Redirects configured with `status` directive didn't have some placeholder locations (such as `$1`) replaced when using a regex match.
- Redirects configured with `status` directive didn't lead to any destination.
- Reverse proxy was sometimes routed to wrong backend server.
- Some default cache paths were unwritable in some cases.
- Unknown directives in global blocks for `status` directive (even though they're known in host blocks) caused the web server to fail to start.
- When using OTLP, access logs were emitted with "access_log" body, not actual access logs.

## Ferron 3.0.0-alpha.3

**Released in April 23, 2026**

### Added

- Multiple DNS providers for DNS-01 ACME challenge.
- Support for CGI (Common Gateway Interface).
- Support for FastCGI (including PHP-FPM).
- Support for forwarded authentication.
- Support for SCGI (Simple Common Gateway Interface).

### Fixed

- Connections to HTTP/2 backends in reverse proxy were aborted.
- Error interception configuration blocks weren't applied properly.
- HTTP to HTTPS redirect wasn't enabled by default.
- HTTP upgrades weren't performed properly.
- HTTP-01 ACME challenge failed due to challenge not being served for implicit automatic TLS.
- On-demand automatic TLS wasn't functioning correctly.
- Some ACME events were logged only to the console, not observability backends.
- TLS certificates with local CA weren't checked if they're expired.

## Ferron 3.0.0-alpha.2

**Released in April 17, 2026**

### Added

- Active health checking in reverse proxy support.
- Automatic TLS with local certificate authority (CA).
- Experimental HTTP/3 support.
- `map` directive for mapping variables.
- Prometheus metrics export support.
- Response body string replacement support.
- Support for body interpolation in `status` directives.
- Support for interpolated strings in header values.
- W3C Trace Context (traceparent and tracestate) propagation and generation.

### Changed

- Improved the request URL normalization.
- Requests with multiple Host headers are now rejected.

### Fixed

- PROXY protocol setting, connection retry setting and error interception weren't working for reverse proxy.
- Zerocopy static file serving wasn't working properly on Linux, because it wasn't enabled.

## Ferron 3.0.0-alpha.1

**Released in April 10, 2026**

### Changed

- First alpha release of Ferron 3.
