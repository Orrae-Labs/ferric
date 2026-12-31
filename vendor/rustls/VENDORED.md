# Where this crate comes from

This is `rustls` 0.23.49 from crates.io, commit `b2228364e2f5165f81be82d9d1e8f871a22cf190` of <https://github.com/rustls/rustls>, under the licenses in `LICENSE-APACHE`, `LICENSE-ISC` and `LICENSE-MIT`. Ferric owns this copy and changes it. The crates from crates.io that use rustls use this copy too, through `[patch.crates-io]`.

It is a member of the workspace and follows its lints.

What Ferric does not use is left out:

- TLS 1.2
- the `ring` provider, and builds without `std` or without a provider
- the unbuffered and kernel connection APIs, and the extraction of traffic secrets
- the deprecated API, except `ClientConfig::builder()`, which `hyper-rustls` calls
- the manual, the examples, the benchmarks and the integration tests

The test data in `src/testdata` was made for this copy with OpenSSL, except for the HPKE vectors. Those are from [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) and, for X-Wing, from [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05), with the private key in expanded form.

`git log -- vendor/rustls` shows every change since the import.
