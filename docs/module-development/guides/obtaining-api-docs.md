---
title: "Obtaining the module API docs"
description: "How to generate and read Ferric 3 module API docs from the 3.x branch."
---

Ferric does not publish its internal API docs on docs.rs for every commit. Generate them locally from the `develop-3.x` branch.

## Clone Ferric

```bash
git clone https://github.com/Orrae-Labs/ferric -b develop-3.x
cd ferric
```

## Generate Rust docs

For `ferric-core` and all domain types:

```bash
cargo doc --no-deps -p ferric-core -p ferric-http -p ferric-observability -p ferric-tls -p ferric-dns -p ferric-ocsp
```

Open the docs:

```bash
xdg-open target/doc/ferric_core/index.html  # Linux
open target/doc/ferric_core/index.html      # macOS
```

Key entry points:

- `ferric_core::loader::ModuleLoader`
- `ferric_core::pipeline::Stage` and `Pipeline`
- `ferric_core::registry::Registry` and `StageConstraint`
- `ferric_core::providers::Provider`
- `ferric_core::config::adapter::ConfigurationAdapter`
- `ferric_core::runtime::Runtime`

Domain crates:

- `ferric-http` (`types/http`): `HttpContext`, `HttpResponse`
- `ferric-observability` (`types/observability`): `Event`, `EventSink`, `ObservabilityContext`
- `ferric-tls` (`types/tls`): `TlsContext`, `TlsResolver`
- `ferric-dns` (`types/dns`): `DnsContext`, `DnsClient`

> [!tip]
> Run `cargo doc --document-private-items --no-deps` to include internal helpers. Some are not public, but they still show useful examples.

## User-facing docs

User docs live in `docs/` in the Ferric repository, and the sidebar is `docs/links.json`. Read them on GitHub or locally:

- `https://github.com/Orrae-Labs/ferric/blob/develop-3.x/docs/module-development/` (this section)
- `https://github.com/Orrae-Labs/ferric/blob/develop-3.x/docs/configuration/` (directive reference)

## Keeping docs in sync

When the Ferric API changes, regenerate the docs and update the branch reference in `Cargo.toml`. The reference `branch = "develop-3.x"` always tracks the latest development API.
