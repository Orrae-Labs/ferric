# Handoff: Rust standards pass

## Goal

Apply the user's Rust standards to the whole fork, not only to new lines (user instruction, 2026-12-14). The standards are rust-practices.md (doc-version 6), formal-verification.md, clippy.toml and anti-ai-slop.md. They live in `.local/rust-standards/` in the user's checkout, which git excludes, so they are not in this repository. Existing code is brought up in small `refactor(<crate>): ...` commits, one crate and one rule each.

The pass itself only changes structure. Behaviour bugs it finds are written down in [BUGS.md](BUGS.md); each needs its own `fix:` commit with docs/, CHANGELOG.md and a test. Bugs with a security impact are fixed first and are not listed there before the fix is pushed.

## State on develop-3.x

The fork was called Ferron until 2026-12-29. The names in this section are the new ones, but commits, tags and BUGS.md from before the rename use the old names.

| Step | Units | Commits | develop-3.x after |
| --- | --- | --- | --- |
| Pilot: ferric-fmt, ferric-tls-local, ferric-http-fcgi | 3 crates | 22 | 6b7dec9e |
| Batch 1: small crates, entrypoint, config-ferricconf, http-ratelimit, http-abuseban, http-replace, http-response, tls-http | 14 | 167 | 5afd63ba |
| Batch 2: ferric-core, tls-acme, observability-prometheus, observability-otlp, http-fproxy, http-fauth, admin-api, ocsp-stapler, observability-statsd, http-static (part 1) | 14 | 140 | 09052aec, then notes |
| Batch 3: http-static (part 2), http-cache, http-basicauth, http-server, http-compression, http-canary | 14 | 110 | pushed together with the security fixes below |
| Batch 4: http-proxy, observability, ferric-http, ferric-tls, compression-dictionary, kdl2ferric, precompress, http-server (`client_auth` code and config helpers) | 15 | 125 | pushed together with the security fixes its review led to |
| Batch 5: the e2e test crate | 11 | 107, with the corrections of its review | pushed together with the third round of fixes |

Checks run on each pushed tree: `cargo fmt --check`, clippy (default, `--all-features`, and the `x86_64-pc-windows-gnu` target), `cargo test --workspace`, `cargo doc` with `-D warnings`, `cargo shear`, fuzz clippy, the doctest crate, `rumdl`, `npx aislop scan`, and the e2e suite.

- Workspace tests after batch 2: 1541 passed, 0 failed.
- e2e after batch 2: 314 passed, 2 failed (both fixed since).

After batch 3 came about 180 `fix:` commits for the security bugs of batches 1 to 3 and for what their reviews found: `client_auth` and mTLS to upstreams, cache keys and purging, forwarded headers, routing of encoded paths, forward proxy, basic and forwarded authentication, CGI-type gateways, admin and metrics endpoints, DNS, health checks, reload and signals. CHANGELOG.md describes each one. A second round fixed the older security entries of the list (rate limits, conditions, `tls false`, CGI, telemetry) and what a reload lost or left open.

After batch 5, attack reviews of HTTP/1.1, HTTP/2, HTTP/3, the proxy, the CGI-type gateways, the configuration parser and the async runtime led to another round of fixes. For it, `zincio` 0.2.30 and the `cegla` crates came into `vendor/`. BUGS.md was not checked against this round: some of its entries may be fixed.

## e2e baseline

No known failures. Any e2e failure needs an explanation before a push.

Docker Hub rate-limits anonymous pulls (HTTP 429). In the cloud container, `/etc/docker/daemon.json` sets `{"registry-mirrors": ["https://mirror.gcr.io"]}`; without it about 30 e2e tests fail on image pulls. Treat 429 failures as infrastructure and rerun those test files.

## Remaining units

All units in [units.json](units.json) are done. Third-party crates that the fork brings in have to meet the full standard as well. `vendor/zincio-http`, `vendor/zincio`, `vendor/cegla*` and `vendor/ferricconf` are in the workspace and had a security review. `zincio-http` and `zincio` also use the lint table of the workspace, without findings. The standards audit of `cegla*` and `ferricconf` is still to do.

After that, every protocol gets an audit against the latest version of its specification (rfc-editor.org, IANA, W3C, NIST), looked up at that time.

These files are in no unit yet, or were added after their unit was done:

- `bin/tests/mtls/*.rs`, `e2e/tests/proxy/mtls.rs`, `fuzz/fuzz_targets/common/http_request.rs`
- `modules/http-server/src/server/client_auth_tests.rs`, `modules/http-server/src/handler/tests.rs`
- `core/src/config/macros/tests.rs`, `core/src/config/secret.rs`, `core/src/listeners.rs`
- `modules/config-ferricconf/src/error.rs`, `modules/http-canary/src/keyword.rs`, `modules/http-cgi/src/{output_timeout,process}.rs`, `modules/http-ratelimit/src/backends/test_redis.rs`, `modules/http-static/src/stages/reply.rs`
- `modules/metrics-process/src/collection.rs` and `collection/*.rs`, `modules/observability-logfile/src/path.rs`, `modules/observability-otlp/src/transport/signal.rs`, `modules/tls-http/src/tests.rs`, `utils/passwd/tests/stdin.rs`
- `bin/tests/mtls/cgi.rs`, `bin/tests/mtls/cut_uploads.rs`, `bin/tests/mtls/multiplex.rs`, `bin/tests/stage_order.rs`, `fuzz/fuzz_targets/fuzz_ferricconf.rs`, `modules/http-cgi/src/process_group.rs`, `modules/http-fcgi/src/stages/socket_tests.rs`, `modules/http-scgi/src/socket_tests.rs`, `modules/http-server/src/config/replaced_settings.rs`, `types/http/src/backend.rs`, `utils/fmt/src/tree.rs`
- `types/http/src/connection.rs`, `modules/http-proxy/src/upstream/unused.rs`, `utils/kdl2ferric/src/{access,client_certificates,host_tls}.rs`

## How a batch runs

[standards-wf.js](standards-wf.js) is the workflow script (Claude Code Workflow tool). Its constants at the top point at paths in the cloud container: the worktree `/home/user/ferron-strict` on branch `standards`, the standard at `/home/user/ferron/.local/rust-standards/rust-practices.md`, a commit helper `cm.sh` and a message directory in the session scratchpad. Adjust them for a new session. Pass `{"units": [...]}` with entries from units.json.

The script sets a model tier and an effort for each stage: a cheaper tier reads and lists, a stronger one edits and reviews. Batch 3 cost less than half of batch 2 this way.

Per unit, the script runs three agents:

1. **Find** (read-only): reads the standard and the unit's files and reports findings. Each finding is `mechanical`, `redesign` or `behaviour`.
2. **Fix** (serialized across units, one worktree): applies confirmed non-behaviour findings, one commit per crate and standard section. It runs clippy and tests for the crate before each commit and ends with a clean tree.
3. **Verify** (fresh agent, high effort, read-only): reviews each commit for behaviour changes, misapplied rules, new violations, lost contracts, weakened tests and inaccurate messages.

After the workflow:

1. Collect the verifier problems and hand them to one fixer agent. It writes `git commit --fixup=<sha>` commits, writes corrected messages for inaccurate ones, and does a trial autosquash in a throwaway worktree to confirm it applies cleanly with an unchanged tree.
2. Autosquash on `standards`. Reword with an `exec git commit --amend -F <file>` after each target. Every reworded message must keep the `Assisted-by: Claude:Opus-5.5` footer.
3. Check that the tree is identical to the pre-squash tree, that every commit has the footer, and that no commit has a `Co-Authored-By` or `Claude-Session` trailer.
4. Build `ferric`, run every check above on that exact tree, then run e2e.
5. Fast-forward develop-3.x: `git push origin standards:develop-3.x` after confirming `origin/develop-3.x` is an ancestor. Never force-push it.
6. Add the batch's behaviour findings to BUGS.md.

## Lessons from the reviewers

The fixer prompt in standards-wf.js already carries these. They are the mistakes verifiers caught in earlier batches:

- Do not move a value out of an owning guard or pool item across an `.await`; it changes what a cancelled request does.
- Match workspace enums exhaustively. `matches!(self, ...)` and `_` arms hide a wildcard.
- When deleting a doc comment that states a unit, an order or a meaning, put that fact into a name or a type.
- Keep doc comments attached to their item when inserting new items.
- A known open problem gets a `// FIXME:` at the code, not only a line in the commit message.
- Never delete a test without a replacement; never pin wrong behaviour in a test.
- An error type whose `Display` prints the wrapped error returns that error's own `source()`, so chains print each message once. Check the wrapped type: `redis::RedisError` prints its own source.
- Commit messages must be accurate, including claims about dependencies. Check the dependency's source before asserting how it behaves.
- A partial fix must not leave a hand-kept duplicate (for example a validator list next to a shared table).

## Practical notes

- The cloud container's disk allowance is small. Clean up after each run: `find target/debug/build -mindepth 2 -maxdepth 2 -type d -mmin +300 -exec rm -rf {} +`, remove `target/debug/incremental`, and run `docker builder prune -af`. Build with `CARGO_INCREMENTAL=0`.
- A container restart stops a running workflow. Resume it with the run id; finished agents are served from cache. A fixer that was cut off leaves partial commits and edits: reset the branch to the last finished fixer's final commit before resuming.
- The e2e image build in the cloud container needs the proxy CA inside the image. That CA must never be committed (`e2e/images/*/ccr-ca.crt`); revert it after every run.

## Open decisions for the user

1. Which of the remaining bugs in BUGS.md to fix, and in what order.
2. The `redesign` findings that the fixers skipped (per-configuration caches that the Stage API cannot hold, global statics with no owner, typed error classes across crates). They are listed in the workflow results, not in BUGS.md; most need a change to the Stage or loader API first.
3. Whether the proxy `limit` should count per server instead of per worker thread.
