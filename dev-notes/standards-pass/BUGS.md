# Known behaviour bugs (standards pass)

Found while applying the Rust standards (rust-practices.md, doc-version 6) to the codebase. The entries below were still present after the fix commits from 409c0563 on: each one changes observable behaviour, so each needs its own `fix:` commit with docs/ and CHANGELOG.md updates and a test. Items marked FIXME also have a `// FIXME:` comment at the code.

The text comes from automated reviewers that read the code and, where a claim depends on a dependency, its source. Confidence is the reviewer's own. Verify each item before fixing it. Line numbers refer to the tree when the item was found and may have moved.

Counts: 697 entries found, 122 fixed, 525 listed here (some of them partly fixed and reworded to what remains). Entries that need a security decision first are tracked outside this list. Some entries describe the same defect from different reviewers. The found number leaves out 24 older entries of the last section, which were never counted; the listed number includes them.

- Pilot: 23 found, 3 fixed.
- Batch 1: 179 found, 26 fixed.
- Batch 2: 181 found, 22 fixed.
- Batch 3: 163 found, 65 fixed.
- Batch 4: 144 found, 5 fixed.

## Pilot (ferron-fmt, ferron-http-fcgi)

### ferron-fmt

- A string such as "3.14" is written bare and parses back as a float (FIXME in `quoting.rs`).
- A continued line loses its indentation (FIXME in `formatter.rs`).
- Quoting of bracketed IPv6 values is an open question.
- The float 1.0 is printed as 1.
- A comment on a continuation line is dropped.
- `--sort-directives` reorders comments and blank lines.
- `--no-normalize-quotes` behaviour, and clap conflicts among `--check`, `--in-place` and `--output`, need a decision.

### ferron-http-fcgi

- A non-positive limit is not validated; a negative value means unbounded.
- An interpolated environment variable name is dropped.
- An `fcgi` block without a backend is silently disabled.
- `canonicalize` vs absolute path handling differs.
- stderr is read with `unwrap_or_default`.
- Error text has a typo ("supports").

## Batch 1

### FIXME left in code

- `modules/http-traceid/src/stage.rs:101`: ferron.traceid.injected = true is recorded even for HttpResponse::Abort, when no header is injected. Fixing it changes trace output, so it is left as is with a FIXME at the code.
- `modules/http-variables/src/config.rs:145`: The validator accepts interpolated set_var source/regex/variable arguments and an interpolated log_field field name, but the parser's as_str()? drops those whole rules without a diagnostic. Marked with FIXMEs; no test asserts this behaviour.
- `modules/http-variables/src/config.rs:197`: The validator accepts an interpolated `value` inside a set_var block, but the parser ignores it (as_str returns None) and the rule sets DEFAULT_SET_VAR_VALUE ("1"). Marked with a FIXME; no test asserts this behaviour.
- `modules/http-map/src/config.rs:155`: The wildcard pick compares the length of the escaped regex, so each '*' and each escaped metacharacter counts twice. The docs say the longest matching wildcard wins. FIXME added.
- `modules/http-map/src/config.rs:267`: The validator accepts interpolated exact/regex patterns and results, and the docs say values may be interpolated. But parse_map_block uses as_str, which returns None for InterpolatedString, so those entries are silently dropped. FIXME added.
- `modules/http-rewrite/src/config.rs:126`: An interpolated replacement passes validation (the validator accepts InterpolatedString), but parse_rewrite_entry calls as_str(), which returns None for it, so the rule is silently dropped. Marked with a FIXME; no test pins the current behaviour.
- `modules/http-rewrite/src/config.rs:276`: The double-slash collapse also runs on the query string: /a/b?u=<http://x> was rewritten to /c/b?u=http:/x (checked with a throwaway probe test). Marked with a FIXME; no test added.
- `modules/http-rewrite/src/config.rs:301`: A non-origin-form target such as `*` (OPTIONS *) fails the starts_with('/') check even when no rule matched, so it returns a 400 (checked with a probe: run returned false with a response set). Marked with a FIXME; no test added.
- `modules/http-ratelimit/src/backends/memory/token_bucket.rs:146`: ConcurrentTokenBucket::consume with a zero refill rate returns true (throttled success) without taking a token. The stage cannot reach this because rule rates are NonZeroU64, but TokenBucketRegistry/ConcurrentTokenBucket still accept refill_rate 0.0, which the fuzz target and tests use. Left a FIXME instead of a test that would assert the wrong behaviour.
- `modules/http-abuseban/src/registry.rs:348`: FIXME added. record_event_with_config calls check_ban, which evicts an expired ban. When an event arrives before a request, the expiry log, counter and gauge reserved for the first observer are never emitted. Fixing it changes log output.
- `modules/http-replace/src/stage.rs:75`: Replace rules run in reverse configuration order. The docs (docs/configuration/content/response-replace.md:10) say rules apply in order and each sees the output of the earlier ones. apply_replacement wraps the body with rules.into_iter().rev(), so the last rule runs first. A throwaway check confirmed it: with rules foo->bar then bar->qux, the body "foo and baz" becomes "bar and baz" instead of "qux and baz". Not fixed because the fix changes output. A FIXME is at the wrapping loop, and no test asserts the current order.
- `modules/http-response/src/lib.rs:95`: The user-facing `allow` directive description says it allows access 'bypassing block rules', but an address in both lists is denied (block wins), per is_blocked and docs/configuration/routing/response.md. Not changed because it is user-facing text; a FIXME is at the registration, and the code's real behaviour is pinned by address_in_allow_and_block_is_denied.

### ferron-config-ferronconf

- `modules/config-ferronconf/src/translation.rs:212` (medium confidence): An `include ... { ... }` block is pushed inside the per-matched-file loop. Failure scenario: a glob that matches N files applies the block's directives N times, so every directive entry is duplicated N times. A glob that matches 0 files drops the block silently. This form is not documented (syntax.md describes only `include "path"`) and no test covers it.

### ferron-config-json


### ferron-doctest


### ferron-entrypoint

- `entrypoint/src/panic.rs:13` (low confidence): If location() were None, the fallback reports the location inside panic_hook as the crash site, a wrong value presented as the real one (also at lines 24-26).

### ferron-http-abuseban

- `modules/http-abuseban/src/registry.rs:333` (high confidence): The inherent is_banned calls check_ban, which evicts an expired ban, decrements active_bans and returns BanCheck::Expired. `matches!(.., BanCheck::Banned { .. })` throws that variant away. When record_event (rate limit, basic auth, error rate, custom event) is the first thing to see an expiry, the 'Ban expired' log, the ferron.abuseban.expired counter and the active_bans gauge are never emitted for that ban. The 'logged exactly once per ban lifecycle' contract in stage.rs:60-61 and registry.rs:558-559 then fails. Example: an IP is banned, the ban expires, and its next request fails basic auth before the stage sees it; or run_inverse records an error-rate event.
- `modules/http-abuseban/src/registry.rs`: expired bans are swept only once the ban map holds 1024 entries, then each time it doubles. Below that, a ban of a client that never returns stays, so the `active_bans` gauge can over-report and no expiry event is emitted.
- `modules/http-abuseban/src/registry.rs:968` (medium confidence): The test is named 'prevents_double_ban' but accepts up to 5 ban triggers for one IP. That pins the drop-then-remove race (see the line 388 finding) as acceptable behaviour, and the upper bound of 5 is arbitrary, so the test can fail intermittently under load. It reads bans_triggered, which exists only for tests.
- `modules/http-abuseban/src/loader.rs:73` (low confidence): If the global is already set, the stage built just below checks bans in this new abuse_registry, while every event (rate limit, basic auth, and the stage's own custom and error-rate events) goes to the old global registry. Bans would then be recorded but never enforced. In the current entrypoint register_stages runs once per process (entrypoint/src/lib.rs:689), so this does not happen today. The comment accepts the split silently.

### ferron-http-buffer

- `modules/http-buffer/src/stage.rs:53` (medium confidence): The request is taken out of ctx.req, then awaited across body.frame(). If a frame errors (`?` at line 62) or the future is cancelled, ctx.req stays None and the frames already read are lost. Any later reader of ctx.req on the error path (error pipeline, access logging) sees no request. run_inverse does the same with ctx.res at lines 232 and 244.
- `modules/http-buffer/src/stage.rs:62` (medium confidence): A body read error, the expected case being a client that aborts or stalls mid-upload (the Slowloris case this module exists for), becomes an untyped PipelineError::Custom(String) (core/src/pipeline.rs:34-39). The caller cannot tell a client fault from a server failure, so it cannot choose a 4xx or a quiet close over a 5xx and an error log. Same at line 99 for the response body.
- `modules/http-buffer/src/stage.rs:130` (low confidence): The Incremental header is a Structured Field boolean. An sf-item may carry parameters (RFC 8941 section 3.3.6, for example `?1;foo`), and this exact byte compare does not see them, so such a request is buffered instead of answered with 501, and such a response is buffered instead of streamed. The narrower contract is not documented or tested.
- `modules/http-buffer/src/stage.rs:187` (high confidence): The docs (docs/configuration/content/buffering.md:52-58) describe a `ferron.stage.http_buffer` span with `ferron.buffer.capacity` and `ferron.buffer.size`. The stage is named "buffer" (line 141), and span names are `ferron.stage.{stage_name}` (modules/http-server/src/handler/observability.rs:137), so the span is `ferron.stage.buffer`. `ferron.buffer.size` is never set.

### ferron-http-cgi

- `modules/http-cgi/src/util.rs:51` (high confidence): Bug on non-unix builds. A Windows PE file starts with the DOS stub magic "MZ". The "PE\0\0" signature sits at offset e_lfanew, not at offset 0. So every real .exe in cgi-bin falls through to the `_ =>` arm and is rejected with "The CGI program is not executable". It only works when an `.exe` default interpreter entry catches it later.
- `modules/http-cgi/src/stages/file.rs:327` (high confidence): Extension matching works two different ways. `is_cgi_target` lowercases the extension (`format!(".{}", e.to_lowercase())`), and config.rs lowercases `extension` entries. `resolve_executable` looks up `interpreters` and `DEFAULT_CGI_INTERPRETERS` with the raw case, and config.rs stores `interpreter` keys without lowercasing. Failure case: `cgi { extension ".php" }` and a request for a non-executable `index.PHP`. The file is treated as a CGI target, but `.PHP` misses the `.php` interpreter, so the request fails with "Cannot determine the executable".
- `modules/http-cgi/src/stages/file.rs:135` (high confidence): `unwrap_or_default()` discards an I/O error and also hides malformed input. In tokio 1.54.1, if the stream is not valid UTF-8, read_to_string returns an error and leaves `buf` unchanged (tokio-1.54.1/src/io/util/async_read_ext.rs:1376-1377). So a CGI program that writes any non-UTF-8 byte to stderr produces no log line and no `ferron.cgi.stderr_errors` metric, even on a failing exit. The same pattern is at lines 151-154 in the detached task.
- `modules/http-cgi/src/stages/file.rs:130` (medium confidence): `exit_code_option` comes from `child.try_status()` after the response headers are parsed (cegla-cgi-0.2.3/src/client.rs:121), and that call is `try_wait` (zincio-cegla-0.2.3/src/cgi.rs:62-63). So whether a failing script gets a 500 or has its output passed through depends on whether it exited before its headers were read. There is also a mixed path: if the exit code is non-zero and `stderr` is None, the failure metric is emitted but the script's response is served and recorded as a success. With zincio-cegla, stderr is always piped (cgi.rs:33, 58-59), so that branch is dead today.
- `modules/http-cgi/src/stages/file.rs:216` (medium confidence): The path is handed to another program (SCRIPT_FILENAME, DOCUMENT_ROOT). §6a says to use `std::path::absolute`, which does not touch the filesystem. `canonicalize` resolves symlinks, so a script reached through a symlinked root gets the target path. A failure is silently replaced with the relative input. The fast path tests `path.has_root()`, which on Windows is true for `\foo` even though that path is not absolute.

### ferron-http-headers

- `modules/http-headers/src/lib.rs:96` (medium confidence): On a preflight the stage returns Ok(false) without inserting HeadersContext. The pipeline still runs run_inverse for this stage (core/src/pipeline.rs:398-410 pushes the stage before checking Ok(false)), but run_inverse returns early at line 150 because the extension is missing. As a result, configured `header` directives (for example Strict-Transport-Security) are never applied to preflight responses. The preflight also ends the pipeline with a 204 for every OPTIONS request that carries Origin and Access-Control-Request-Method, including when the origin is not allowed or `origins` is empty. A backend's own OPTIONS handling is unreachable in that case.
- `modules/http-headers/src/lib.rs:123` (low confidence): The Origin header is extracted twice (lines 81-85 and 123-128), and a missing or non-ASCII Origin is encoded as the sentinel "" rather than None. apply_cors_headers then compares "" against the configured origins (cors.rs:91), so `origins ""` matches every request without an Origin header. With `origins "*"`, Access-Control-Allow-Origin is added to every response, including non-CORS ones.
- `modules/http-headers/src/cors.rs:106` (medium confidence): methods, headers and expose_headers are checked only as String in the validator (validator.rs:80, 81, 84), never as HTTP method tokens or header names. A value with a control character (or any value HeaderValue rejects) makes the whole Access-Control-Allow-Methods/-Headers/-Expose-Headers header disappear at runtime with no diagnostic. The same holds for origins at line 97.
- `modules/http-headers/src/cors.rs:70` (low confidence): Existing Vary values that are not valid UTF-8 (obs-text bytes are legal, http-1.5.0/src/header/value.rs:563-565) are silently dropped when the header is rewritten with o.insert. The fallback `.unwrap_or(HeaderValue::from_static("Origin"))` (line 80-81) can only be reached if the join fails. That cannot happen, because from_str accepts the same bytes as the source values. If it were reached, it would replace every Vary value with just "Origin". Either case breaks caching on upstream Vary values.
- `modules/http-headers/src/validator.rs:36` (high confidence): The grammar check accepts surplus arguments. `header -X-Powered-By foo` and `header X-A one two` pass validation, and the extra arguments are ignored at runtime (config.rs:71-94 reads only args[1]). The usage string (lib.rs:300) defines exactly one or two arguments. The comment above it (line 35) carries the grammar rule, which belongs in the shared parser.

### ferron-http-jsonerror

- `modules/http-jsonerror/src/config.rs:59` (high confidence): An unknown `format` value (for example a typo such as `format "simpel"`) is silently ignored, and the default problem format is served. The validator (validator.rs:18) accepts any String for `format`, although the docs (docs/configuration/content/json-error.md:14) list only problem and simple. The value is also re-parsed on every error response.
- `modules/http-jsonerror/src/stage.rs:15` (high confidence): The rule that these descriptions must match the HTML error pages lives only in this comment, and the two copies have already drifted. modules/http-server/src/util/error_pages.rs:48 has `418 => "This server (a teapot) refuses to make coffee! ☕"`, and here it is `418 => "This server refuses to make coffee!"`.
- `modules/http-jsonerror/src/stage.rs:112` (high confidence): The docs say the stage sets the `ferron.json_error.format` and `ferron.json_error.status_code` span attributes (docs/configuration/content/json-error.md:88-93). The crate never calls get_span_attributes, so the documented attributes are never emitted.

### ferron-http-map

- `modules/http-map/src/config.rs:234` (high confidence): ServerConfigurationValue::as_str returns None for InterpolatedString (core/src/config/mod.rs:299-307), but the validator accepts InterpolatedString for the map destination (validator.rs:62-66), exact pattern and result (162-182), and regex pattern and result (199-219). Such entries pass validation and are then silently dropped at runtime: here, at line 259-260 for regex, and at line 206 (`destination.as_str()?`), which drops the whole map. The regex compile check at validator.rs:221 also skips interpolated patterns. No test uses an interpolated value.
- `modules/http-map/src/config.rs:65` (medium confidence): An unknown or unset source variable resolves to "" and is then matched as if it were real input. `exact "" x` or a wildcard `*` matches a missing variable, and a typo in the source variable name is never reported. The Interpolated branch cannot fail (as_string_with_interpolations returns Some for InterpolatedString, core/src/config/mod.rs:316-343), so its unwrap_or_default handles a case that cannot happen.
- `modules/http-map/src/config.rs:114` (medium confidence): This is a hand-rolled max with mut state, plus a second if-let on a variant already matched. Specificity is measured as the length of the escaped regex, so escaping inflates it. For source "...abcd", pattern "...*" (3 literal chars, regex `^\.\.\..*$`, length 11) beats "*abcd" (4 literal chars, regex `^.*abcd$`, length 8). The comment admits the approximation, which is a rule that lives only in a comment.
- `modules/http-map/src/config.rs:147` (medium confidence): This hand-rolls the `$N` replacement grammar that the locked regex crate already implements (Captures::expand, regex-1.13.2/src/regex/string.rs:1885-1935). The hand-rolled version cannot write a literal `$1` (expand has `$$`), does not support named groups or `${1}a`, and keeps an unmatched reference literally, where expand gives an empty string. The contract is undocumented and untested on either side of the boundary.

### ferron-http-ratelimit

- `modules/http-ratelimit/src/validator.rs:375` (high confidence): The directive is registered as `usage: "bucket_ttl <duration>"` (loader.rs) and parsed with `as_duration` (config.rs:312, which accepts "10m" and floats), but the validator requires an integer. `bucket_ttl "10m"` is rejected at load, while the parser would accept it.
- `modules/http-ratelimit/src/validator.rs`: arguments on a `rate_limit { }` block are never rejected.
- `modules/http-ratelimit/src/validator.rs:307` (medium confidence): In a global `rate_limit` block that contains `zone`, only the `zone` entries are checked. Every other directive in that block (unknown names, `rate "abc"`, `deny_status 9999`) skips the allowed-directive check, the value checks and `check_unused_subdirectives!`. The `rate_limit` entries are still read by `parse_rate_limit_config` with inheritance (config.rs:268), so unvalidated values reach the parser's defaulting.
- `modules/http-ratelimit/src/validator.rs:509` (high confidence): The doc says "exactly one" (and names `min_value` while the parameter is `min`), but the function only reads `args.first()`; extra arguments pass. Arity is inconsistent elsewhere too: `key` (404) and `deny_status` (434) accept zero arguments (`if let Some(value) = entry.args.first()`), so `deny_status` with no argument is silently 429; `type` and `timeout` ignore extra arguments; `timeout 0` passes, making every Redis call time out (fail-open then disables limiting).
- `modules/http-ratelimit/src/backends/redis.rs:110` (medium confidence): The shared Lua bucket trusts each Ferron node's wall clock (`ts = now_ms`). With clock skew between nodes, a node that is behind writes an older `ts`, and a node that is ahead then refills `elapsed * refill_rate` extra tokens, so the shared limit over-grants. A clock before the epoch becomes `0` silently.
- `modules/http-ratelimit/src/stage/mod.rs`: a memory-backed throttled rule whose throttled consume fails, and a Redis error during the throttle retry with fail-closed, deny without the rejection metric, span result or access-log field.

### ferron-http-replace

- `modules/http-replace/src/stage.rs:64` (high confidence): Real bug: rules run in reverse configuration order. The last rule wraps the raw body first (innermost), so its replacer sees the data first, and the first rule runs last. docs/configuration/content/response-replace.md:10 and :32 say rules apply in order and that `replace "foo" "bar"` then `replace "bar" "baz"` turns `foo and foo` into `baz and baz`. The code gives `bar and bar`: bar->baz runs on the raw body and finds nothing, then foo->bar runs. config.rs:26 also says "apply in order". No test covers chained rules: stage.rs test_multiple_replacements uses independent rules, and e2e/tests/response/replace.rs has one rule.
- `modules/http-replace/src/lib.rs:71` (high confidence): The directive description says the opposite of what the code does. `replace_last_modified true` sets `preserve_last_modified = true` (config.rs:66 via `get_flag`), so the header is kept. `false` removes it (stage.rs:208-210). The docs say `replace_last_modified <preserve: bool>`. The crate doc at lib.rs:9 also says "Whether to preserve".
- `modules/http-replace/src/stage.rs:82` (high confidence): The Content-Type parse does not cover the media-type grammar it claims. RFC 9110 section 8.3.1 says type and subtype are case-insensitive, but the comparison is byte-exact, so `Content-Type: Text/HTML` is skipped under the default `text/html` filter. Also, `.split(';').next()` never returns None, so `.unwrap_or(&ct_str)` is a dead fallback (5.2).
- `modules/http-replace/src/body_replacer.rs:58` (medium confidence): The body's lifecycle is spread over `once`, `replaced`, `buffer` (None and Some(empty) mean the same thing) and `pending_frame`. Phases (searching with a tail, passing through after the one `once` match, a trailer held back, inner ended) exist only as combinations of these fields. Side effects: (a) after the inner body returns None, the next poll polls the inner body again (line 87). http-body-1.x src/lib.rs:60-61 says an implementation "should" keep returning None, so this relies on a soft contract. (b) A frame shorter than `searched.len()`, and the final flush of `Some(vec![])`, each produce an empty data frame (lines 93, 176). `once: bool` in ReplaceRule (config.rs:17) is a mode encoded as a bool.
- `modules/http-replace/src/validator.rs:19` (high confidence): `replace` takes exactly two arguments (docs: `replace <search: string> <replacement: string>`), but `..` accepts a third and later argument, which the parser then ignores without a diagnostic. Example: `replace "a" "b" "c"` validates and "c" is dropped.
- `modules/http-replace/src/validator.rs:50` (high confidence): The message says "exactly one", but zero arguments are accepted (`else { continue; }` at line 45) and documented as a bare flag that means true. The same applies to `replace_last_modified` at line 80 (docs line 70: "A bare `replace_last_modified` sets it to `true`"). The message states a rule the code does not enforce.

### ferron-http-response

- `modules/http-response/src/config.rs:162` (high confidence): get_entries(.., true) returns entries from every layer, most specific first (core/src/config/layer.rs:127-143). An `abort false` entry does not stop the loop, so it falls through to an inherited `abort` and returns abort=true. Failure: host block has `abort`, a nested `location /health { abort false }` still aborts /health. LayeredConfiguration::get_flag (layer.rs:344) returns the first layer's value, so this module disagrees with core's flag semantics.
- `modules/http-response/src/lib.rs:102` (high confidence): The directive description says allow bypasses block, but is_blocked and the docs make block win. Directive help text misleads operators.
- `modules/http-response/src/stage.rs:103` (medium confidence): docs/configuration/routing/response.md:158 documents span attribute values `abort`, `ip_block`, `status_rule` and an `error.type` attribute; the code emits `block` (line 105) and `status` (line 161) and never sets `error.type`. No test pins these strings although dashboards match them (5.1: matched text needs a test).
- `modules/http-response/src/validator.rs:130` (medium confidence): Unknown directives inside a `status` block are accepted with no diagnostic (a typo like `boby "x"` silently does nothing). The `http_status` subblock link in lib.rs is not read by any validator (only DirectiveRegistry stores subblock_link). early_hints in the same validator uses check_unused_subdirectives!.
- `modules/http-response/src/stage.rs:390` (medium confidence): A `link` value that is not a valid header value (control characters) passes validation (validator.rs only checks it is a String) and is dropped on every request with no log. The operator's config is ignored silently.
- `modules/http-response/src/validator.rs:177` (medium confidence): The validator accepts `early_hints false { link ... }`, but parse_early_hints_config (config.rs:301) never reads the boolean, so hints are still sent. An accepted argument that does nothing.
- `modules/http-response/src/config.rs:30` (low confidence): `location` only means something for 3xx codes; on any other code it is silently ignored (stage.rs:229-276), and the validator does not reject or warn on it.

### ferron-http-rewrite

- `modules/http-rewrite/src/config.rs:127` (high confidence): Validator and parser disagree. validator.rs:53-55 accepts an interpolated regex (as_string_with_interpolations) and validator.rs:63-67 accepts ServerConfigurationValue::InterpolatedString as the replacement. At runtime ServerConfigurationValue::as_str returns None for InterpolatedString (core/src/config/mod.rs:299-306), so parse_rewrite_entry returns None and parse_rewrite_config silently drops the rule. Failure scenario: `rewrite "^/a/(.*)" "/{{env.PREFIX}}/$1"` passes validation, then never applies, with no log or error. The same Option-returning `.ok()?` on the regex build (line 138) also hides a failure instead of reporting it.
- `modules/http-rewrite/src/config.rs:301` (high confidence): `rewritten` is path plus query (lib.rs:226-230 builds `path?query`), so the collapse also rewrites the query string. Failure scenario: GET /login?next=<https://example.com/x> with a matching rule whose `allow_double_slashes` is false yields query `next=https:/example.com/x`. The docs say the option preserves double slashes "in the URL", but collapsing inside a query value breaks it. The loop also reallocates the whole string on every pass.
- `modules/http-rewrite/src/config.rs:324` (medium confidence): The check runs after every rule, whether or not the rule matched. If the input URL does not start with '/', the first evaluated rule reports InvalidRewrite even though it did not match. http::Uri::path returns "" when there is no path (http-1.5.0/src/uri/mod.rs:439-445, authority-form CONNECT) and "*" for `OPTIONS *`. Failure scenario: `OPTIONS * HTTP/1.1` to a host with any rewrite rule gets 400 and a ferron.rewrite.invalid metric blaming rule 1.
- `modules/http-rewrite/src/config.rs:318` (medium confidence): Whether a rule matched is inferred by comparing strings, after a clone and an allocation on every rule, matched or not. A rule that matches but produces the same URL (identity replacement, for example `rewrite "^/(index\.html)$" "/$1" { last }`) counts as not matched, so `last` does not stop the chain and no step is recorded. Regex::replace already returns Cow::Borrowed when there is no match.
- `modules/http-rewrite/src/config.rs:311` (medium confidence): resolve_path_metadata returns Option<(bool, bool)> built from `result.ok()` (line 241), so a permission error or I/O error is indistinguishable from a missing path, and the (bool, bool) pair can encode the impossible state (true, true). The MetadataCache tuple `(bool, bool, Instant)` has the same shape. A rule with `file false` then applies to a file the server could not stat.
- `modules/http-rewrite/src/lib.rs:100` (high confidence): The code (config.rs:313) treats `directory false` as "skip this rule when the path is a directory" with default true; it never restricts a rule to directories only. docs/configuration/routing/rewrite.md says "Apply this rule when the URL corresponds to a directory", default true. The `file` description at line 111 has the same error. Users reading the registry help get the opposite meaning.
- `modules/http-rewrite/src/lib.rs:264` (medium confidence): The parse error and the Uri::from_parts error (lines 272-277) are discarded, and unlike InvalidRewrite these 400 paths emit no ferron.rewrite.invalid metric, no span attributes and no log. Failure scenario: replacement producing `/a b` returns 400 with nothing saying which rule caused it. ctx.original_uri is also set (line 258) before these failures.

### ferron-http-scgi

- `modules/http-scgi/src/config.rs:47` (high confidence): The validator (validator.rs:19) accepts `InterpolatedString` for the environment name. `as_str` returns `None` for it, so the `environment` entry is skipped without any error.
- `modules/http-scgi/src/config.rs:27` (medium confidence): `scgi { environment "A" "B" }` without a `backend` passes validation, because the validator does not require a backend. At runtime `backend_server?` returns `None`, and the stage returns `Ok(true)` (stage.rs:47-50), so SCGI is silently not applied. A misconfiguration becomes "not configured".
- `modules/http-scgi/src/stage.rs:81` (medium confidence): Errors in the backend URL (parse failure, missing host or port, a scheme other than tcp or unix, lines 81-111) are configuration errors. They are found on every request and returned as free-form `PipelineError::custom` strings. The validator only checks that the argument is a string (validator.rs:16-18). A bad `backend` passes validation and fails every request. On non-Unix platforms a `unix://` backend also fails only at request time (util.rs:59-64).
- `modules/http-scgi/src/stage.rs:120` (medium confidence): The `ferron.scgi.failures` counter is described as "Number of SCGI requests that failed before a backend response was returned" (lines 262-265). It is only incremented on the 503 path. Other connect errors (this line), URL errors, and errors from `client_handle_scgi` (line 131) return without counting, so the metric undercounts its own description.
- `modules/http-scgi/src/util.rs:62` (high confidence): The user-visible error text has a typo ("supports"). It is also a free-form string where `ErrorKind::Unsupported` already carries the class.
- `modules/http-scgi/src/stage.rs:212` (low confidence): `environment` is a `HashMap`, and `CgiBuilder::var` uppercases the key (cegla-0.2.3/src/client/request.rs:25-27). If two configured names differ only in case (`environment "a" "1"` and `environment "A" "2"`), which value wins depends on HashMap iteration order. The order of the SCGI header block also varies between runs.

### ferron-http-traceid

- `modules/http-traceid/src/config.rs:50` (high confidence): An invalid header_name (for example 'x trace' or a non-token character) is silently replaced by the default x-ferron-trace-id. The validator only checks that the value is a String (validator.rs:27), so the bad config is accepted with no diagnostic.

### ferron-http-variables

- `modules/http-variables/src/config.rs:113` (high confidence): The validator (validator.rs:52-63) accepts `InterpolatedString` for source, regex and variable. `ServerConfigurationValue::as_str` returns `None` for `InterpolatedString` (core/src/config/mod.rs:299-307), so this `?` drops the whole rule without any error. The same happens at line 128 (`.build().ok()?`), which drops a rule whose regex fails to compile. Example: `set_var request.uri.path "^/{{prefix}}" v` passes validation and never matches. The validator and the parser are two copies of one rule that disagree.
- `modules/http-variables/src/config.rs:148` (high confidence): `validate_value_entry` (validator.rs:128-137) accepts an `InterpolatedString` value, but `as_str` returns `None` for it. The rule then keeps the default "1" without any error. Only the first `value`, `case_insensitive` or `negate` entry is read. Duplicates are neither rejected by the validator nor used.
- `modules/http-variables/src/config.rs:91` (high confidence): `validate_log_field_entry` (validator.rs:177-186) accepts an `InterpolatedString` field name. `as_str` returns `None` for it, so the `log_field` rule is dropped without any error.
- `modules/http-variables/src/config.rs:176` (medium confidence): An unresolvable source (for example a typo such as `request.header.usr_agent`) is treated as an empty string. With `negate`, that sets the variable on every request. "Unknown" cannot be told apart from "present and empty" (§5.1 unknown stays unknown, §5.2 `unwrap_or_default`). The validator does not check that the source name is known.
- `modules/http-variables/src/validator.rs:6` (low confidence): The list of known sub-directives is written three times: this const (used only in the error text), the match arms at lines 88-97, and the directive registration in lib.rs:59-91. They can drift apart. The `_` arm at line 98 returns an error for the first unknown key in HashMap order, so which error is shown varies between runs. That makes the later `check_unused_subdirectives!` (line 108) dead for this block.

### ferron-metrics-process

- `modules/metrics-process/src/linux.rs:88` (medium confidence): `std::thread::available_parallelism` replaces the `num_cpus` crate, and the rest of the workspace already uses it (core/src/runtime.rs:194, modules/http-proxy/src/connections/mod.rs:207). windows.rs:109 has the same call. This is the only use of `num_cpus` in these crates.

### ferron-passwd


### ferron-serve


## Batch 2

### FIXME left in code

- `modules/http-fauth/src/config.rs:287`: The idle_timeout sub-directive inside auth_to is validated but ignored. The pool applies the client-wide DEFAULT_IDLE_TIMEOUT to every backend. Left with a FIXME.
- `modules/http-fauth/src/client.rs:75`: In SendRequestWrapper::wait_ready the Ready branch is empty, so a ready pooled connection is reused however long it sat idle. The deadline is checked only while the connection is pending, and only when the connection wakes the task, because no timer is registered. Left with a FIXME.
- `modules/ocsp-stapler/src/fetch.rs:42`: Left in place with a FIXME. When rustls_native_certs::load_native_certs reports any error, every native certificate that did load is thrown away and only webpki-roots are used. Fixing this would change behaviour.
- `modules/http-static/src/validator.rs:43`: An error_page entry with fewer than 2 arguments passes validation (args(*) accepts any count), and ErrorPageStage skips it at runtime without a diagnostic. Rejecting it would change which configs are accepted, so I only marked it with a FIXME at the validator.

### ferron-admin-api

- `modules/admin-api/src/handlers/status.rs:35` (low confidence): An mtime before the epoch, which the clock cannot represent here, is reported as 0, and a client cannot tell it from a real value.

### ferron-core

- `core/src/shutdown.rs`: the reload outcome is still a token plus an `Option<String>` where None means success, and it finishes only if every exit path calls `set_state`. Module start failures on reload are now reported.
- `core/src/config/mod.rs:469` (high confidence): This breaks the Ord and Eq contracts. NaN compares Equal to 1.0 and to 2.0 while 1.0 < 2.0, so the order is not transitive. cmp returns Equal for NaN vs NaN while the derived PartialEq returns false, and `impl Eq` (line 453) claims reflexivity, which a NaN Float breaks. ServerConfigurationMatcherExpr derives Ord over this type, so sorting or BTreeMap use of matcher expressions with a NaN literal gives unspecified results. The comment is also wrong: f64::total_cmp is a total order.

### ferron-http-fauth

- `modules/http-fauth/src/config.rs:207` (high confidence): `ForwardedAuthConfig::idle_timeout` is parsed here but never read anywhere in the crate (grep shows no use in stage.rs or client.rs). The client uses its own `idle_timeout: Some(Duration::from_millis(DEFAULT_KEEPALIVE_IDLE_TIMEOUT))` (client.rs:314), which is always `Some` and is used as a wait deadline in `wait_ready`, not as an idle expiry. The idle check that exists, `SendRequestWrapper::check_ready` (client.rs:82), is never called. So the `idle_timeout` directive is accepted, validated and documented, but pooled connections never expire by idle time.
- `modules/http-fauth/src/config.rs:199` (high confidence): The validator accepts any `Number` for `limit` (validator.rs:69). A negative limit is silently turned into `usize::MAX` instead of being rejected. `limit 0` becomes `Semaphore::new(0)` via `pool.set_local_limit` (connpool-0.2.1/src/lib.rs:95-97) and `pull_with_wait_local_limit` then awaits `acquire_owned` forever (lib.rs:141-149), so every request to that backend hangs.
- `modules/http-fauth/src/client.rs`: the first local limit seen for a backend URL wins, so a different `limit` for the same URL is silently ignored. The map is keyed by URL only while the pool key also includes `unix_socket`, and it uses `tokio::sync::RwLock`.
- `modules/http-fauth/src/client.rs:154` (high confidence): The sender is taken out of the `Option`, awaited, then written back. If the future is cancelled (client disconnect drops the pipeline) or `send_request` returns `Err` via `?`, the slot stays `None` and the live connection is lost. The take is not needed: hyper's `send_request(&mut self, ..)` returns a future that does not borrow `self` (hyper-1.12.0/src/client/conn/http1.rs:230-234, http2.rs:161-165). The `Option` exists only for this pattern; both constructors always set `Some`, so `None` and the error string "send_request wrapper empty" are a fake state (2.1/2.6).
- `modules/http-fauth/src/client.rs:115` (medium confidence): The `Ready(Ok)` branch has an empty `if` with a musing comment; it computes a value and discards it. Separately, the `Pending` branch checks the deadline only when the future is polled again; nothing registers a timer, so if the connection never wakes the waker (an HTTP/1 connection returned to the pool at stage.rs:275 while its response body is still being streamed to a slow client by `on_auth_failure`), the deadline never fires and the request waits while holding a pool permit.
- `modules/http-fauth/src/stage.rs:134` (high confidence): `http::request::Builder::headers_mut` returns `None` when an earlier builder step failed, here an invalid `uri(auth_uri)` built from `backend_url` (plus path/query with `append_uri`). The real `InvalidUri` error is discarded and the log says "Failed to get headers for auth request", which misleads the operator.
- `modules/http-fauth/src/config.rs`: an `idle_timeout` that does not parse is ignored, and an invalid `method` silently falls back to GET.

### ferron-http-fproxy

- `modules/http-fproxy/src/lib.rs:241` (medium confidence): A config parse error on the forward-proxy stage passes the request on to later stages (fail open) and logs an error on every request. The error type is `Box<dyn Error + Send + Sync>` with a `format!` string (config.rs:95, 191), not a typed variant. The validator rejects the only current error (bad http_version) at load, so this path is reachable only if the two grammars drift.

### ferron-http-static

- `modules/http-static/src/stages/static_file.rs:185` (high confidence): The validator accepts `ServerConfigurationValue::InterpolatedString` for `file_cache_control` (validator.rs:44), but `as_str` returns `None` for that variant (core/src/config/mod.rs:299-306). So an interpolated `file_cache_control` is accepted at startup and then never sent. No Cache-Control header appears, and nothing is logged.
- `modules/http-static/src/stages/static_file.rs:142` (medium confidence): `with_cache_control` sends an empty `Cache-Control:` header when the value is not a valid header. `delta_if_none_match_reply` (line 624-630) and `build_etag_header_map` omit the header for the same value. So one configured value has two behaviours, and the string is re-parsed on every response. `unwrap_or_else` hides the wrong value (5.2).
- `modules/http-static/src/stages/listing.rs:414` (medium confidence): On Unix, a file name that is not UTF-8 is replaced with U+FFFD before `urlencoding::encode(&filename)` (lines 327, 345) builds the href. The link then points at a name that does not exist, and clicking it gives 404. Line 411 (`let Ok(entry) = entry else { continue; };`) also drops read_dir errors silently, so the listing can be incomplete with no log.
- `modules/http-static/src/stages/static_file.rs:236` (medium confidence): Both stages take `ctx.http.req` and `ctx.file` out, then `?` or await before putting them back: static_file.rs:244-246 and `serve(..).await?` at 257-264, and listing.rs:66-76 and the `spawn_blocking(..).await ... ?` at 131-137. On an error, or when the file pipeline's `zincio::time::timeout` (http-server/src/handler/file_pipeline.rs:480-500) drops the future, the request is gone from the context. The handler restores a clone only when error config exists (handler/mod.rs:1005, 1041-1042). Inverse stages and other consumers see `req == None`.
- `modules/http-static/src/validator.rs:57` (high confidence): The comment is false, and it carries a rule that belongs in the check. ErrorPageStage does not enforce anything: `split_last` plus `code_args.is_empty()` just `continue`s (error_page.rs:63-68). A status argument that is a non-numeric String, an out-of-range number, or an InterpolatedString never matches (`names_code`, error_page.rs:102-111). So `error_page 404` (one argument) or `error_page abc /x.html` passes validation and silently does nothing.
- `modules/http-static/src/validator.rs:67` (medium confidence): The validator checks the first `file_cache_control` entry in a block. The runtime `get_value` uses the last entry (core/src/config/layer.rs:251). With two entries in one block, the one that is used is never checked. The `directory_listing` best-practice warning has the same split: `first_flag` reads the first entry, and the runtime `get_flag` reads the last (layer.rs:349).
- `modules/http-static/src/stages/static_file.rs:1007` (medium confidence): `find_precompressed` opens and stats the precompressed file, drops the handle, and `full_body_reply` reopens it by path. That creates a second failure path (the `# Errors` contract exists only because of it) and lets Content-Length come from a different open than the body. `SelectedDelta` already keeps its `ReusedFile`, so the two variants follow different patterns. `find_precompressed` also skips every open error (permission denied, refused symlink) as if the file were missing (line 861-865), where dictionary.rs separates NoSidecar from Unreadable. It also builds the path through `to_string_lossy` (line 855).
- `modules/http-static/src/stages/error_page.rs:75` (low confidence): A configured error page that cannot be opened (missing, permission denied) or stat'ed is skipped with no log, and the client gets the built-in page. Separately, when placeholders are on, `placeholder_response` reopens the same path with `zincio::fs::read_to_string(path)` (line 146) and discards the handle opened here. A read error or non-UTF-8 content turns into `None` through `.ok()?` and the file is served raw, with no signal.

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

- `modules/http-basicauth/src/validator.rs:184`: A typed PasswordHash in the validator would reject configurations that are accepted at present (truncated hashes, interpolated plaintext values). FIXME left.
- `modules/http-basicauth/src/config.rs:83`: The validator accepts an interpolated realm, but the parser reads it with as_str and falls back to the default realm. FIXME left.
- `modules/http-canary/src/lib.rs:419`: Hash affinity requires the variable to be in ctx.variables, so built-in variables such as request.uri.query.<param> and request.cookie.<name>, which the docs tell users to use, always fall back to the client IP. Fixing it changes variant assignment. FIXME added.
- `modules/http-canary/src/validator.rs:97`: The validator accepts an interpolated canary name, but the parser reads it with as_str, so the whole block is silently ignored. Rejecting or resolving it changes accepted config. FIXME added.
- `modules/http-canary/src/validator.rs:279`: The validator accepts an interpolated affinity name, but the parser ignores it and falls back to ip affinity. Changes accepted config. FIXME added.
- `modules/http-canary/src/lib.rs:173`: set_cookie is not registered in the directive registry, so `ferron directives` omits it. Adding it changes command output. FIXME added.
- `docs/configuration/routing/canary.md`: The ttl row says to omit ttl to keep the browser-session default, but omitting it gives a persistent 7-day cookie, as the same page says elsewhere. Docs are outside this refactor unit; not changed.

### ferron-http-basicauth

- `modules/http-basicauth/src/stage.rs:237` (high confidence): For CONNECT the stage answers 407 with Proxy-Authenticate, but it only ever reads Authorization. A standard proxy client answers a 407 with Proxy-Authorization, which is ignored, so authentication gets 407 again (e.g. `curl -x http://user:pass@proxy https://...`). No other stage in the tree maps Proxy-Authorization to Authorization. Non-CONNECT forward-proxy requests also get 401 instead of 407.
- `modules/http-basicauth/src/config.rs:75` (high confidence): The validator accepts an interpolated realm (validate_single_string_entry uses as_string_with_interpolations), but the runtime uses as_str(), which returns None for InterpolatedString. A realm such as "{{env.REALM}}" passes validation and is silently replaced by 'Restricted Access'.
- `modules/http-basicauth/src/brute_force.rs:95` (high confidence): No success path calls clear(). It is only called when an expired lockout is found, so earlier typos still count against a user who has since authenticated successfully.
- `modules/http-basicauth/src/validator.rs:267` (high confidence): Only args.first() is examined, so extra arguments are accepted and ignored (`alice "$argon2id$..." junk`). validate_positive_number_entry claims 'exactly one' the same way.
- `modules/http-basicauth/src/stage.rs:120` (high confidence): The realm is placed in an RFC 7235 quoted-string without escaping. HeaderValue::from_str accepts `"` and `\`, so a realm containing a quote produces a malformed challenge that passes validation.
- `modules/http-basicauth/src/stage.rs:238` (high confidence): An Authorization header with non-visible-ASCII bytes becomes None and is recorded as `skip` (no credentials sent), while other malformed credentials are recorded as `failure`.

### ferron-http-canary

- `modules/http-canary/src/lib.rs:459` (high confidence): `hash` affinity is broken for built-in variables. `resolve_variable("request.cookie.user_id" / "request.header.x" / "request.uri.query.bucket")` returns the real value, but these names are never keys of `ctx.variables`, so `is_unresolved` returns true and the key falls back to the client IP. The doc comment's premise is also false: the `resolve_variable` fallback is `ctx.variables.get(n).cloned()` (types/http/src/variables.rs) and does not echo the name. The documented example `affinity hash request.cookie.user_id` hashes the IP.
- `modules/http-canary/src/ring.rs:53` (high confidence): Each weight is clamped to 100 independently, which silently changes the configured ratio. `variant stable 900` with `variant next 100` gives a 50/50 split, not 90/10. `200` vs `100` also gives 50/50. The validator accepts any weight >= 1, and docs/configuration/routing/canary.md says assignment follows the weights.
- `modules/http-canary/src/lib.rs:234` (medium confidence): The ring cache is keyed by layer addresses and does not keep those layers alive. The cached value holds the parsed config, so a hit returns it unverified. `register_modules` clears the map on reload, but in-flight requests of the old generation can reinsert old addresses after the clear. Once the old config is freed, a new layer allocated at the same address gets the stale canary config. The comment claiming entries are 'naturally invalidated' is not true.
- `modules/http-canary/src/config.rs:126` (high confidence): The validator accepts an `InterpolatedString` for the canary name (validator.rs:93) and the affinity name (validator.rs:287), but the parser uses `as_str()`, which returns None for it. `canary "{{env.NAME}}"` passes validation and the canary is silently disabled. `affinity header "{{env.H}}"` passes and silently hashes the IP.
- `modules/http-canary/src/validator.rs:238` (high confidence): `set_cookie`, `secure` and `httponly` check only the argument count. `get_flag` treats any non-boolean as true, so `set_cookie "false"`, `secure 0` or `httponly "no"` are accepted and turn the flag on.
- `modules/http-canary/src/lib.rs:144` (high confidence): The `cookie` directive takes no argument. The parser ignores any argument and the docs show `cookie { ... }`.

### ferron-http-server

- `modules/http-server/src/handler/request_utils.rs:45` (high confidence): When HTTP/2 or HTTP/3 cookie fields are joined, any field with non-ASCII bytes is skipped, and the `insert` then replaces all Cookie headers. If at least one other field is ASCII, the skipped cookie disappears from the request without any error.
- `modules/http-server/src/server/quic.rs:177` (high confidence): Bug: the `None` sentinel is queued right after the endpoint tasks are handed to the primary threads (an unbounded channel send that does not wait). Errors from build_endpoint are sent later by those tasks, so they normally arrive after the sentinel. new() then returns Ok, the receiver is dropped, and the failed send is discarded by unwrap_or_default. An HTTP/3 endpoint can fail to start with no error or log, contrary to the `# Errors` contract.
- `modules/http-server/src/server/unix.rs:527` (medium confidence): A relative socket path is canonicalized only if it already exists, so its form depends on whether a previous socket file is there. `a.sock` and `./a.sock` pass duplicate detection on a first start. A symlink at the path is resolved, so build_unix_listener then removes the target socket.

### ferron-http-static

- `modules/http-static/src/util/range.rs:95` (high confidence): The parser does not follow the grammar. `u64::from_str` accepts a leading `+`, so `bytes=+0-+5` is served as a range although positions are 1*DIGIT. Empty list elements the #rule allows (`bytes=0-1,`) are InvalidSyntax. A position of digits that overflows u64 is treated as a syntax error (200) instead of an out-of-range position.
- `modules/http-static/src/util/etag.rs:74` (high confidence): A second, partial entity-tag list parser lives beside ferron_http::entity_tag, which if_none_match_lists already uses. It strips quotes and treats backslash as an escape (not in the entity-tag grammar). As a result `If-Match: "*"` (an entity tag whose opaque value is `*`) equals the wildcard and passes the precondition instead of 412, and unquoted or unterminated tags match in not_modified_etag. Tests split_etag_with_escaped_quotes and split_etag_weak pin this.
- `modules/http-static/src/util/file_stream.rs:197` (high confidence): EOF before `remaining` is consumed ends the stream as success. If a file is truncated while being served, the body is silently short. In multipart/byteranges (chunked, no Content-Length), MultipartByterangeBody treats the short part as finished and goes on to the next part and the closing boundary, so the client receives a well-formed response whose part is shorter than its content-range.
- `modules/http-static/src/stages/reply.rs:53` (low confidence): The builder error is discarded, so a 500 caused by an invalid header leaves no log saying which header or why.

## Batch 4

### FIXME left in code

- `modules/http-proxy/src/connections/stats.rs:90`: The counters were renamed, but the sentinel for an unset local limit stays. On 32-bit targets a larger configured limit saturates to usize::MAX and is not reported today; removing the sentinel would start reporting it. Left in place with a FIXME.
- `modules/http-proxy/src/config/tls_files.rs:21`: Not moved. `register_stages` creates a `ProxyState` per load, so with an owner there, requests of the previous load would keep using its files and TLS client cache after a reload. With the globals they use the replaced ones, so this would change observable behaviour. FIXMEs mark both statics.
- `modules/http-proxy/src/proxy/ext_connect.rs`: Found while checking the comment finding, by reading the code and not reproduced. `handle_extended_connect` takes the connection out of the pool item to return it later, but `try_send_with_pool` has already taken it out, so it is always `None`. The HTTP/2 connection is dropped after an extended CONNECT instead of going back to the pool. A fix changes behaviour, so there is only a FIXME and no test.
- `types/http/src/trace_context.rs:92`: Existing bug left in place with a FIXME: parse_traceparent accepts version ff, any text as the version, and ids of only zeros, which W3C Trace Context makes invalid. A fix changes which requests keep their trace.
- `types/tls/src/config.rs:420`: Not in the audit list. `ocsp { enabled false }` is reported as disabled OCSP by the best-practice check, but OcspConfig::from_config ignores the nested directive and keeps stapling on. A fix would change behaviour, so it has a FIXME.
- `modules/http-server/src/server/client_auth_suppliers.rs:246`: Requiring a value from check_merged_client_auth would make build_listeners run that check, which could refuse a configuration it accepts. Left in place with a FIXME at the `.last()` call. The NormalizedPorts half is done.
- `modules/http-server/src/client_auth.rs:341`: Reading HostMap and HostnameRadixTree shows the default is unreachable: an inserted block is always found under its own filters. Returning None would not fail closed either, because check_policy accepts a missing policy on cleartext connections and on TLS without client auth. A real refusal needs an added refusal state. No FIXME added, since there is no reachable problem.

### ferron-http

- `types/http/src/trace_context.rs:38` (high confidence): parse_traceparent does not follow W3C Trace Context. The version is not checked at all (empty, `zz` or the forbidden `ff` pass), all-zero trace-id and parent-id are accepted, uppercase hex is accepted and lowercased, and a higher version with extra fields is refused. Scenario: `00-00000000000000000000000000000000-0000000000000000-01` from a trusted client is adopted and propagated as the request's trace.

### ferron-http-proxy

- `modules/http-proxy/src/proxy/pool.rs:845` (high confidence): The two upgrade messages are swapped. `Err(e)` here comes from `hyper::upgrade::on(resp_for_upgrade)`, the backend side, but is logged as frontend. The `None` arm of `upgraded_future.await` (line 824) is the client upgrade prepared from the client's request extensions, but is logged as `backend HTTP upgrade failed`. An operator debugging a failed WebSocket upgrade looks at the wrong side.
- `modules/http-proxy/src/proxy/ext_connect.rs:164` (high confidence): This is the `None` arm of the upgrade future made by `zincio_http::prepare_upgrade` on the client's request, so the client-side upgrade failed, not the backend's.
- `modules/http-proxy/src/proxy/ext_connect.rs:135` (medium confidence): When the backend closes its side, `copy` flushes but never shuts down `client_tx`. The `tokio::io::split` read half is still held by the request body stream, so dropping the write half does not close the upgraded stream. A client that keeps its send side open does not see end of stream. The HTTP/1 path uses copy_bidirectional, which does shut down.
- `modules/http-proxy/src/types/health.rs:90` (medium confidence): `method: Head` with `body_match` is representable, and the body match is then silently ignored: probe_succeeded sets body_ok = true when the method is not GET. The `enabled: bool` beside all the other fields is the same product shape.

### ferron-observability

- `types/observability/src/sink_builder.rs:59` (medium confidence): A provider error is discarded with no log, and an unknown or non-string provider name is skipped silently at lines 45 to 51. If a provider fails here, that global backend simply receives no events. The five current providers always return Ok, so the error half is latent.

## Found while fixing the bugs above

These came up during the fixes and their reviews. Most were confirmed with a test or a running server; a few come from reading only.

- `limit` of a proxy upstream applies per worker thread, not per server. docs/ says so; whether it should be a global limit is open.
- Upstreams with `cert` or `ca` do not resume TLS sessions.
- `environment` cannot override some CGI variables.
- After a reload, open WebSocket connections and streams keep the configuration they started with.
- A CGI program is stopped when its client leaves or it is silent for too long, but not the processes that it started.
- After a reload with other Redis settings, the rate limiter keeps the old connection open until a restart (one per different setting). No request uses it.
- The environment directives of `scgi` and `fcgi` in separate blocks replace each other.
- `rewrite` checks whether a file exists with the percent-encoded path. (from reading)
