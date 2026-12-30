//! The stage driven with a real file, as the pipeline drives it.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationInterpolatedStringPart as Part, ServerConfigurationValue,
};
use ferric_core::pipeline::{Stage as _, StageOutcome};
use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferric_http::{HttpFileContext, HttpResponse};
use http::HeaderMap;
use http::header::{self, HeaderName};
use http_body_util::BodyExt as _;

use super::{StaticFileStage, with_appended_extension};
use crate::stages::reply::empty_body;
use crate::stages::test_support::recorded_logs;

/// The second in which the page was modified, half a second after its start.
const MODIFIED_SECS: u64 = 1_700_000_000;

/// A served page.
struct Site {
    /// One for every request, because the thread keeps the file handles of a
    /// runtime for the next request.
    runtime: zincio::Runtime,
    dir: tempfile::TempDir,
    settings: Vec<(&'static str, bool)>,
}

struct Served {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Served {
    fn header(&self, name: HeaderName) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

/// 1000 bytes that compress well.
fn page() -> Vec<u8> {
    b"<p>text</p>".iter().copied().cycle().take(1000).collect()
}

fn http_date(secs: u64) -> String {
    httpdate::fmt_http_date(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

impl Site {
    /// `page.html`, whose entity tag is `W/"abc"`, served with `settings`.
    fn new(settings: &[(&'static str, bool)]) -> Self {
        let site = Self {
            runtime: zincio::RuntimeBuilder::new().build().unwrap(),
            dir: tempfile::tempdir().unwrap(),
            settings: settings.to_vec(),
        };
        std::fs::write(site.path(), page()).unwrap();
        site.set_modified(
            SystemTime::UNIX_EPOCH + Duration::from_millis(MODIFIED_SECS * 1000 + 500),
        );
        site
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("page.html")
    }

    fn set_modified(&self, modified: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(self.path())
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    fn configuration(&self) -> LayeredConfiguration {
        let entry = |value| {
            vec![ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            }]
        };
        let root = self.dir.path().to_str().unwrap().to_owned();
        let directives = self
            .settings
            .iter()
            .map(|&(name, value)| {
                (
                    name.to_owned(),
                    entry(ServerConfigurationValue::Boolean(value, None)),
                )
            })
            .chain([(
                "root".to_owned(),
                entry(ServerConfigurationValue::String(root, None)),
            )])
            .collect();
        let mut configuration = LayeredConfiguration::new();
        configuration.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            ..ServerConfigurationBlock::default()
        }));
        configuration
    }

    /// A request for the page, before it is opened.
    fn context(&self, method: &str, headers: &[(&str, &str)]) -> HttpFileContext {
        let mut request = http::Request::builder().method(method).uri("/page.html");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut ctx = HttpFileContext::default();
        ctx.http.req = Some(request.body(empty_body()).unwrap());
        ctx.http.configuration = self.configuration();
        ctx.file_path = self.path();
        ctx.file_root = self.dir.path().to_path_buf();
        ctx.etag = "abc".to_owned();
        ctx
    }

    fn request(&self, method: &str, headers: &[(&str, &str)]) -> Served {
        let mut ctx = self.context(method, headers);
        self.runtime.block_on(async move {
            ctx.file = Some(
                ReusedFile::open_with_symlink_mode(
                    &ctx.file_path,
                    &ctx.file_root,
                    SymlinkMode::Off,
                )
                .await
                .unwrap(),
            );
            assert_eq!(
                StaticFileStage.run(&mut ctx).await.unwrap(),
                StageOutcome::Stop
            );
            assert!(ctx.http.req.is_some());
            match ctx.http.res.take() {
                Some(HttpResponse::Custom(response)) => {
                    let (parts, body) = response.into_parts();
                    Served {
                        status: parts.status.as_u16(),
                        headers: parts.headers,
                        body: body.collect().await.unwrap().to_bytes().to_vec(),
                    }
                }
                Some(HttpResponse::BuiltinError(status, headers)) => Served {
                    status,
                    headers: headers.unwrap_or_default(),
                    body: Vec::new(),
                },
                Some(HttpResponse::Abort) | None => panic!("no response"),
            }
        })
    }
}

// Requirement: a GET whose `If-None-Match` matches gets 304 whether it has a
// `Range` or not (RFC 9110 sections 13.1.2 and 14.2). The control has a tag
// that does not match and gets the range.
#[test]
fn a_matching_if_none_match_wins_over_a_range() {
    let site = Site::new(&[]);
    let range = ("range", "bytes=0-9");
    let served = site.request("GET", &[range, ("if-none-match", "W/\"abc\"")]);
    assert_eq!((served.status, served.body.len()), (304, 0));
    assert_eq!(served.header(header::ETAG), Some("W/\"abc\""));

    let served = site.request("GET", &[range, ("if-none-match", "W/\"old\"")]);
    assert_eq!(served.status, 206);
    assert_eq!(served.body, &page()[..10]);
}

// Requirement: only GET defines range handling, so any other method gets the
// whole file (RFC 9110 section 14.2).
#[test]
fn only_get_requests_ranges() {
    let site = Site::new(&[("compressed", false)]);
    for (method, range, status, length) in [
        ("GET", "bytes=0-9", 206, 10),
        ("GET", "bytes=2000-", 416, 0),
        ("HEAD", "bytes=0-9", 200, 0),
        ("HEAD", "bytes=2000-", 200, 0),
        ("POST", "bytes=0-9", 200, 1000),
        ("POST", "bytes=2000-", 200, 1000),
    ] {
        let served = site.request(method, &[("range", range)]);
        assert_eq!(
            (served.status, served.body.len()),
            (status, length),
            "{method} {range}"
        );
        assert_eq!(
            served.headers.contains_key(header::CONTENT_RANGE),
            method == "GET",
            "{method} {range}"
        );
    }
}

// Requirement: a method other than GET and HEAD ignores `If-Modified-Since`
// (RFC 9110 section 13.1.3).
#[test]
fn only_get_and_head_evaluate_if_modified_since() {
    let site = Site::new(&[("compressed", false)]);
    let later = http_date(MODIFIED_SECS + 60);
    for (method, status) in [("GET", 304), ("HEAD", 304), ("POST", 200)] {
        let served = site.request(method, &[("if-modified-since", &later)]);
        assert_eq!(served.status, status, "{method}");
    }
}

// Requirement: a false `If-Range` gives the whole file, also next to a true
// `If-Match` (RFC 9110 section 13.1.5). Otherwise the client joins parts of
// two versions.
#[test]
fn a_false_if_range_gives_the_whole_file() {
    let site = Site::new(&[("compressed", false)]);
    let (current, old) = (http_date(MODIFIED_SECS), http_date(MODIFIED_SECS - 60));
    for (if_range, status) in [(&current, 206), (&old, 200)] {
        let served = site.request(
            "GET",
            &[
                ("range", "bytes=0-9"),
                ("if-range", if_range),
                ("if-match", "*"),
            ],
        );
        assert_eq!(served.status, status, "{if_range}");
    }
}

// Requirement: the date conditions compare with the `Last-Modified` that was
// sent, which has no fraction of a second (RFC 9110 sections 13.1.3 to
// 13.1.5). The date one second earlier is the control.
#[test]
fn the_sent_last_modified_date_matches_the_file() {
    let site = Site::new(&[("compressed", false)]);
    let sent = site.request("GET", &[]);
    let date = sent.header(header::LAST_MODIFIED).unwrap();
    assert_eq!(date, http_date(MODIFIED_SECS));
    let earlier = http_date(MODIFIED_SECS - 1);
    for (name, matched, unmatched) in [
        ("if-modified-since", 304, 206),
        ("if-unmodified-since", 206, 412),
        ("if-range", 206, 200),
    ] {
        for (date, status) in [(date, matched), (&earlier, unmatched)] {
            let served = site.request("GET", &[("range", "bytes=0-9"), (name, date)]);
            assert_eq!(served.status, status, "{name} {date}");
        }
    }
}

// Requirement: `Last-Modified` is never later than the response (RFC 9110
// section 8.8.2.1), and a file from before 1970 is served.
#[test]
fn a_file_time_outside_1970_to_now_is_served() {
    let site = Site::new(&[]);
    let sent_date = || {
        let served = site.request("GET", &[]);
        assert_eq!(served.status, 200);
        httpdate::parse_http_date(served.header(header::LAST_MODIFIED).unwrap()).unwrap()
    };
    site.set_modified(SystemTime::now() + Duration::from_secs(3600));
    assert!(sent_date() <= SystemTime::now());
    site.set_modified(SystemTime::UNIX_EPOCH - Duration::from_secs(3600));
    assert_eq!(sent_date(), SystemTime::UNIX_EPOCH);
}

// Requirement: `If-None-Match` is compared with the tag of the 200 that the
// same request would get, and the 304 repeats that tag (RFC 9110 sections
// 13.1.2 and 15.4.5). A tag of another coding does not match, because the
// client may not be able to decode what it names.
#[test]
fn a_304_has_the_tag_of_the_200_it_replaces() {
    let compressed = Site::new(&[]);
    let precompressed = Site::new(&[("precompressed", true)]);
    std::fs::write(precompressed.dir.path().join("page.html.br"), b"br").unwrap();
    std::fs::write(precompressed.dir.path().join("page.html.gz"), b"gz").unwrap();
    for (site, codings) in [
        (
            &compressed,
            [
                ("identity", "W/\"abc\""),
                ("gzip", "W/\"abc-gzip\""),
                ("br", "W/\"abc-br\""),
                ("deflate", "W/\"abc-deflate\""),
                ("zstd", "W/\"abc-zstd\""),
            ],
        ),
        (
            &precompressed,
            [
                ("identity", "W/\"abc\""),
                ("gzip", "W/\"abc-precompress-gzip\""),
                ("br", "W/\"abc-precompress-br\""),
                // No such file, so these are compressed on the fly.
                ("deflate", "W/\"abc-deflate\""),
                ("zstd", "W/\"abc-zstd\""),
            ],
        ),
    ] {
        for (coding, tag) in codings {
            let accept = ("accept-encoding", coding);
            let full = site.request("GET", &[accept]);
            assert_eq!((full.status, full.header(header::ETAG)), (200, Some(tag)));
            for sent in codings.map(|(_, sent)| sent).into_iter().chain(["*"]) {
                let served = site.request("GET", &[accept, ("if-none-match", sent)]);
                let status = if sent == tag || sent == "*" { 304 } else { 200 };
                assert_eq!(served.status, status, "{coding} {sent}");
                assert_eq!(served.header(header::ETAG), Some(tag), "{coding} {sent}");
            }
        }
    }
}

// Requirement: a range is part of the file itself, whatever codings the
// client accepts, so that file's tag decides (RFC 9110 section 13.1).
#[test]
fn a_range_request_selects_the_file_itself() {
    let site = Site::new(&[]);
    let request = [("range", "bytes=0-9"), ("accept-encoding", "gzip")];
    for (sent, status) in [("W/\"abc\"", 304), ("W/\"abc-gzip\"", 206)] {
        let served = site.request("GET", &[request[0], request[1], ("if-none-match", sent)]);
        assert_eq!(served.status, status, "{sent}");
        assert!(!served.headers.contains_key(header::CONTENT_ENCODING));
    }
}

// Requirement: `If-None-Match` and `If-Match` are evaluated without entity
// tags too: no listed tag matches, `*` does (RFC 9110 sections 13.1.1 and
// 13.1.2), and the date condition next to them is ignored (sections 13.1.3
// and 13.1.4).
#[test]
fn tag_conditions_count_without_entity_tags() {
    let site = Site::new(&[("etag", false), ("compressed", false)]);
    let (current, old) = (http_date(MODIFIED_SECS), http_date(MODIFIED_SECS - 60));
    for (method, headers, status) in [
        (
            "GET",
            [
                ("if-none-match", "\"abc\""),
                ("if-modified-since", current.as_str()),
            ],
            200,
        ),
        (
            "GET",
            [("if-none-match", "*"), ("if-modified-since", &old)],
            304,
        ),
        (
            "POST",
            [("if-none-match", "*"), ("if-modified-since", &old)],
            412,
        ),
        (
            "GET",
            [("if-match", "\"abc\""), ("if-unmodified-since", &current)],
            412,
        ),
        (
            "GET",
            [("if-match", "*"), ("if-unmodified-since", &old)],
            200,
        ),
    ] {
        let served = site.request(method, &headers);
        assert_eq!(served.status, status, "{method} {headers:?}");
        assert!(!served.headers.contains_key(header::ETAG));
        if status == 304 {
            assert_eq!(served.header(header::LAST_MODIFIED), Some(current.as_str()));
        }
    }
}

// Requirement: a 206 and a 304 have the `ETag` that the 200 to the same
// request would have (RFC 9110 sections 15.3.7 and 15.4.5), and none when
// the 200 has none. A 206 is a part of the file itself.
#[test]
fn a_206_and_a_304_have_the_etag_of_the_200() {
    let since = http_date(MODIFIED_SECS);
    let gzip = ("accept-encoding", "gzip");
    for (site, of_file, of_gzip) in [
        (Site::new(&[]), Some("W/\"abc\""), Some("W/\"abc-gzip\"")),
        (Site::new(&[("etag", false)]), None, None),
    ] {
        for range in ["bytes=0-9", "bytes=0-9,20-29"] {
            let served = site.request("GET", &[gzip, ("range", range)]);
            assert_eq!((served.status, served.header(header::ETAG)), (206, of_file));
        }
        let served = site.request("GET", &[gzip, ("if-modified-since", &since)]);
        assert_eq!((served.status, served.header(header::ETAG)), (304, of_gzip));
    }
}

// Requirement: 416 only when no range overlaps the file (RFC 9110 section
// 15.5.17). One range that is left gives a plain 206.
#[test]
fn one_satisfiable_range_is_enough() {
    let site = Site::new(&[]);
    let served = site.request("GET", &[("range", "bytes=0-9,5000-")]);
    assert_eq!(
        (served.status, served.body.as_slice()),
        (206, &page()[..10])
    );
    assert_eq!(served.header(header::CONTENT_RANGE), Some("bytes 0-9/1000"));

    let served = site.request("GET", &[("range", "bytes=4000-4009,5000-")]);
    assert_eq!(served.status, 416);
    assert_eq!(served.header(header::CONTENT_RANGE), Some("bytes */1000"));
}

// Requirement: the parts of a multipart response are in the order of the
// request (RFC 9110 section 15.3.7.2), each with the bytes it names.
#[test]
fn multipart_ranges_are_in_the_order_of_the_request() {
    let site = Site::new(&[]);
    let served = site.request("GET", &[("range", "bytes=501-505,3-4")]);
    assert_eq!(served.status, 206);
    let boundary = served
        .header(header::CONTENT_TYPE)
        .and_then(|value| value.strip_prefix("multipart/byteranges; boundary="))
        .unwrap();
    let page = String::from_utf8(page()).unwrap();
    let part = |range: std::ops::RangeInclusive<usize>| {
        format!(
            "--{boundary}\r\ncontent-range: bytes {}-{}/1000\r\ncontent-type: text/html\r\n\r\n{}\r\n",
            range.start(),
            range.end(),
            &page[range.clone()]
        )
    };
    assert_eq!(
        std::str::from_utf8(&served.body).unwrap(),
        format!("{}{}--{boundary}--\r\n", part(501..=505), part(3..=4))
    );
}

// Requirement: every `Accept-Encoding` and `If-None-Match` line counts (RFC
// 9110 section 5.3).
#[test]
fn every_line_of_a_list_field_counts() {
    let site = Site::new(&[]);
    // The line that decides comes first or last.
    for [first, second] in [["br;q=0.5", "gzip"], ["gzip", "br;q=0.5"]] {
        let accept = [("accept-encoding", first), ("accept-encoding", second)];
        let served = site.request("GET", &accept);
        assert_eq!(served.header(header::CONTENT_ENCODING), Some("gzip"));

        for tags in [["\"x\"", "W/\"abc-gzip\""], ["W/\"abc-gzip\"", "\"x\""]] {
            let [first, second] = tags.map(|tag| ("if-none-match", tag));
            let served = site.request("GET", &[accept[0], accept[1], first, second]);
            assert_eq!(served.status, 304, "{accept:?} {tags:?}");
        }
    }
}

// Requirement: `If-Match: *` passes and any tag gets 412, because the tags of
// files are weak (RFC 9110 section 13.1.1). A tag that is spelled `*` is a tag,
// and every line counts.
#[test]
fn only_the_wildcard_passes_if_match() {
    let site = Site::new(&[]);
    for (tags, status) in [
        (&["*"][..], 200),
        (&["\"*\""], 412),
        (&["W/\"abc\""], 412),
        (&["*", "\"abc\""], 412),
    ] {
        let headers: Vec<_> = tags.iter().map(|&tag| ("if-match", tag)).collect();
        assert_eq!(site.request("GET", &headers).status, status, "{tags:?}");
    }
}

// Requirement: `file_cache_control` is sent with its variables filled in. A
// value that a header cannot have is in the log and not sent.
#[test]
fn a_cache_control_with_a_variable_is_sent() {
    let site = Site::new(&[]);
    for (age, expected, problems) in [("60", Some("max-age=60"), 0), ("6\n0", None, 1)] {
        let mut ctx = site.context("GET", &[]);
        ctx.http.variables.insert("age".to_owned(), age.to_owned());
        ctx.http
            .configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(
                    std::iter::once((
                        "file_cache_control".to_owned(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: vec![ServerConfigurationValue::InterpolatedString(
                                vec![
                                    Part::String("max-age=".to_owned()),
                                    Part::Variable("age".to_owned()),
                                ],
                                None,
                            )],
                            children: None,
                            span: None,
                        }],
                    ))
                    .collect(),
                ),
                ..ServerConfigurationBlock::default()
            }));
        let (events, log) = recorded_logs();
        ctx.http.events = events;
        let value = super::cache_control(&ctx);
        assert_eq!(
            value.as_ref().map(|value| value.to_str().unwrap()),
            expected
        );
        assert_eq!(log.try_iter().count(), problems);
    }
}

// Requirement: a precompressed file is sent from the handle that was checked,
// with its own length.
#[test]
fn a_precompressed_file_is_sent() {
    let site = Site::new(&[("precompressed", true)]);
    let accept = [("accept-encoding", "gzip")];
    assert_eq!(
        site.request("GET", &accept).header(header::ETAG),
        Some("W/\"abc-gzip\"")
    );

    std::fs::write(with_appended_extension(&site.path(), "gz"), "packed").unwrap();
    // The file handles keep an error for a while.
    std::thread::sleep(Duration::from_millis(250));
    let served = site.request("GET", &accept);
    assert_eq!(served.header(header::CONTENT_LENGTH), Some("6"));
    assert_eq!(
        served.header(header::ETAG),
        Some("W/\"abc-precompress-gzip\"")
    );
    assert_eq!(served.body, b"packed");
}

// Requirement: a precompressed file that exists and cannot be opened is in the
// log; one that does not exist is not.
#[cfg(unix)]
#[test]
fn a_precompressed_file_that_cannot_be_opened_is_logged() {
    use super::{SelectionRecord, find_precompressed};
    use crate::util::compression::{Compression, ContentCoding};

    let site = Site::new(&[]);
    let gz = with_appended_extension(&site.path(), "gz");
    std::os::unix::fs::symlink(site.path(), &gz).unwrap();
    let (events, log) = recorded_logs();
    let mut ctx = site.context("GET", &[]);
    ctx.http.events = events;
    let is_found = site.runtime.block_on(async move {
        find_precompressed(
            &ctx,
            &mut SelectionRecord::default(),
            SymlinkMode::On,
            &[ContentCoding::Zstd, ContentCoding::Gzip].map(Compression::Coded),
        )
        .await
        .is_some()
    });
    assert!(!is_found);
    let messages: Vec<_> = log.try_iter().map(|entry| entry.message).collect();
    let [message] = messages.as_slice() else {
        panic!("one message: {messages:?}");
    };
    assert!(
        message.starts_with(&format!(
            "Failed to open the precompressed file {}: ",
            gz.display()
        )),
        "{message}"
    );
}

// Requirement: a request that times out while a stage waits stays in the
// context, for the stages after it.
#[test]
fn a_dropped_stage_leaves_the_request() {
    let site = Site::new(&[("precompressed", true)]);
    let mut ctx = site.context("GET", &[("accept-encoding", "gzip")]);
    site.runtime.block_on(async move {
        ctx.file = Some(ReusedFile::open(&ctx.file_path).await.unwrap());
        let unfinished = futures_util::FutureExt::now_or_never(StaticFileStage.run(&mut ctx));
        assert!(unfinished.is_none());
        assert!(ctx.http.req.is_some());
        assert!(ctx.file.is_some());
    });
}

// Requirement: a sidecar has the whole name of its file and one more extension.
#[test]
fn a_sidecar_name_extends_the_file_name() {
    for (file, sidecar) in [
        ("/a/b.js", "/a/b.js.gz"),
        ("/a/b", "/a/b.gz"),
        ("/a/b.", "/a/b..gz"),
        ("/a.d/.b", "/a.d/.b.gz"),
    ] {
        assert_eq!(
            with_appended_extension(file.as_ref(), "gz"),
            std::path::Path::new(sidecar)
        );
    }
}
