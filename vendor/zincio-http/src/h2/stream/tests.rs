use super::*;

/// A server that has not allowed extended CONNECT (RFC 8441), as by default.
fn parse_request(headers: &[Header]) -> Result<ParsedRequest, MalformedRequest> {
    super::parse_request(headers, false)
}

fn parse_ok(pairs: &[(&str, &str)]) -> ParsedRequest {
    let headers = pairs
        .iter()
        .map(|(name, value)| Header::new(name.to_string(), value.to_string()))
        .collect::<Vec<_>>();
    parse_request(&headers).expect("request should parse")
}

#[inline]
fn pair_header(pair: &(&str, &str)) -> Header {
    Header::new(pair.0.to_string(), pair.1.to_string())
}

#[test]
fn parses_a_regular_request() {
    let parsed = parse_ok(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/index.html?q=1"),
    ]);
    assert_eq!(parsed.method, Method::GET);
    assert_eq!(parsed.uri, "https://example.com/index.html?q=1");
    assert_eq!(parsed.content_length, None);
    assert!(!parsed.expect_continue);
}

#[test]
fn parses_without_authority() {
    let parsed = parse_ok(&[(":method", "GET"), (":scheme", "http"), (":path", "/")]);
    assert_eq!(parsed.uri, "/");
}

#[test]
fn parses_asterisk_form() {
    let parsed = parse_ok(&[(":method", "OPTIONS"), (":scheme", "http"), (":path", "*")]);
    assert_eq!(parsed.uri, "*");
    assert_eq!(parsed.method, Method::OPTIONS);
}

#[test]
fn parses_connect_with_authority() {
    let parsed = parse_ok(&[(":method", "CONNECT"), (":authority", "example.com:443")]);
    assert_eq!(parsed.method, Method::CONNECT);
    assert!(parsed.is_connect);
    assert_eq!(parsed.uri, "example.com:443");
}

#[test]
fn rejects_unknown_and_response_pseudo_headers() {
    for name in [":test", ":status", ":foo"] {
        assert!(parse_request(&[Header::new(name, "1")]).is_err());
    }
}

#[test]
fn rejects_pseudo_after_regular() {
    let headers = vec![Header::new("x-test", "ok"), Header::new(":method", "GET")];
    assert!(parse_request(&headers).is_err());
}

#[test]
fn rejects_duplicated_pseudo_headers() {
    let base = [(":method", "GET"), (":scheme", "http"), (":path", "/")];
    for dup in [":method", ":scheme", ":path"] {
        let mut pairs = base.to_vec();
        pairs.push((dup, "x"));
        assert!(parse_request(&pairs.iter().map(pair_header).collect::<Vec<_>>()).is_err());
    }
}

#[test]
fn rejects_missing_required_pseudo_headers() {
    let base = [(":method", "GET"), (":scheme", "http"), (":path", "/")];
    for skip in 0..base.len() {
        let pairs = base
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, pair)| *pair)
            .collect::<Vec<_>>();
        assert!(parse_request(&pairs.iter().map(pair_header).collect::<Vec<_>>()).is_err());
    }
    // Empty :path
    assert!(
        parse_request(&[
            Header::new(":method", "GET"),
            Header::new(":scheme", "http"),
            Header::new(":path", ""),
        ])
        .is_err()
    );
}

#[test]
fn rejects_connection_specific_headers() {
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        let mut pairs = vec![(":method", "GET"), (":scheme", "http"), (":path", "/")];
        pairs.push((name, "x"));
        let headers = pairs.iter().map(pair_header).collect::<Vec<_>>();
        assert!(
            parse_request(&headers).is_err(),
            "{name} should be rejected"
        );
        assert!(parse_trailers(&[Header::new(name, "x")]).is_err(), "{name}");
    }
    assert!(parse_trailers(&[Header::new("te", "gzip")]).is_err());
    assert!(parse_trailers(&[Header::new("te", "trailers")]).is_ok());
    // TE may only carry "trailers".
    for te in ["gzip", "trailers, deflate", ""] {
        let headers = vec![
            Header::new(":method", "GET"),
            Header::new(":scheme", "http"),
            Header::new(":path", "/"),
            Header::new("te", te),
        ];
        assert!(parse_request(&headers).is_err(), "te: {te:?}");
    }
    assert!(
        parse_request(&[
            Header::new(":method", "GET"),
            Header::new(":scheme", "http"),
            Header::new(":path", "/"),
            Header::new("te", "trailers"),
        ])
        .is_ok()
    );
}

#[test]
fn rejects_bad_content_lengths() {
    for value in [
        "1 2",
        "abc",
        "0x10",
        "+1",
        "-1",
        "1,2",
        "18446744073709551616",
    ] {
        let headers = vec![
            Header::new(":method", "POST"),
            Header::new(":scheme", "http"),
            Header::new(":path", "/"),
            Header::new("content-length", value),
        ];
        assert!(
            parse_request(&headers).is_err(),
            "content-length: {value:?}"
        );
    }
    // Identical duplicates are legal (RFC 9110 Section 8.6).
    let parsed = parse_request(&[
        Header::new(":method", "POST"),
        Header::new(":scheme", "http"),
        Header::new(":path", "/"),
        Header::new("content-length", "4"),
        Header::new("content-length", "4"),
    ])
    .expect("identical content-lengths are legal");
    assert_eq!(parsed.content_length, Some(4));
}

#[test]
fn rejects_uppercase_and_invalid_header_names_and_values() {
    let headers = vec![
        Header::new(":method", "GET"),
        Header::new(":scheme", "http"),
        Header::new(":path", "/"),
        Header::new("X-Test", "ok"),
    ];
    assert!(parse_request(&headers).is_err());
    let headers = vec![
        Header::new(":method", "GET"),
        Header::new(":scheme", "http"),
        Header::new(":path", "/"),
        Header::new("x-test", "bad\x00value"),
    ];
    assert!(parse_request(&headers).is_err());
}

// Requirement: `Expect` is a list, on one line or several, and its members are
// not case-sensitive (RFC 9110 Sections 5.3 and 10.1.1).
#[test]
fn finds_100_continue_among_other_expectations() {
    for (lines, expected) in [
        (&["100-continue"][..], true),
        (&["x-other=1, 100-Continue"], true),
        (&["x-other", "100-continue"], true),
        (&["x-other"], false),
        (&["x-100-continue"], false),
    ] {
        let mut fields = vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ];
        fields.extend(lines.iter().map(|line| ("expect", *line)));
        assert_eq!(parse_ok(&fields).expect_continue, expected, "{lines:?}");
    }
}

// Requirement: a field value does not start or end with SP or HTAB, in headers,
// pseudo-headers and trailers (RFC 9113 Section 8.2.1). Inside, both are fine.
#[test]
fn rejects_whitespace_around_field_values() {
    let base = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("x-role", "admin user\there"),
        ("x-empty", ""),
    ];
    parse_ok(&base);
    assert!(parse_trailers(&base[4..].iter().map(pair_header).collect::<Vec<_>>()).is_ok());
    for (index, (name, value)) in base.into_iter().enumerate() {
        for invalid in [
            format!(" {value}"),
            format!("\t{value}"),
            format!("{value} "),
            format!("{value}\t"),
        ] {
            let field = Header::new(name, invalid);
            let mut request: Vec<_> = base.iter().map(pair_header).collect();
            request[index] = field.clone();
            assert!(parse_request(&request).is_err(), "{field:?}");
            assert!(parse_trailers(&[field]).is_err(), "{name}");
        }
    }
}

#[test]
fn connect_rejects_scheme_path_and_protocol_misuse() {
    // :protocol outside CONNECT.
    let headers = vec![
        Header::new(":method", "POST"),
        Header::new(":scheme", "http"),
        Header::new(":path", "/"),
        Header::new(":protocol", "websocket"),
    ];
    assert!(parse_request(&headers).is_err());
    // CONNECT without :authority.
    let headers = vec![Header::new(":method", "CONNECT")];
    assert!(parse_request(&headers).is_err());
}

#[test]
fn trailers_reject_pseudo_headers() {
    assert!(parse_trailers(&[Header::new(":method", "POST")]).is_err());
    assert!(parse_trailers(&[Header::new("x-checksum", "abc")]).is_ok());
}

#[test]
fn content_length_parser() {
    assert_eq!(parse_content_length(b"42"), Ok(42));
    // This was allowed, but no field value has whitespace around it (RFC 9113
    // Section 8.2.1).
    assert!(parse_content_length(b" 42 ").is_err());
    assert!(parse_content_length(b"").is_err());
    assert!(parse_content_length(b"-1").is_err());
    assert!(parse_function_overflow());
}

fn parse_function_overflow() -> bool {
    // 2^64 overflows u64: rejected.
    parse_content_length(b"18446744073709551616").is_err()
}

fn extended(
    pairs: &[(&str, &str)],
    connect_protocol: bool,
) -> Result<ParsedRequest, MalformedRequest> {
    super::parse_request(
        &pairs.iter().map(pair_header).collect::<Vec<_>>(),
        connect_protocol,
    )
}

#[test]
fn extended_connect_carries_its_target_and_protocol() {
    let websocket = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat?room=1"),
    ];
    let parsed = extended(&websocket, true).expect("RFC 8441 request");
    assert_eq!(parsed.method, Method::CONNECT);
    assert_eq!(parsed.uri, "https://example.com/chat?room=1");
    assert_eq!(parsed.protocol, Some(Protocol::from_static("websocket")));
    assert!(parsed.is_connect, "the stream is a tunnel");
    // Not before the server allowed it (RFC 8441 Section 3).
    assert!(extended(&websocket, false).is_err());
}

#[test]
fn extended_connect_needs_every_pseudo_header_and_a_token() {
    let full = [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
    ];
    for missing in [":scheme", ":authority", ":path"] {
        let pairs: Vec<_> = full
            .iter()
            .copied()
            .filter(|(n, _)| *n != missing)
            .collect();
        assert!(extended(&pairs, true).is_err(), "without {missing}");
    }
    let mut not_connect = full;
    not_connect[0] = (":method", "GET");
    assert!(extended(&not_connect, true).is_err(), ":protocol on GET");
    let mut not_token = full;
    not_token[1] = (":protocol", "web socket");
    assert!(
        extended(&not_token, true).is_err(),
        "a protocol that is not a token"
    );
}

#[test]
fn more_fields_than_a_header_map_holds_are_refused() {
    // `HeaderMap::append` panics when the map is full.
    let fields = |count: usize| (0..count).map(|i| Header::new(format!("x-{i}"), "1"));
    assert!(parse_trailers(&fields(40_000).collect::<Vec<_>>()).is_err());
    assert!(parse_trailers(&fields(1000).collect::<Vec<_>>()).is_ok());
    let request = |count| {
        let mut headers = vec![
            Header::new(":method", "GET"),
            Header::new(":scheme", "http"),
            Header::new(":path", "/"),
        ];
        headers.extend(fields(count));
        parse_request(&headers)
    };
    assert!(request(40_000).is_err());
    assert_eq!(
        request(1000).map(|parsed| parsed.headers.len()).ok(),
        Some(1000)
    );
}

#[test]
fn a_path_is_absolute_or_the_asterisk_of_options() {
    // RFC 9113 Section 8.3.1, with and without :authority.
    let parse = |method: &str, path: &str, authority: Option<&str>| {
        let mut pairs = vec![(":method", method), (":scheme", "https"), (":path", path)];
        pairs.extend(authority.map(|authority| (":authority", authority)));
        parse_request(&pairs.iter().map(pair_header).collect::<Vec<_>>())
            .map(|parsed| parsed.uri)
            .ok()
    };
    for authority in [None, Some("example.com")] {
        for path in [
            "admin",
            "http://other.example/",
            "other.example:80",
            "?query",
            "/a#fragment",
            "/a b",
            "//[",
        ] {
            let accepted = parse("GET", path, authority);
            if path == "//[" {
                // Not a second authority: it stays a path.
                assert!(accepted.is_none_or(|uri| uri.path() == path), "{path}");
            } else {
                assert_eq!(accepted, None, "{path} {authority:?}");
            }
        }
        assert_eq!(parse("GET", "*", authority), None);
        let all = parse("OPTIONS", "*", authority).expect("OPTIONS *");
        assert_eq!(all.path(), "*");
        assert_eq!(all.authority().map(http::uri::Authority::as_str), authority);
        let uri = parse("GET", "/a/../b?q=1", authority).expect("an absolute path");
        assert_eq!(uri.path_and_query().unwrap(), "/a/../b?q=1");
        let slashes = parse("GET", "//other.example/x", authority).expect("a path");
        assert_eq!(slashes.path(), "//other.example/x");
        assert_eq!(
            slashes.authority().map(http::uri::Authority::as_str),
            authority
        );
    }
}

#[test]
fn an_authority_is_a_host_without_user_information() {
    // RFC 9113 Section 8.3.1. An authority that does not parse was ignored.
    let parse = |authority: &str| {
        parse_request(&[
            Header::new(":method", "GET"),
            Header::new(":scheme", "https"),
            Header::new(":path", "/"),
            Header::new(":authority", authority.to_owned()),
        ])
        .ok()
        .and_then(|parsed| parsed.uri.authority().cloned())
    };
    for invalid in [
        "",
        ":443",
        "user@example.com",
        "user:secret@example.com",
        "@example.com",
        "exa mple.com",
        "example.com/path",
        "a,b@c",
    ] {
        assert_eq!(parse(invalid), None, "{invalid:?}");
    }
    for valid in ["example.com", "example.com:8443", "[::1]:443", "192.0.2.1"] {
        assert_eq!(parse(valid).unwrap(), valid);
    }
}

#[test]
fn connect_needs_a_host_and_a_port() {
    // RFC 9113 Section 8.5.
    let parse = |authority: &str| {
        parse_request(&[
            Header::new(":method", "CONNECT"),
            Header::new(":authority", authority.to_owned()),
        ])
        .is_ok()
    };
    assert!(parse("example.com:443"));
    assert!(parse("[::1]:443"));
    for invalid in ["example.com", "", ":443", "user@example.com:443", "/", "*"] {
        assert!(!parse(invalid), "{invalid:?}");
    }
}

/// Ready once. Like an `async` block, it panics when it is polled again.
struct Once(Option<Response<http_body_util::Empty<Bytes>>>);

impl Future for Once {
    type Output = Result<Response<http_body_util::Empty<Bytes>>, std::io::Error>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Ok(self.0.take().expect("polled after completion")))
    }
}

#[test]
fn a_full_channel_does_not_poll_the_handler_again() {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let (msg_tx, msg_rx) = kanal::bounded_async(1);
    let (wake_tx, _wake_rx) = kanal::bounded_async(1);
    let (_hints, hints_rx) = crate::early_hints::EarlyHints::new_lazy();
    let mut driver = Box::pin(StreamDriver::new(
        Once(Some(Response::new(http_body_util::Empty::new()))),
        ToConnection {
            messages: msg_tx,
            wake: wake_tx,
            queue: Arc::new(SendQueue::new(send::ConnectionQueue::default())),
        },
        Exchange {
            continue_wanted: Some(Arc::new(AtomicBool::new(false))),
            early_hints: hints_rx,
            is_connect: true,
            is_head: false,
            tunnel_offer: None,
        },
    ));
    // `100 Continue` fills the channel, so the response head has to wait.
    let mut received = Vec::new();
    for _ in 0..10 {
        let done = driver.as_mut().poll(&mut cx).is_ready();
        received.extend(msg_rx.try_recv().unwrap());
        if done {
            break;
        }
    }
    assert!(
        matches!(
            received.as_slice(),
            [
                StreamMsg::Informational { .. },
                StreamMsg::Headers { .. },
                ..,
                StreamMsg::Closed
            ]
        ),
        "{received:?}"
    );
}
