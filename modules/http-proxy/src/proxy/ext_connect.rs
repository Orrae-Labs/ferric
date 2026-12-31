//! Upgrades between clients and backends that ask for them in different ways:
//! with `Connection: upgrade` in HTTP/1.1, and with extended CONNECT in HTTP/2
//! (RFC 8441) and HTTP/3 (RFC 9220).
//!
//! The HTTP server turns an extended CONNECT of a client into an upgrade, so
//! that every module sees the same kind of request.

use base64::Engine as _;
use ferric_http::connection::has_connection_option;
use ferric_http::field_list::elements_of_lines;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Version};
use zincio_http::WebTransportOffer;

use super::request::{declares_no_body, upgrade_protocols};
use crate::types::error::ProxyError;

const SEC_WEBSOCKET_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const SEC_WEBSOCKET_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

/// The length of the random value in `Sec-WebSocket-Key` (RFC 6455 section 4.1).
const WEBSOCKET_NONCE_LENGTH: usize = 16;

/// The protocol of the tunnel that an HTTP/2 or HTTP/3 backend is asked for, if the
/// request is an upgrade.
///
/// An extended CONNECT has no body and names one protocol only. An upgrade is
/// an offer that the server can ignore (RFC 9110 section 7.8), so a request
/// that cannot be converted goes to the backend without it.
pub(super) fn tunnel_protocol(
    method: &Method,
    version: Version,
    headers: &HeaderMap,
) -> Option<HeaderValue> {
    let has_no_body = match version {
        Version::HTTP_11 => declares_no_body(version, headers),
        // The server turns an extended CONNECT into this. What follows the
        // header fields belongs to the tunnel.
        Version::HTTP_2 | Version::HTTP_3 => true,
        // HTTP/1.0 has no upgrades.
        _ => false,
    };
    if *method != Method::GET || !has_no_body || !has_connection_option(headers, "upgrade") {
        return None;
    }
    let protocols = upgrade_protocols(headers)?;
    let mut protocols = protocols.as_bytes().split(|&byte| byte == b',');
    let first = protocols.next()?;
    let protocol = std::iter::once(first)
        .chain(protocols)
        .map(<[u8]>::trim_ascii)
        .find(|protocol| is_websocket(protocol))
        .unwrap_or_else(|| first.trim_ascii());
    HeaderValue::from_bytes(protocol).ok()
}

/// Whether the backend switched only to protocols that it was offered, which are
/// `None` for a request without an upgrade (RFC 9110 section 7.8).
fn is_offered_switch(offered: Option<&HeaderValue>, response: &HeaderMap) -> bool {
    let Some(offered) = offered else {
        return false;
    };
    let switched_to = elements_of_lines(response.get_all(http::header::UPGRADE));
    !switched_to.is_empty()
        && switched_to.iter().all(|protocol| {
            offered
                .as_bytes()
                .split(|&byte| byte == b',')
                .any(|offered| offered.trim_ascii().eq_ignore_ascii_case(protocol))
        })
}

const fn is_websocket(protocol: &[u8]) -> bool {
    protocol.eq_ignore_ascii_case(b"websocket")
}

/// The value of `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key` (RFC 6455
/// section 4.2.2).
fn websocket_accept(key: &HeaderValue) -> Result<HeaderValue, ProxyError> {
    let mut context = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key.as_bytes());
    context.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(context.finish());
    Ok(HeaderValue::from_str(&accept)?)
}

/// The one valid `Sec-WebSocket-Key` of a client.
fn websocket_key(headers: &HeaderMap) -> Result<&HeaderValue, ProxyError> {
    let mut keys = headers.get_all(SEC_WEBSOCKET_KEY).iter();
    keys.next()
        .filter(|key| {
            keys.next().is_none()
                && base64::engine::general_purpose::STANDARD
                    .decode(key)
                    .is_ok_and(|nonce| nonce.len() == WEBSOCKET_NONCE_LENGTH)
        })
        .ok_or(ProxyError::InvalidWebSocketKey)
}

/// What the proxy has to do itself for the handshake of an upgrade, because
/// the client and the backend do it in different ways.
#[derive(Debug)]
pub(super) enum Handshake {
    /// The request is no upgrade, or the backend answers an HTTP/1.1 client in
    /// its own way.
    PassedOn {
        /// The protocols that the backend was offered.
        offered: Option<HeaderValue>,
    },
    /// The backend gets an extended CONNECT, and so did the server.
    ExtendedConnect,
    /// The backend gets an extended CONNECT for an HTTP/1.1 client.
    AnswerClient {
        protocol: HeaderValue,
        websocket_accept: Option<HeaderValue>,
    },
    /// The backend gets an HTTP/1.1 upgrade for an extended CONNECT.
    CheckBackend {
        /// The protocols that the backend was offered.
        offered: Option<HeaderValue>,
        websocket_accept: Option<HeaderValue>,
    },
}

impl Handshake {
    /// Converts a request with the version of the client for an HTTP/2 or HTTP/3 backend.
    /// The key is only for HTTP/1.1 (RFC 8441 section 5).
    pub(super) fn to_extended_connect(
        protocol: HeaderValue,
        version: Version,
        headers: &mut HeaderMap,
    ) -> Result<Self, ProxyError> {
        let handshake = if version == Version::HTTP_11 {
            let websocket_accept = is_websocket(protocol.as_bytes())
                .then(|| websocket_accept(websocket_key(headers)?))
                .transpose()?;
            Self::AnswerClient {
                protocol,
                websocket_accept,
            }
        } else {
            Self::ExtendedConnect
        };
        headers.remove(SEC_WEBSOCKET_KEY);
        Ok(handshake)
    }

    /// Completes an upgrade for an HTTP/1.1 backend. The client of an extended
    /// CONNECT sends no key.
    pub(super) fn to_http1_upgrade(headers: &mut HeaderMap) -> Result<Self, ProxyError> {
        let offered = headers.get(http::header::UPGRADE).cloned();
        let is_websocket = offered
            .as_ref()
            .is_some_and(|protocol| is_websocket(protocol.as_bytes()));
        let websocket_accept = if is_websocket {
            let nonce: [u8; WEBSOCKET_NONCE_LENGTH] = rand::random();
            let key = base64::engine::general_purpose::STANDARD.encode(nonce);
            let key = HeaderValue::from_str(&key)?;
            let accept = websocket_accept(&key)?;
            headers.insert(SEC_WEBSOCKET_KEY, key);
            Some(accept)
        } else {
            None
        };
        Ok(Self::CheckBackend {
            offered,
            websocket_accept,
        })
    }

    /// Whether the backend accepted the upgrade. The response then gets the
    /// form that the client expects, and the status 101. The HTTP server turns
    /// that into the 200 for an extended CONNECT.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::UpgradeNotAccepted`] if the client could take the
    /// response for an accepted upgrade, but the backend did not accept it, and
    /// if the backend switched to a protocol that it was not offered.
    pub(super) fn finish(self, response: &mut http::response::Parts) -> Result<bool, ProxyError> {
        let status = response.status;
        let refused = Err(ProxyError::UpgradeNotAccepted(status));
        match self {
            Self::PassedOn { offered } => {
                if status != StatusCode::SWITCHING_PROTOCOLS {
                    return Ok(false);
                }
                return if is_offered_switch(offered.as_ref(), &response.headers) {
                    Ok(true)
                } else {
                    refused
                };
            }
            // Any success opens a session (draft-ietf-webtrans-http3-17 section 3.2).
            Self::ExtendedConnect | Self::AnswerClient { .. }
                if status != StatusCode::OK
                    && response.extensions.get::<WebTransportOffer>().is_none() =>
            {
                // Only a tunnel is a success (RFC 9110 section 9.3.6).
                return if status.is_success() {
                    refused
                } else {
                    Ok(false)
                };
            }
            Self::ExtendedConnect => response.status = StatusCode::SWITCHING_PROTOCOLS,
            Self::AnswerClient {
                protocol,
                websocket_accept,
            } => {
                response.status = StatusCode::SWITCHING_PROTOCOLS;
                response.headers.insert(http::header::UPGRADE, protocol);
                if let Some(accept) = websocket_accept {
                    response.headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
                }
            }
            Self::CheckBackend {
                offered,
                websocket_accept,
            } => {
                if status != StatusCode::SWITCHING_PROTOCOLS {
                    return if status.is_success() {
                        refused
                    } else {
                        Ok(false)
                    };
                }
                // The client sees neither the fields nor the key of this
                // handshake, so only the proxy can check it (RFC 6455 section
                // 4.1).
                if !is_offered_switch(offered.as_ref(), &response.headers)
                    || !has_connection_option(&response.headers, "upgrade")
                {
                    return refused;
                }
                if websocket_accept.is_some()
                    && response.headers.get(SEC_WEBSOCKET_ACCEPT) != websocket_accept.as_ref()
                {
                    return refused;
                }
                response.headers.remove(http::header::UPGRADE);
                response.headers.remove(SEC_WEBSOCKET_ACCEPT);
            }
        }
        // A tunnel has no length (RFC 9110 section 9.3.6).
        response.headers.remove(http::header::CONTENT_LENGTH);
        response.headers.remove(http::header::TRANSFER_ENCODING);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn headers(fields: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for &(name, value) in fields {
            headers.append(name, HeaderValue::from_static(value));
        }
        headers
    }

    fn response(status: u16, fields: &[(&'static str, &'static str)]) -> http::response::Parts {
        let mut response = http::Response::new(());
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        *response.headers_mut() = headers(fields);
        response.into_parts().0
    }

    // Requirement: an extended CONNECT names one protocol and has no body. A
    // request that cannot become one stays an ordinary request.
    #[test]
    fn only_a_request_without_a_body_becomes_a_tunnel() {
        let upgrade = ("connection", "Upgrade");
        for (method, version, fields, protocol) in [
            (
                Method::GET,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "websocket")][..],
                Some("websocket"),
            ),
            (
                Method::GET,
                Version::HTTP_2,
                &[upgrade, ("upgrade", "websocket")],
                Some("websocket"),
            ),
            (
                Method::GET,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "a, WebSocket, b")],
                Some("WebSocket"),
            ),
            (
                Method::GET,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "h2c, a, b")],
                Some("a"),
            ),
            (
                Method::GET,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "h2c")],
                None,
            ),
            (
                Method::GET,
                Version::HTTP_11,
                &[("upgrade", "websocket")],
                None,
            ),
            (
                Method::GET,
                Version::HTTP_10,
                &[upgrade, ("upgrade", "websocket")],
                None,
            ),
            (
                Method::POST,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "websocket")],
                None,
            ),
            (
                Method::GET,
                Version::HTTP_11,
                &[upgrade, ("upgrade", "websocket"), ("content-length", "1")],
                None,
            ),
        ] {
            let found = tunnel_protocol(&method, version, &headers(fields));
            assert_eq!(
                found.as_ref().map(|found| found.to_str().unwrap()),
                protocol,
                "{method} {version:?} {fields:?}"
            );
        }
    }

    // Requirement: the proxy answers the key of an HTTP/1.1 client itself, and
    // the backend does not get it (RFC 8441 section 5). The values are those of
    // RFC 6455 section 1.3.
    #[test]
    fn an_http1_client_gets_the_answer_to_its_key() {
        let mut request = headers(&[("sec-websocket-key", KEY)]);
        let handshake = Handshake::to_extended_connect(
            HeaderValue::from_static("websocket"),
            Version::HTTP_11,
            &mut request,
        )
        .unwrap();
        assert!(request.is_empty());

        let mut answer = response(
            200,
            &[("content-length", "0"), ("sec-websocket-protocol", "a")],
        );
        assert!(handshake.finish(&mut answer).unwrap());
        assert_eq!(answer.status, 101);
        assert_eq!(
            answer.headers,
            headers(&[
                ("sec-websocket-protocol", "a"),
                ("upgrade", "websocket"),
                ("sec-websocket-accept", ACCEPT),
            ])
        );
    }

    #[test]
    fn a_websocket_needs_one_valid_key() {
        let key = ("sec-websocket-key", KEY);
        for fields in [
            &[][..],
            &[key, key],
            &[("sec-websocket-key", "")],
            &[("sec-websocket-key", "dGhl")],
            &[("sec-websocket-key", "not base64, but 24 bytes")],
        ] {
            let error = Handshake::to_extended_connect(
                HeaderValue::from_static("websocket"),
                Version::HTTP_11,
                &mut headers(fields),
            )
            .unwrap_err();
            assert_eq!(error.http_status(), 400, "{fields:?}");
        }
    }

    // Requirement: the client of an extended CONNECT takes every 2xx for an open
    // tunnel, so it only gets one if the backend has switched protocols.
    #[test]
    fn only_an_accepted_upgrade_is_a_success_for_http2_clients() {
        let websocket = || {
            let mut request = headers(&[("upgrade", "websocket")]);
            let handshake = Handshake::to_http1_upgrade(&mut request).unwrap();
            let accept = websocket_accept(websocket_key(&request).unwrap()).unwrap();
            (handshake, accept)
        };

        let (handshake, accept) = websocket();
        let mut answer = response(
            101,
            &[
                ("upgrade", "WebSocket"),
                ("connection", "keep-alive, Upgrade"),
            ],
        );
        answer.headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
        assert!(handshake.finish(&mut answer).unwrap());
        assert_eq!(answer.status, 101);
        assert!(!answer.headers.contains_key("upgrade"));
        assert!(!answer.headers.contains_key(SEC_WEBSOCKET_ACCEPT));

        for (status, fields) in [
            (101, &[][..]),
            (
                101,
                &[
                    ("connection", "upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-accept", ACCEPT),
                ],
            ),
            (200, &[]),
            (204, &[]),
        ] {
            let error = websocket()
                .0
                .finish(&mut response(status, fields))
                .unwrap_err();
            assert_eq!(error.http_status(), 502, "{status} {fields:?}");
        }
        assert!(!websocket().0.finish(&mut response(403, &[])).unwrap());

        assert!(
            Handshake::ExtendedConnect
                .finish(&mut response(204, &[]))
                .is_err()
        );
        assert!(
            !Handshake::ExtendedConnect
                .finish(&mut response(404, &[]))
                .unwrap()
        );
    }

    // Requirement: a backend can only switch to a protocol that it was offered (RFC 9110 section
    // 7.8). Anything else would be a tunnel around the rules for requests.
    #[test]
    fn a_backend_can_switch_only_to_an_offered_protocol() {
        for (offered, answer, is_accepted) in [
            (Some("websocket"), &["websocket"][..], true),
            (Some("websocket"), &["WebSocket"], true),
            (Some("a, IRC/6.9"), &["irc/6.9"], true),
            (Some("a, b"), &["b", "a"], true),
            (None, &["websocket"], false),
            (None, &[], false),
            (Some("websocket"), &[], false),
            (Some("websocket"), &[""], false),
            (Some("websocket"), &["h2c"], false),
            (Some("websocket"), &["websocket, h2c"], false),
            (Some("websocket"), &["websocket", "h2c"], false),
            (Some("a, b"), &["a b"], false),
        ] {
            let fields: Vec<_> = answer.iter().map(|&line| ("upgrade", line)).collect();
            let handshake = Handshake::PassedOn {
                offered: offered.map(HeaderValue::from_static),
            };
            let finished = handshake.finish(&mut response(101, &fields));
            let case = format!("{offered:?} {answer:?}");
            if is_accepted {
                assert!(finished.unwrap(), "{case}");
            } else {
                assert_eq!(finished.unwrap_err().http_status(), 502, "{case}");
            }
        }
        for offered in [None, Some(HeaderValue::from_static("websocket"))] {
            let handshake = Handshake::PassedOn { offered };
            assert!(
                !handshake
                    .finish(&mut response(200, &[("upgrade", "h2c")]))
                    .unwrap()
            );
        }
    }

    // Requirement: a WebSocket client fails the connection if the answer lacks `Upgrade: websocket`
    // or `Connection: upgrade`, whatever the case (RFC 6455 section 4.1). Here the proxy is that
    // client.
    #[test]
    fn a_websocket_needs_both_fields_of_the_answer() {
        let upgrade = ("upgrade", "websocket");
        let connection = ("connection", "Upgrade");
        for (fields, is_accepted) in [
            (&[upgrade, connection][..], true),
            (&[upgrade], false),
            (&[connection], false),
            (&[("upgrade", "other"), connection], false),
            (&[upgrade, ("connection", "keep-alive")], false),
        ] {
            let mut request = headers(&[("upgrade", "websocket")]);
            let handshake = Handshake::to_http1_upgrade(&mut request).unwrap();
            let accept = websocket_accept(websocket_key(&request).unwrap()).unwrap();
            let mut answer = response(101, fields);
            answer.headers.insert(SEC_WEBSOCKET_ACCEPT, accept);
            assert_eq!(
                handshake.finish(&mut answer).is_ok(),
                is_accepted,
                "{fields:?}"
            );
        }
    }
}
