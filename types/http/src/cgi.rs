//! What a request passes to CGI, `FastCGI` and SCGI programs.

use http::header::{HeaderMap, HeaderName};

/// Removes the request headers that a CGI-like program cannot tell apart from others.
///
/// A CGI variable name keeps the letters and digits of a header name and turns every
/// other character into `_` (RFC 3875 section 4.1.18), so `Remote_User` and `Remote.User`
/// would reach the program as the `HTTP_REMOTE_USER` of a trusted `Remote-User`. `Proxy`
/// would become `HTTP_PROXY`, which HTTP clients read as their proxy (httpoxy).
pub fn remove_ambiguous_headers(headers: &mut HeaderMap) {
    let ambiguous: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            *name == "proxy"
                || !name
                    .as_str()
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .cloned()
        .collect();
    for name in ambiguous {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn only_names_of_letters_digits_and_hyphens_stay() {
        let mut headers = HeaderMap::new();
        for name in [
            "remote-user",
            "remote_user",
            "remote.user",
            "remote~user",
            "_x",
            "proxy",
            "proxy-authorization",
            "x-2",
        ] {
            headers.append(name, HeaderValue::from_static("a"));
            headers.append(name, HeaderValue::from_static("b"));
        }
        remove_ambiguous_headers(&mut headers);
        let mut names: Vec<_> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["proxy-authorization", "remote-user", "x-2"]);
        assert_eq!(headers.get_all("remote-user").iter().count(), 2);
    }
}
