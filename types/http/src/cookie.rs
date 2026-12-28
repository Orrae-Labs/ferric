//! Checks for the parts of a `Set-Cookie` field that come from the
//! configuration (RFC 6265 section 4.1.1).
//!
//! A `;` in a part would start another attribute, and a control character
//! would make the whole field invalid.

/// Why a cookie with these settings would not work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidCookie {
    Name,
    Path,
    Domain,
    SameSiteNoneWithoutSecure,
    PrefixWithoutSecure,
    HostPrefixWithOtherScope,
}

impl std::fmt::Display for InvalidCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name => {
                "a cookie name can only have printable ASCII characters, \
                 no spaces, `=`, `;` or `,`, and must not be empty"
            }
            Self::Path => "a cookie path can only have printable ASCII characters, and no `;`",
            Self::Domain => "a cookie domain can only have letters, digits, `.`, `-` and `_`",
            Self::SameSiteNoneWithoutSecure => {
                "`samesite none` requires `secure`, as browsers refuse such a cookie without it"
            }
            Self::PrefixWithoutSecure => {
                "a cookie name that starts with `__Secure-` or `__Host-` requires `secure`, \
                 as browsers refuse such a cookie without it"
            }
            Self::HostPrefixWithOtherScope => {
                "a cookie name that starts with `__Host-` requires the path `/` and no domain, \
                 as browsers refuse such a cookie otherwise"
            }
        })
    }
}

impl std::error::Error for InvalidCookie {}

/// A name does not have to be a token, as RFC 6265 asks: browsers and servers
/// also take names such as `srv[id]`.
///
/// # Errors
///
/// Returns an error if `name` is empty, or if it has a character that ends the
/// name or makes the field invalid.
pub fn check_name(name: &str) -> Result<(), InvalidCookie> {
    (!name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'=' | b';' | b',')))
    .then_some(())
    .ok_or(InvalidCookie::Name)
}

/// # Errors
///
/// Returns an error if `path` has a `;`, a control character or a character
/// that is not ASCII.
pub fn check_path(path: &str) -> Result<(), InvalidCookie> {
    path.bytes()
        .all(|byte| matches!(byte, b' '..=b'~') && byte != b';')
        .then_some(())
        .ok_or(InvalidCookie::Path)
}

/// Returns the domain for the cookie. An empty one stands for the current host,
/// like no domain.
///
/// # Errors
///
/// Returns an error if `domain` has a character that no hostname has. A name
/// that is not ASCII must be given in its `xn--` form.
pub fn check_domain(domain: &str) -> Result<Option<&str>, InvalidCookie> {
    domain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        .then_some((!domain.is_empty()).then_some(domain))
        .ok_or(InvalidCookie::Domain)
}

/// The settings of a cookie that browsers check together.
#[derive(Clone, Copy, Debug)]
pub struct Attributes<'a> {
    pub name: &'a str,
    pub path: &'a str,
    pub domain: Option<&'a str>,
    pub is_secure: bool,
    pub is_same_site_none: bool,
}

/// # Errors
///
/// Returns an error if browsers refuse a cookie with these settings.
pub fn check_attributes(cookie: Attributes<'_>) -> Result<(), InvalidCookie> {
    // Browsers ignore the case, so that nobody gets around the prefix.
    let has_prefix = |prefix: &str| {
        cookie
            .name
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
    };
    let is_host = has_prefix("__Host-");
    if !cookie.is_secure {
        if cookie.is_same_site_none {
            return Err(InvalidCookie::SameSiteNoneWithoutSecure);
        }
        if is_host || has_prefix("__Secure-") {
            return Err(InvalidCookie::PrefixWithoutSecure);
        }
    }
    if is_host && (cookie.path != "/" || cookie.domain.is_some()) {
        return Err(InvalidCookie::HostPrefixWithOtherScope);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: only what stays one part of a valid `Set-Cookie` field is
    // accepted, but also names that are no tokens and that browsers take.
    #[test]
    fn a_part_cannot_end_itself_or_break_the_field() {
        for bad in ["a;b", "a\nb", "a\0b", "a\tb", "a\u{7f}b", "a\u{e9}b"] {
            assert_eq!(check_name(bad), Err(InvalidCookie::Name), "{bad:?}");
            assert_eq!(check_path(bad), Err(InvalidCookie::Path), "{bad:?}");
            assert_eq!(check_domain(bad), Err(InvalidCookie::Domain), "{bad:?}");
        }
        for bad in ["", "a b", "a=b", "a,b"] {
            assert_eq!(check_name(bad), Err(InvalidCookie::Name), "{bad:?}");
        }
        for bad in ["a b", "a,b", "a/b", "example.com:443"] {
            assert_eq!(check_domain(bad), Err(InvalidCookie::Domain), "{bad:?}");
        }
        for good in ["ferron_sticky", "__Host-sticky", "srv[id]", "app:sticky"] {
            assert_eq!(check_name(good), Ok(()), "{good:?}");
        }
        for good in ["/", "", "/app/a b%20c=d,e"] {
            assert_eq!(check_path(good), Ok(()), "{good:?}");
        }
        for good in ["example.com", ".example.com", "xn--bcher-kva.example"] {
            assert_eq!(check_domain(good), Ok(Some(good)), "{good:?}");
        }
        assert_eq!(check_domain(""), Ok(None));
    }

    // Requirement: a cookie that browsers would drop is refused.
    #[test]
    fn a_cookie_needs_what_browsers_ask_for() {
        let check = |name, path, domain, is_secure, is_same_site_none| {
            check_attributes(Attributes {
                name,
                path,
                domain,
                is_secure,
                is_same_site_none,
            })
        };
        let domain = Some("example.com");
        assert_eq!(check("a", "/app", domain, false, false), Ok(()));
        assert_eq!(check("a", "/", None, true, true), Ok(()));
        assert_eq!(
            check("a", "/", None, false, true),
            Err(InvalidCookie::SameSiteNoneWithoutSecure)
        );
        assert_eq!(check("__Secure-a", "/app", domain, true, false), Ok(()));
        assert_eq!(check("__Host-a", "/", None, true, false), Ok(()));
        for name in ["__Secure-a", "__Host-a", "__host-a"] {
            assert_eq!(
                check(name, "/", None, false, false),
                Err(InvalidCookie::PrefixWithoutSecure),
                "{name}"
            );
        }
        for (path, domain) in [("/app", None), ("", None), ("/", domain)] {
            assert_eq!(
                check("__Host-a", path, domain, true, false),
                Err(InvalidCookie::HostPrefixWithOtherScope),
                "{path:?} {domain:?}"
            );
        }
    }
}
