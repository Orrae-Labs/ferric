//! Configuration keywords shared by the directive registry, validator, and parser.

/// The input is not one of the enum's keywords.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownKeyword;

macro_rules! keywords {
    ($(#[$attr:meta])* $name:ident { $($variant:ident = $keyword:literal),+ $(,)? }) => {
        $(#[$attr])*
        pub(crate) enum $name {
            $($variant,)+
        }

        impl $name {
            pub(crate) const KEYWORDS: &[&str] = &[$($keyword,)+];

            #[inline]
            pub(crate) const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $keyword,)+
                }
            }
        }

        impl std::str::FromStr for $name {
            type Err = UnknownKeyword;

            fn from_str(keyword: &str) -> Result<Self, Self::Err> {
                match keyword {
                    $($keyword => Ok(Self::$variant),)+
                    _ => Err(UnknownKeyword),
                }
            }
        }
    };
}

keywords! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[expect(
        clippy::redundant_pub_crate,
        reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
    )]
    CanaryDirective {
        Affinity = "affinity",
        Variant = "variant",
        SetCookie = "set_cookie",
        Cookie = "cookie",
    }
}

keywords! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[expect(
        clippy::redundant_pub_crate,
        reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
    )]
    CookieDirective {
        Ttl = "ttl",
        Path = "path",
        Domain = "domain",
        Secure = "secure",
        HttpOnly = "httponly",
        SameSite = "samesite",
    }
}

keywords! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[expect(
        clippy::redundant_pub_crate,
        reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
    )]
    AffinityKeyword {
        Ip = "ip",
        Cookie = "cookie",
        Header = "header",
        Hash = "hash",
    }
}
