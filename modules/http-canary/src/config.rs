//! Configuration parsing for the `canary` directive.

use std::time::Duration;

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

use crate::keyword::{AffinityKeyword, CanaryDirective, CookieDirective};

/// `SameSite` attribute mode for the canary affinity cookie.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum SameSiteMode {
    Strict,
    #[default]
    Lax,
    None,
}

impl SameSiteMode {
    /// Return the string representation for the `Set-Cookie` header.
    #[inline]
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownSameSite;

impl std::fmt::Display for UnknownSameSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("must be one of strict, lax, or none")
    }
}

impl std::error::Error for UnknownSameSite {}

impl std::str::FromStr for SameSiteMode {
    type Err = UnknownSameSite;

    fn from_str(mode: &str) -> Result<Self, Self::Err> {
        match mode.to_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "lax" => Ok(Self::Lax),
            "none" => Ok(Self::None),
            _ => Err(UnknownSameSite),
        }
    }
}

/// Cookie attribute configuration for the canary affinity cookie.
///
/// Instead of a browser-session cookie, Ferron emits a persistent cookie by
/// default (see [`CookieConfig::default`]), so the canary assignment survives
/// a browser restart. Every attribute can be overridden through the `cookie`
/// block inside a `canary` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CookieConfig {
    /// Cookie TTL (`None` = browser-session cookie).
    pub ttl: Option<Duration>,
    /// Cookie path.
    pub path: String,
    /// Optional cookie domain.
    pub domain: Option<String>,
    /// Whether to set the `Secure` flag.
    pub secure: bool,
    /// Whether to set the `HttpOnly` flag.
    pub httponly: bool,
    /// `SameSite` attribute.
    pub samesite: SameSiteMode,
}

impl Default for CookieConfig {
    #[inline]
    fn default() -> Self {
        Self {
            ttl: Some(Duration::from_hours(168)),
            path: "/".to_string(),
            domain: None,
            secure: false,
            httponly: true,
            samesite: SameSiteMode::Lax,
        }
    }
}

/// Affinity source for canary variant selection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum CanaryAffinity {
    /// Hash the client IP address.
    Ip,
    /// Hash the value of the named request cookie.
    Cookie(String),
    /// Hash the value of the named request header.
    Header(String),
    /// Hash the resolved value of the named variable.
    Hash(String),
}

/// A canary variant with its configured weight.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CanaryVariant {
    pub name: String,
    pub weight: u32,
}

/// Parsed `canary` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CanaryConfig {
    /// The canary name (e.g. `ab_test`).
    pub name: String,
    /// Where the sticky key comes from.
    pub affinity: CanaryAffinity,
    /// Whether Ferron sets the affinity cookie itself when the request has none.
    pub set_cookie: bool,
    /// Cookie attributes for the affinity cookie. Ferron emits a persistent
    /// cookie by default; this controls its lifetime and other attributes.
    pub cookie: CookieConfig,
    /// Configured variants; the ring maps every key to one of them.
    pub variants: Vec<CanaryVariant>,
}

/// Parse a single `canary` directive entry.
///
/// Returns `None` when the entry is malformed; the configuration validator
/// reports such configurations at load time.
fn parse_canary_entry(entry: &ServerConfigurationDirectiveEntry) -> Option<CanaryConfig> {
    let name = entry.args.first()?.as_str()?.to_string();
    let block = entry.children.as_ref()?;

    let affinity = parse_affinity(block).unwrap_or(CanaryAffinity::Ip);

    let mut variants = Vec::new();
    if let Some(variant_entries) = block.directives.get(CanaryDirective::Variant.as_str()) {
        for variant_entry in variant_entries {
            let Some(variant_name) = variant_entry.args.first().and_then(|a| a.as_str()) else {
                continue;
            };
            let Some(weight) = variant_entry
                .args
                .get(1)
                .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            else {
                continue;
            };
            if weight < 1 {
                continue;
            }
            variants.push(CanaryVariant {
                name: variant_name.to_string(),
                // Weights above `u32::MAX` saturate.
                weight: u32::try_from(weight).unwrap_or(u32::MAX),
            });
        }
    }

    let set_cookie = block
        .directives
        .get(CanaryDirective::SetCookie.as_str())
        .and_then(|entries| entries.first())
        .is_some_and(ferron_core::config::ServerConfigurationDirectiveEntry::get_flag);

    let cookie = parse_cookie_config(block);

    Some(CanaryConfig {
        name,
        affinity,
        set_cookie,
        cookie,
        variants,
    })
}

/// Returns `None` when the block selects no usable affinity.
fn parse_affinity(block: &ServerConfigurationBlock) -> Option<CanaryAffinity> {
    let entry = block
        .directives
        .get(CanaryDirective::Affinity.as_str())?
        .first()?;
    let keyword = entry.args.first()?.as_str()?.parse().ok()?;
    let source_name = entry.args.get(1).and_then(|arg| arg.as_str());
    match keyword {
        AffinityKeyword::Ip => Some(CanaryAffinity::Ip),
        AffinityKeyword::Cookie => Some(CanaryAffinity::Cookie(source_name?.to_string())),
        AffinityKeyword::Header => Some(CanaryAffinity::Header(source_name?.to_lowercase())),
        AffinityKeyword::Hash => Some(CanaryAffinity::Hash(source_name?.to_string())),
    }
}

/// Parse the `cookie { ... }` sub-block of a `canary` directive.
///
/// Starts from the persistent default and overrides only the attributes the
/// user explicitly set, so an omitted `ttl` still yields a long-lived cookie.
fn parse_cookie_config(block: &ServerConfigurationBlock) -> CookieConfig {
    let mut cookie = CookieConfig::default();

    let Some(cookie_entries) = block.directives.get(CanaryDirective::Cookie.as_str()) else {
        return cookie;
    };

    for cookie_entry in cookie_entries {
        let Some(cookie_block) = &cookie_entry.children else {
            continue;
        };

        for (key, entries) in cookie_block.directives.iter() {
            let Some(entry) = entries.first() else {
                continue;
            };
            let Ok(directive) = key.parse::<CookieDirective>() else {
                continue;
            };
            match directive {
                CookieDirective::Ttl => {
                    if let Some(ttl) = entry
                        .args
                        .first()
                        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
                    {
                        cookie.ttl = Some(ttl);
                    }
                }
                CookieDirective::Path => {
                    if let Some(path) = entry.args.first().and_then(|v| v.as_str()) {
                        cookie.path = path.to_string();
                    }
                }
                CookieDirective::Domain => {
                    if let Some(domain) = entry.args.first().and_then(|v| v.as_str()) {
                        cookie.domain = Some(domain.to_string());
                    }
                }
                CookieDirective::Secure => {
                    cookie.secure = entry.get_flag();
                }
                CookieDirective::HttpOnly => {
                    cookie.httponly = entry.get_flag();
                }
                CookieDirective::SameSite => {
                    if let Some(samesite) = entry.args.first().and_then(|v| v.as_str()) {
                        // The validator rejects unknown values at load time.
                        cookie.samesite = samesite.parse().unwrap_or_default();
                    }
                }
            }
        }
    }

    cookie
}

/// Parse all `canary` directives from the layered configuration.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_canary_config(config: &LayeredConfiguration) -> Vec<CanaryConfig> {
    config
        .get_entries("canary", true)
        .into_iter()
        .filter_map(parse_canary_entry)
        .collect()
}
