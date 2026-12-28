use std::error::Error;
use std::str::FromStr;

use ferron_core::config::ServerConfigurationDirectiveEntry;
use http::header::HeaderName;

use super::types::ProxyConfig;
use super::{first_duration, first_flag, first_str};

/// Parses a `request_header` entry (`+Name value`, `-Name` or `Name value`).
///
/// # Errors
///
/// Returns an error when the name is missing or not a valid header name, or
/// when an add or replace form has no value.
#[inline]
pub(super) fn parse_request_header_entry(
    entry: &ServerConfigurationDirectiveEntry,
    cfg: &mut ProxyConfig,
    ctx: &ferron_http::HttpContext,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let first_arg = entry
        .args
        .first()
        .ok_or("request_header requires at least one argument")?
        .as_str()
        .ok_or("request_header name must be a string")?;

    if let Some(name) = first_arg.strip_prefix('+') {
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("request_header +Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_add.push((header_name, value));
    } else if let Some(name) = first_arg.strip_prefix('-') {
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_remove.push(header_name);
    } else {
        let name = first_arg;
        let value = entry
            .args
            .get(1)
            .and_then(|v| v.as_string_with_interpolations(ctx))
            .ok_or("request_header Name requires a value")?;
        let header_name =
            HeaderName::from_str(name).map_err(|e| format!("Invalid header name '{name}': {e}"))?;
        cfg.headers_to_replace.push((header_name, value));
    }

    Ok(())
}

/// The value of a cookie setting.
///
/// # Errors
///
/// Returns an error if there is no value or it is not a plain string. Variables
/// are not resolved here, so the setting would have no effect.
fn cookie_string<'a>(
    directive: &str,
    entries: &'a [ServerConfigurationDirectiveEntry],
) -> Result<&'a str, String> {
    first_str(entries).ok_or_else(|| {
        format!("Invalid `{directive}`: the value must be a string without variables")
    })
}

/// Parses the sub-block of a `cookie` affinity.
fn parse_cookie_affinity(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<crate::types::affinity::CookieAffinityConfig, Box<dyn Error + Send + Sync>> {
    use crate::types::affinity::{CookieAffinityConfig, SameSiteMode};
    use ferron_http::cookie;

    let mut cookie_cfg = CookieAffinityConfig::default();
    let Some(block) = &entry.children else {
        return Ok(cookie_cfg);
    };
    for (name, entries) in block.directives.iter() {
        match name.as_str() {
            "name" => {
                let cookie_name = cookie_string(name, entries)?;
                cookie::check_name(cookie_name)
                    .map_err(|e| format!("Invalid `name` '{}': {e}", cookie_name.escape_debug()))?;
                cookie_cfg.name = cookie_name.to_string();
            }
            "ttl" => {
                let ttl = first_duration(entries)
                    .ok_or("Invalid `ttl`: the value must be a duration without variables")?;
                cookie_cfg.ttl = Some(ttl);
            }
            "path" => {
                let path = cookie_string(name, entries)?;
                cookie::check_path(path)
                    .map_err(|e| format!("Invalid `path` '{}': {e}", path.escape_debug()))?;
                cookie_cfg.path = path.to_string();
            }
            "domain" => {
                let domain = cookie_string(name, entries)?;
                cookie_cfg.domain = cookie::check_domain(domain)
                    .map_err(|e| format!("Invalid `domain` '{}': {e}", domain.escape_debug()))?
                    .map(str::to_owned);
            }
            "secure" => {
                cookie_cfg.secure = first_flag(entries).unwrap_or(true);
            }
            "httponly" => {
                cookie_cfg.httponly = first_flag(entries).unwrap_or(true);
            }
            "samesite" => {
                let mode = cookie_string(name, entries)?;
                cookie_cfg.samesite = match mode.to_lowercase().as_str() {
                    "strict" => SameSiteMode::Strict,
                    "lax" => SameSiteMode::Lax,
                    "none" => SameSiteMode::None,
                    _ => {
                        return Err(format!(
                            "Invalid samesite mode: {mode}, must be strict, lax, or none"
                        )
                        .into());
                    }
                };
            }
            _ => {}
        }
    }
    cookie::check_attributes(cookie::Attributes {
        name: &cookie_cfg.name,
        path: &cookie_cfg.path,
        domain: cookie_cfg.domain.as_deref(),
        is_secure: cookie_cfg.secure,
        is_same_site_none: matches!(cookie_cfg.samesite, SameSiteMode::None),
    })?;
    Ok(cookie_cfg)
}

/// Parses an `affinity` directive of the given type.
///
/// # Errors
///
/// Returns an error for an unknown affinity type, a cookie that could not be
/// set as configured, or a missing or invalid header name or hash variable.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_affinity_entry(
    affinity_name: &str,
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<crate::types::affinity::AffinityConfig, Box<dyn Error + Send + Sync>> {
    use crate::types::affinity::{AffinityConfig, AffinityType};

    let affinity_type = match affinity_name {
        "cookie" => AffinityType::Cookie(parse_cookie_affinity(entry)?),
        "header" => {
            let header_name = entry
                .children
                .as_ref()
                .and_then(|block| block.directives.get("name"))
                .and_then(|entries| first_str(entries))
                .ok_or("header affinity requires a 'name' subdirective")?;
            let header_name = HeaderName::from_str(header_name)
                .map_err(|e| format!("Invalid header name '{header_name}': {e}"))?;
            AffinityType::Header(header_name)
        }
        "ip" => AffinityType::Ip,
        "hash" => {
            let variable = entry
                .children
                .as_ref()
                .and_then(|block| block.directives.get("variable"))
                .and_then(|entries| first_str(entries))
                .ok_or("hash affinity requires a 'variable' subdirective")?;
            AffinityType::Hash {
                variable: variable.to_owned(),
            }
        }
        _ => {
            return Err(format!(
                "Invalid affinity type: {affinity_name}, must be cookie, header, ip, or hash"
            )
            .into());
        }
    };

    Ok(AffinityConfig { affinity_type })
}
