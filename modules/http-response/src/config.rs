//! Configuration parsing for `status`, `abort`, `block`, and `allow` directives.

use std::net::IpAddr;
use std::sync::Arc;

use cidr::IpCidr;
use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_http::HttpContext;
use ferric_http::client_ip::canonical_cidr;
use http::{HeaderValue, StatusCode};
use regex::Regex;

use crate::ResponseEngine;

/// Operator-chosen identifier of a status rule, surfaced as the `ferric.rule_id` metric label.
/// It is built only from a plain string value, never an interpolated one, so the label set
/// stays bounded.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RuleName(String);

impl RuleName {
    pub(crate) fn from_value(value: &ServerConfigurationValue) -> Option<Self> {
        value.as_str().map(|name| Self(name.to_string()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A rule for returning a custom status code.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatusRule {
    pub status_code: StatusCode,
    pub name: Option<RuleName>,
    /// Optional exact path match.
    pub url: Option<String>,
    /// Optional regex match against the request path.
    pub regex: Option<Arc<Regex>>,
    /// Optional redirect destination for 3xx responses. With a `regex`, it is a replacement in
    /// which `$1` refers to a group.
    pub location: Option<String>,
    pub body: Option<String>,
}

impl StatusRule {
    /// Whether the response is something to protect with a login: a success, or a body
    /// that the operator wrote. Other rules deny the request or redirect it.
    pub(crate) const fn gives_content(&self) -> bool {
        self.body.is_some() || matches!(self.status_code.as_u16(), 200..300)
    }
}

/// Configuration for the `abort` directive.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbortConfig {
    pub abort: bool,
}

/// Configuration for IP-based access control (`block` and `allow`).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IpAccessConfig {
    pub block_list: Vec<IpCidr>,
    pub allow_list: Vec<IpCidr>,
}

impl IpAccessConfig {
    const fn new() -> Self {
        Self {
            block_list: Vec::new(),
            allow_list: Vec::new(),
        }
    }

    /// Whether to deny a client. A client on a Unix socket has no address, so an allow list
    /// denies it and a block list does not.
    pub(crate) fn is_blocked(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip.map(|ip| ip.to_canonical()) else {
            return !self.allow_list.is_empty();
        };

        if !self.allow_list.is_empty() && !self.allow_list.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }

        if self.block_list.iter().any(|cidr| cidr.contains(&ip)) {
            return true;
        }

        false
    }
}

/// Parsed configuration for the `early_hints` directive.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EarlyHintsConfig {
    /// `Link` header values to send in a 103 Early Hints response.
    pub links: Vec<HeaderValue>,
}

impl AbortConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let abort = config.get_entry("abort", true).is_some_and(|entry| {
            let children = entry.children.as_ref();
            entry.get_flag() || children.is_some_and(|children| children.get_flag("abort"))
        });
        Self { abort }
    }
}

fn parse_ip_from_value(value: &ServerConfigurationValue) -> Option<IpCidr> {
    value.as_str()?.parse().ok().map(canonical_cidr)
}

impl IpAccessConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let mut ip_access = Self::new();

        // Parse `block` directives, which can have multiple values on a single directive
        // e.g. `block "10.0.0.0/8" "192.168.1.100"`
        let block_entries = config.get_entries("block", false);
        for entry in &block_entries {
            for arg in &entry.args {
                if let Some(cidr) = parse_ip_from_value(arg) {
                    ip_access.block_list.push(cidr);
                }
            }
        }

        let allow_entries = config.get_entries("allow", false);
        for entry in &allow_entries {
            for arg in &entry.args {
                if let Some(cidr) = parse_ip_from_value(arg) {
                    ip_access.allow_list.push(cidr);
                }
            }
        }

        ip_access
    }
}

impl StatusRule {
    pub(crate) fn parse_all(ctx: &HttpContext, engine: &ResponseEngine) -> Vec<Self> {
        let mut rules = Vec::new();
        let status_entries = ctx.configuration.get_entries("status", true);

        for entry in &status_entries {
            let Some(status_code) = entry
                .args
                .first()
                .and_then(ServerConfigurationValue::as_number)
                .and_then(|n| u16::try_from(n).ok())
                .and_then(|code| StatusCode::from_u16(code).ok())
            else {
                continue;
            };

            let mut url = None;
            let mut regex = None;
            let mut location = None;
            let mut body = None;
            let mut name = None;

            if let Some(children) = &entry.children {
                name = children.get_value("name").and_then(RuleName::from_value);
                url = children
                    .get_value("url")
                    .and_then(|v| v.as_string_with_interpolations(ctx))
                    .map(|url| ferric_http::path::escape_path(&url).into_owned());
                body = children
                    .get_value("body")
                    .and_then(|v| v.as_string_with_interpolations(ctx));

                if let Some(regex_str) = children.get_value("regex").and_then(|v| v.as_str()) {
                    let Some(compiled) = engine.compiled_regex(regex_str) else {
                        continue;
                    };
                    regex = Some(compiled);
                }
                location = children.get_value("location").and_then(|value| {
                    if regex.is_some() {
                        value.as_regex_replacement(ctx)
                    } else {
                        value.as_string_with_interpolations(ctx)
                    }
                });
            }

            rules.push(Self {
                status_code,
                name,
                url,
                regex,
                location,
                body,
            });
        }

        rules
    }
}

impl EarlyHintsConfig {
    /// Collects the links of every scope. `early_hints false` drops those before it, which are
    /// the ones of the outer scopes.
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let mut links = Vec::new();
        for entry in config.get_entries_in_application_order("early_hints", true) {
            if !entry.get_flag() {
                links.clear();
                continue;
            }
            let link_entries = entry
                .children
                .iter()
                .filter_map(|children| children.directives.get("link"));
            links.extend(
                link_entries
                    .flatten()
                    .flat_map(|link_entry| &link_entry.args)
                    .filter_map(parse_link),
            );
        }
        Self { links }
    }
}

/// The value as a `Link` header, or `None` if it is not text that a header can hold.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_link(value: &ServerConfigurationValue) -> Option<HeaderValue> {
    HeaderValue::from_str(value.as_str()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

    // Requirement: a network in its IPv6 form is for the IPv4 clients in it.
    #[test]
    fn mapped_networks_are_ipv4_networks() {
        for (text, network) in [
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("::ffff:192.0.2.0/120", "192.0.2.0/24"),
            ("::ffff:0:0/96", "0.0.0.0/0"),
            ("::/0", "::/0"),
            ("2001:db8::/32", "2001:db8::/32"),
            ("192.0.2.0/24", "192.0.2.0/24"),
        ] {
            let value = ServerConfigurationValue::String(text.to_owned(), None);
            assert_eq!(parse_ip_from_value(&value), network.parse().ok(), "{text}");
        }
    }

    // Requirement (docs): the links of all scopes are sent, and `early_hints false` turns off
    // those of the outer scopes.
    #[test]
    fn early_hints_false_drops_the_links_of_outer_scopes() {
        let entry = |args: Vec<_>, children| ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        };
        let with_link = |link: &str| {
            let link = ServerConfigurationValue::String(link.to_string(), None);
            let children = block("link", entry(vec![link], None));
            Arc::new(block("early_hints", entry(vec![], Some(children))))
        };
        let off = Arc::new(block(
            "early_hints",
            entry(vec![ServerConfigurationValue::Boolean(false, None)], None),
        ));
        for (layers, expected) in [
            (
                vec![with_link("</a>"), with_link("</b>")],
                vec!["</a>", "</b>"],
            ),
            (vec![with_link("</a>"), Arc::clone(&off)], vec![]),
            (
                vec![with_link("</a>"), off, with_link("</b>")],
                vec!["</b>"],
            ),
        ] {
            let mut config = LayeredConfiguration::new();
            for layer in layers {
                config.add_layer(layer);
            }
            assert_eq!(EarlyHintsConfig::from_config(&config).links, expected);
        }
    }
}
