use ferric_core::config::ServerConfigurationBlock;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span, validate_flag,
};
use ferric_http::cookie::{self, InvalidCookie};
use ferric_http::variables::is_variable_name;

use crate::config::{CanaryAffinity, SameSiteMode, UnknownSameSite, parse_affinity};
use crate::keyword::{AffinityKeyword, CanaryDirective, CookieDirective};

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CanaryValidator;

impl ConfigurationValidator for CanaryValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("canary") {
            ctx.used_directives.insert("canary".to_string());
            for entry in entries {
                Self::validate_canary_entry(entry)?;
            }
        }

        Ok(())
    }
}

#[inline]
fn has_cookie_affinity(block: &ServerConfigurationBlock) -> bool {
    block
        .directives
        .get(CanaryDirective::Affinity.as_str())
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|arg| arg.as_str())
        .and_then(|keyword| keyword.parse().ok())
        == Some(AffinityKeyword::Cookie)
}

fn unknown_canary_directive(
    key: &str,
    entries: &[ferric_core::config::ServerConfigurationDirectiveEntry],
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!(
        "Invalid `canary` — unknown sub-directive `{key}` inside canary block (recognized: {})",
        CanaryDirective::KEYWORDS.join(", ")
    ))
    .with_span(entries.first().and_then(entry_span))
}

fn unknown_cookie_directive(
    key: &str,
    entries: &[ferric_core::config::ServerConfigurationDirectiveEntry],
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!(
        "Invalid `cookie` — unknown sub-directive `{key}` inside cookie block (recognized: {})",
        CookieDirective::KEYWORDS.join(", ")
    ))
    .with_span(entries.first().and_then(entry_span))
}

fn single_string_argument(
    directive: CookieDirective,
    entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
) -> Result<&str, ConfigurationValidationError> {
    let name = directive.as_str();
    let [arg] = entry.args.as_slice() else {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `{name}` — requires exactly one argument, got {}",
            entry.args.len()
        ))
        .with_span(entry_span(entry)));
    };
    arg.as_str().ok_or_else(|| {
        ConfigurationValidationError::from(format!("Invalid `{name}` — the value must be a string"))
            .with_span(entry_span(entry))
    })
}

fn invalid_cookie_part(
    directive: CookieDirective,
    error: InvalidCookie,
    entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
) -> ConfigurationValidationError {
    ConfigurationValidationError::from(format!("Invalid `{}`: {error}", directive.as_str()))
        .with_span(entry_span(entry))
}

impl CanaryValidator {
    fn validate_canary_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ConfigurationValidationError> {
        let [name] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `canary` — must have exactly one argument (the canary name), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if name.as_str().is_none() {
            return Err(ConfigurationValidationError::from(
                "Invalid `canary`: the canary name must be a string without variables",
            )
            .with_span(entry_span(entry)));
        }

        let Some(children) = &entry.children else {
            return Err(ConfigurationValidationError::from(
                "Invalid `canary` — a nested block with `variant` entries is required",
            )
            .with_span(entry_span(entry)));
        };

        Self::validate_canary_block(children)
    }

    fn validate_canary_block(
        block: &ServerConfigurationBlock,
    ) -> Result<(), ConfigurationValidationError> {
        let mut variant_names = std::collections::HashSet::new();
        let mut variant_count = 0usize;

        for (key, entries) in block.directives.iter() {
            let Ok(directive) = key.parse::<CanaryDirective>() else {
                return Err(unknown_canary_directive(key, entries));
            };

            for entry in entries {
                match directive {
                    CanaryDirective::Affinity => Self::validate_affinity_entry(entry)?,
                    CanaryDirective::Variant => {
                        variant_count += 1;
                        let name = Self::validate_variant_entry(entry)?;
                        if !variant_names.insert(name) {
                            return Err(ConfigurationValidationError::from(format!(
                                    "Invalid `variant` — duplicate variant name `{name}` inside canary block"
                                ))
                                .with_span(entry_span(entry)));
                        }
                    }
                    CanaryDirective::SetCookie => validate_flag(entry, directive.as_str())?,
                    CanaryDirective::Cookie => Self::validate_cookie_entry(entry)?,
                }
            }
        }

        if variant_count == 0 {
            return Err(ConfigurationValidationError::from(
                "Invalid `canary` — at least one `variant` entry is required",
            )
            .with_span(block.span.clone()));
        }

        if block
            .directives
            .contains_key(CanaryDirective::SetCookie.as_str())
            && !has_cookie_affinity(block)
        {
            return Err(ConfigurationValidationError::from(
                "Invalid `canary` — `set_cookie` requires `affinity cookie <name>` in the same block",
            )
            .with_span(block.span.clone()));
        }

        Self::validate_issued_cookie(block)
    }

    /// Checks what the entries of the block mean together for the cookie that
    /// `set_cookie` sets.
    fn validate_issued_cookie(
        block: &ServerConfigurationBlock,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(CanaryAffinity::Cookie {
            name,
            issued: Some(cookie),
        }) = parse_affinity(block)
        else {
            return Ok(());
        };
        let span_of = |directive: CanaryDirective| {
            block
                .directives
                .get(directive.as_str())
                .and_then(|entries| entries.last())
                .and_then(entry_span)
        };

        cookie::check_name(&name).map_err(|error| {
            ConfigurationValidationError::from(format!(
                "Invalid `affinity`: `set_cookie` cannot set the cookie `{}`: {error}",
                name.escape_debug()
            ))
            .with_span(span_of(CanaryDirective::Affinity))
        })?;
        cookie::check_attributes(cookie::Attributes {
            name: &name,
            path: &cookie.path,
            domain: cookie.domain.as_deref(),
            is_secure: cookie.secure,
            is_same_site_none: cookie.samesite == SameSiteMode::None,
        })
        .map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid `cookie`: {error}"))
                .with_span(span_of(CanaryDirective::Cookie))
        })?;

        Ok(())
    }

    fn validate_cookie_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ConfigurationValidationError> {
        if !entry.args.is_empty() {
            return Err(ConfigurationValidationError::from(
                "Invalid `cookie`: it takes only a block. `affinity cookie <name>` sets the name",
            )
            .with_span(entry_span(entry)));
        }
        let Some(children) = &entry.children else {
            return Err(ConfigurationValidationError::from(
                "Invalid `cookie`: a block with the attributes of the cookie is required",
            )
            .with_span(entry_span(entry)));
        };

        for (key, entries) in children.directives.iter() {
            let Ok(directive) = key.parse::<CookieDirective>() else {
                return Err(unknown_cookie_directive(key, entries));
            };

            for entry in entries {
                match directive {
                    CookieDirective::Ttl => {
                        let [ttl] = entry.args.as_slice() else {
                            return Err(ConfigurationValidationError::from(format!(
                                "Invalid `ttl` — requires exactly one duration argument, got {}",
                                entry.args.len()
                            ))
                            .with_span(entry_span(entry)));
                        };
                        if ttl.as_duration().is_none() {
                            return Err(ConfigurationValidationError::from(
                                "Invalid `ttl` — the value must be a duration",
                            )
                            .with_span(entry_span(entry)));
                        }
                    }
                    CookieDirective::Path => {
                        cookie::check_path(single_string_argument(directive, entry)?)
                            .map_err(|error| invalid_cookie_part(directive, error, entry))?;
                    }
                    CookieDirective::Domain => {
                        cookie::check_domain(single_string_argument(directive, entry)?)
                            .map_err(|error| invalid_cookie_part(directive, error, entry))?;
                    }
                    CookieDirective::SameSite => {
                        single_string_argument(directive, entry)?
                            .parse::<SameSiteMode>()
                            .map_err(|error: UnknownSameSite| {
                                ConfigurationValidationError::from(format!(
                                    "Invalid `{key}` — {error}"
                                ))
                                .with_span(entry_span(entry))
                            })?;
                    }
                    CookieDirective::Secure | CookieDirective::HttpOnly => {
                        validate_flag(entry, directive.as_str())?;
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_affinity_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(keyword) = entry.args.first().and_then(|a| a.as_str()) else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `affinity` — must have a keyword argument (recognized: {})",
                AffinityKeyword::KEYWORDS.join(", ")
            ))
            .with_span(entry_span(entry)));
        };

        let Ok(affinity) = keyword.parse::<AffinityKeyword>() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `affinity` — unknown keyword `{keyword}` (recognized: {})",
                AffinityKeyword::KEYWORDS.join(", ")
            ))
            .with_span(entry_span(entry)));
        };

        match affinity {
            AffinityKeyword::Ip => {
                if entry.args.len() != 1 {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `affinity` — `ip` takes no additional arguments",
                    )
                    .with_span(entry_span(entry)));
                }
            }
            AffinityKeyword::Cookie | AffinityKeyword::Header | AffinityKeyword::Hash => {
                let [_, name] = entry.args.as_slice() else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `affinity` — `{keyword}` requires exactly one name argument, got {}",
                        entry.args.len().saturating_sub(1)
                    ))
                    .with_span(entry_span(entry)));
                };
                let Some(name) = name.as_str() else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `affinity`: the `{keyword}` name must be a string without variables"
                    ))
                    .with_span(entry_span(entry)));
                };
                // The stages that set other variables run later.
                if affinity == AffinityKeyword::Hash && !is_variable_name(name) {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `affinity`: `{name}` is not a built-in variable, such as `request.cookie.<name>`"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }

        Ok(())
    }

    fn validate_variant_entry(
        entry: &ferric_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<&str, ConfigurationValidationError> {
        let [name_arg, weight_arg] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `variant` — must have exactly two arguments (name and weight), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        let Some(name) = name_arg.as_str() else {
            return Err(ConfigurationValidationError::from(
                "Invalid `variant` — the variant name must be a string",
            )
            .with_span(entry_span(entry)));
        };

        let Some(weight) = weight_arg.as_number() else {
            return Err(ConfigurationValidationError::from(
                "Invalid `variant` — the weight must be a positive whole number",
            )
            .with_span(entry_span(entry)));
        };

        if weight < 1 {
            return Err(ConfigurationValidationError::from(
                "Invalid `variant` — the weight must be at least 1",
            )
            .with_span(entry_span(entry)));
        }

        if u32::try_from(weight).is_err() {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `variant`: the weight can be at most {}",
                u32::MAX
            ))
            .with_span(entry_span(entry)));
        }

        Ok(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::{
        ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
        ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn string_entry(args: &[&str]) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: args
                .iter()
                .map(|arg| ServerConfigurationValue::String((*arg).to_string(), None))
                .collect(),
            children: None,
            span: None,
        }
    }

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_string(), vec![entry]))
                    .collect(),
            ),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn validate_cookie_directive(
        name: &str,
        directive: ServerConfigurationDirectiveEntry,
    ) -> Result<(), String> {
        let mut entry = string_entry(&[]);
        entry.children = Some(block(vec![(name, directive)]));
        CanaryValidator::validate_cookie_entry(&entry).map_err(|error| error.to_string())
    }

    fn validate_cookie(name: &str, value: &str) -> Result<(), String> {
        validate_cookie_directive(name, string_entry(&[value]))
    }

    // Requirement: a name that would have no effect is refused. Neither the name
    // of a canary nor the one of its affinity can have variables.
    #[test]
    fn names_cannot_have_variables() {
        let variable = ServerConfigurationInterpolatedStringPart::Variable("env.X".to_owned());
        let variable = ServerConfigurationValue::InterpolatedString(vec![variable], None);
        for keyword in ["cookie", "header", "hash"] {
            let mut entry = string_entry(&[keyword, "request.host"]);
            assert!(CanaryValidator::validate_affinity_entry(&entry).is_ok());
            entry.args[1] = variable.clone();
            let error = CanaryValidator::validate_affinity_entry(&entry).unwrap_err();
            let expected = format!("the `{keyword}` name must be a string without variables");
            assert!(error.to_string().contains(&expected), "{error}");
        }

        let mut entry = string_entry(&["x"]);
        entry.args[0] = variable;
        let error = CanaryValidator::validate_canary_entry(&entry).unwrap_err();
        let expected = "the canary name must be a string without variables";
        assert!(error.to_string().contains(expected), "{error}");
    }

    #[test]
    fn path_domain_and_samesite_take_one_string() {
        for (name, value) in [
            ("path", "/app"),
            ("domain", "example.com"),
            ("samesite", "lax"),
        ] {
            assert_eq!(validate_cookie(name, value), Ok(()), "{name}");
            for (args, count) in [(&[][..], 0), (&[value, value], 2)] {
                assert_eq!(
                    validate_cookie_directive(name, string_entry(args)),
                    Err(format!(
                        "Invalid `{name}` — requires exactly one argument, got {count}"
                    ))
                );
            }
            let mut number = string_entry(&[]);
            number.args = vec![ServerConfigurationValue::Number(1, None)];
            assert_eq!(
                validate_cookie_directive(name, number),
                Err(format!("Invalid `{name}` — the value must be a string"))
            );
        }
    }

    // Requirement: a cookie that browsers refuse, or that gets attributes nobody
    // configured, is a configuration error (RFC 6265 section 4.1.1).
    #[test]
    fn a_cookie_that_cannot_be_set_as_configured_is_refused() {
        for (name, value) in [
            ("path", "/; Domain=example.com"),
            ("path", "/a\nb"),
            ("domain", "example.com; Secure"),
            ("domain", "example.com\0"),
        ] {
            let error = validate_cookie(name, value).unwrap_err();
            assert!(error.contains(&format!("Invalid `{name}`")), "{error}");
        }

        let canary = |name: &str, set_cookie: bool, attributes: &[(&str, &[&str])]| {
            let mut cookie = string_entry(&[]);
            cookie.children = Some(block(
                attributes
                    .iter()
                    .map(|(name, args)| (*name, string_entry(args)))
                    .collect(),
            ));
            let mut variant = string_entry(&["stable"]);
            variant.args.push(ServerConfigurationValue::Number(1, None));
            let mut directives = vec![
                ("affinity", string_entry(&["cookie", name])),
                ("variant", variant),
                ("cookie", cookie),
            ];
            if set_cookie {
                directives.push(("set_cookie", string_entry(&[])));
            }
            CanaryValidator::validate_canary_block(&block(directives))
                .map_err(|error| error.to_string())
        };
        let none: (&str, &[&str]) = ("samesite", &["none"]);

        let error = canary("ab; Secure", true, &[]).unwrap_err();
        assert!(error.contains("Invalid `affinity`"), "{error}");
        // Ferric only reads this cookie, and the application can have any name.
        assert_eq!(canary("ab 1", false, &[]), Ok(()));
        assert_eq!(canary("__Host-ab", false, &[]), Ok(()));
        assert_eq!(canary("ab[1]", true, &[]), Ok(()));

        let secure: (&str, &[&str]) = ("secure", &[]);
        let error = canary("__Host-ab", true, &[]).unwrap_err();
        assert!(error.contains("requires `secure`"), "{error}");
        let error = canary("__Host-ab", true, &[secure, ("path", &["/a"])]).unwrap_err();
        assert!(error.contains("requires the path `/`"), "{error}");
        // An empty domain is the current host, as if there was none.
        let current_host = [secure, ("domain", &[""])];
        assert_eq!(canary("__Host-ab", true, &current_host), Ok(()));

        let error = canary("ab", true, &[none]).unwrap_err();
        assert!(error.contains("requires `secure`"), "{error}");
        assert_eq!(canary("ab", true, &[none, secure]), Ok(()));
    }

    #[test]
    fn samesite_accepts_each_policy_in_any_case() {
        for policy in ["strict", "lax", "none", "Strict", "LAX", "None"] {
            assert_eq!(validate_cookie("samesite", policy), Ok(()), "{policy}");
        }
        assert_eq!(
            validate_cookie("samesite", "loose"),
            Err("Invalid `samesite` — must be one of strict, lax, or none".to_string())
        );
    }

    #[test]
    fn unknown_names_list_the_recognized_ones() {
        assert_eq!(
            validate_cookie("expires", "1h"),
            Err("Invalid `cookie` — unknown sub-directive `expires` inside cookie block (recognized: ttl, path, domain, secure, httponly, samesite)".to_string())
        );
        assert_eq!(
            CanaryValidator::validate_canary_block(&block(vec![("sticky", string_entry(&[]))]))
                .map_err(|error| error.to_string()),
            Err("Invalid `canary` — unknown sub-directive `sticky` inside canary block (recognized: affinity, variant, set_cookie, cookie)".to_string())
        );
        assert_eq!(
            CanaryValidator::validate_affinity_entry(&string_entry(&["session"]))
                .map_err(|error| error.to_string()),
            Err("Invalid `affinity` — unknown keyword `session` (recognized: ip, cookie, header, hash)".to_string())
        );
    }

    #[test]
    fn affinity_without_a_keyword_lists_the_recognized_ones() {
        assert_eq!(
            CanaryValidator::validate_affinity_entry(&string_entry(&[]))
                .map_err(|error| error.to_string()),
            Err("Invalid `affinity` — must have a keyword argument (recognized: ip, cookie, header, hash)".to_string())
        );
    }

    // Requirement: `hash` can only name a variable that has a value before the stages of
    // `set_var` and `map` run.
    #[test]
    fn hash_affinity_needs_a_built_in_variable() {
        for name in ["tenant", "canary.key", "request.cookie.", "request.hots"] {
            let error = CanaryValidator::validate_affinity_entry(&string_entry(&["hash", name]))
                .unwrap_err();
            assert!(error.to_string().contains(name), "{error}");
        }
    }

    // Requirement: a switch is on or off, and every other value is an error.
    #[test]
    fn switches_take_only_a_boolean() {
        let canary = |directives: Vec<(&str, ServerConfigurationDirectiveEntry)>| {
            let mut variant = string_entry(&["stable"]);
            variant.args.push(ServerConfigurationValue::Number(1, None));
            let mut all = vec![
                ("affinity", string_entry(&["cookie", "ab"])),
                ("variant", variant),
            ];
            all.extend(directives);
            CanaryValidator::validate_canary_block(&block(all)).map_err(|error| error.to_string())
        };
        let flag = |value| {
            let mut entry = string_entry(&[]);
            entry.args.push(value);
            entry
        };
        let text = ServerConfigurationValue::String("false".to_string(), None);
        for value in [text, ServerConfigurationValue::Number(0, None)] {
            assert!(canary(vec![("set_cookie", flag(value.clone()))]).is_err());
            for name in ["secure", "httponly"] {
                assert!(validate_cookie_directive(name, flag(value.clone())).is_err());
            }
        }
        for value in [true, false] {
            let value = ServerConfigurationValue::Boolean(value, None);
            assert_eq!(canary(vec![("set_cookie", flag(value.clone()))]), Ok(()));
            for name in ["secure", "httponly"] {
                assert_eq!(validate_cookie_directive(name, flag(value.clone())), Ok(()));
            }
        }

        let mut cookie = string_entry(&["ab"]);
        assert!(canary(vec![("cookie", string_entry(&[]))]).is_err());
        cookie.children = Some(block(vec![]));
        let error = canary(vec![("cookie", cookie)]).unwrap_err();
        assert!(error.contains("takes only a block"), "{error}");
    }

    #[test]
    fn weights_that_do_not_fit_are_refused() {
        for (weight, is_valid) in [
            (0, false),
            (1, true),
            (4_294_967_295, true),
            (4_294_967_296, false),
        ] {
            let mut entry = string_entry(&["stable"]);
            entry
                .args
                .push(ServerConfigurationValue::Number(weight, None));
            let result = CanaryValidator::validate_variant_entry(&entry);
            assert_eq!(result.is_ok(), is_valid, "{weight}");
        }
    }

    #[test]
    fn affinity_accepts_each_keyword() {
        for args in [
            &["ip"][..],
            &["cookie", "ab_variant"],
            &["header", "x-experiment"],
            &["hash", "request.host"],
        ] {
            assert_eq!(
                CanaryValidator::validate_affinity_entry(&string_entry(args))
                    .map_err(|error| error.to_string()),
                Ok(()),
                "{args:?}"
            );
        }
    }
}
