//! `tls` settings that Ferric would ignore, although they state a protection.

use std::collections::HashMap;

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use ferric_tls::config::TlsClientAuthConfig;

use super::client_auth_conflicts::located_block;
use super::is_tls_disabled;
use crate::config::BlockDirective;

/// A setting that protects something and of which only one counts.
#[derive(Clone, Copy)]
enum SingleSetting {
    Provider,
    Cert,
    Key,
    ClientAuth,
    ClientAuthRequired,
    ClientAuthCa,
    ClientAuthCrl,
    Ocsp,
    TicketKeys,
    NoVerification,
    OnDemand,
    OnDemandAsk,
    OnDemandAskAuth,
    OnDemandAskNoVerification,
    TicketFile,
    AutoRotate,
    RotationInterval,
    MaxKeys,
}

impl SingleSetting {
    const IN_TLS: [Self; 14] = [
        Self::Provider,
        Self::Cert,
        Self::Key,
        Self::ClientAuth,
        Self::ClientAuthRequired,
        Self::ClientAuthCa,
        Self::ClientAuthCrl,
        Self::Ocsp,
        Self::TicketKeys,
        Self::NoVerification,
        Self::OnDemand,
        Self::OnDemandAsk,
        Self::OnDemandAskAuth,
        Self::OnDemandAskNoVerification,
    ];

    const IN_TICKET_KEYS: [Self; 4] = [
        Self::TicketFile,
        Self::AutoRotate,
        Self::RotationInterval,
        Self::MaxKeys,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Cert => "cert",
            Self::Key => "key",
            Self::ClientAuth => "client_auth",
            Self::ClientAuthRequired => "client_auth_required",
            Self::ClientAuthCa => "client_auth_ca",
            Self::ClientAuthCrl => "client_auth_crl",
            Self::Ocsp => "ocsp",
            Self::TicketKeys => "ticket_keys",
            Self::NoVerification => "no_verification",
            Self::OnDemand => "on_demand",
            Self::OnDemandAsk => "on_demand_ask",
            Self::OnDemandAskAuth => "on_demand_ask_auth",
            Self::OnDemandAskNoVerification => "on_demand_ask_no_verification",
            Self::TicketFile => "file",
            Self::AutoRotate => "auto_rotate",
            Self::RotationInterval => "rotation_interval",
            Self::MaxKeys => "max_keys",
        }
    }

    const fn needs_client_auth(self) -> bool {
        match self {
            Self::ClientAuthRequired | Self::ClientAuthCa | Self::ClientAuthCrl => true,
            Self::Provider
            | Self::Cert
            | Self::Key
            | Self::ClientAuth
            | Self::Ocsp
            | Self::TicketKeys
            | Self::NoVerification
            | Self::OnDemand
            | Self::OnDemandAsk
            | Self::OnDemandAskAuth
            | Self::OnDemandAskNoVerification
            | Self::TicketFile
            | Self::AutoRotate
            | Self::RotationInterval
            | Self::MaxKeys => false,
        }
    }

    /// Whether the block of `entry` states something that its argument does not.
    fn has_settings(self, entry: &ServerConfigurationDirectiveEntry) -> bool {
        match self {
            Self::Ocsp => entry.children.is_some() && !only_says_enabled(entry),
            Self::Provider
            | Self::Cert
            | Self::Key
            | Self::ClientAuth
            | Self::ClientAuthRequired
            | Self::ClientAuthCa
            | Self::ClientAuthCrl
            | Self::TicketKeys
            | Self::NoVerification
            | Self::OnDemand
            | Self::OnDemandAsk
            | Self::OnDemandAskAuth
            | Self::OnDemandAskNoVerification
            | Self::TicketFile
            | Self::AutoRotate
            | Self::RotationInterval
            | Self::MaxKeys => entry.children.is_some(),
        }
    }

    const fn advice(self) -> &'static str {
        match self {
            Self::ClientAuthCa => {
                "Put all CA certificates that you trust in one file, and name only this file"
            }
            Self::ClientAuthCrl => {
                "Put the certificate revocation lists of all your CAs in one file, and name only \
                 this file"
            }
            Self::Provider
            | Self::Cert
            | Self::Key
            | Self::ClientAuth
            | Self::ClientAuthRequired
            | Self::Ocsp
            | Self::TicketKeys
            | Self::NoVerification
            | Self::OnDemand
            | Self::OnDemandAsk
            | Self::OnDemandAskAuth
            | Self::OnDemandAskNoVerification
            | Self::TicketFile
            | Self::AutoRotate
            | Self::RotationInterval
            | Self::MaxKeys => "Keep only one of them",
        }
    }
}

/// Refuses `tls` directives that are ignored or that state client authentication
/// without turning it on, in `block` and the blocks nested in it. Also refuses
/// settings in them that a later one of the same name hides.
///
/// # Errors
///
/// Returns an error that names the directive and where it is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_tls_is_used(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    let mut nested = Vec::new();
    find_nested_tls(block, &mut nested);
    if let Some((_, first)) = nested.first() {
        let places: Vec<_> = nested
            .iter()
            .map(|(directive, tls)| located_block(directive.name(), tls.span.as_ref()))
            .collect();
        return Err(ConfigurationValidationError::from(format!(
            "`tls` has no effect in a `location`, `if`, `if_not` or `handle_error` block, but is \
             in {}. The client connects with TLS before Ferric knows the path and the rest of the \
             request, so these settings, such as `client_auth`, can only apply to a whole host. \
             Give the content that needs them a host block of its own, such as \
             `admin.example.com {{ tls {{ ... }} }}`, or move the directive to the host block",
            places.join(", ")
        ))
        .with_span(entry_span(first)));
    }
    block
        .directives
        .get("tls")
        .into_iter()
        .flatten()
        .try_for_each(|tls| {
            check_client_auth_is_on(tls)?;
            check_single_values(tls)?;
            check_client_auth_values(tls)
        })
}

/// Collects the `tls` directives in nested blocks, with the innermost block.
fn find_nested_tls<'a>(
    block: &'a ServerConfigurationBlock,
    found: &mut Vec<(BlockDirective, &'a ServerConfigurationDirectiveEntry)>,
) {
    for directive in BlockDirective::ALL {
        let entries = block.directives.get(directive.name()).into_iter().flatten();
        for children in entries.filter_map(|entry| entry.children.as_ref()) {
            let tls = children.directives.get("tls").into_iter().flatten();
            found.extend(tls.map(|entry| (directive, entry)));
            find_nested_tls(children, found);
        }
    }
}

/// Refuses a `tls` directive with settings for client certificates that asks for
/// none. `client_auth false` states this, so it is accepted.
fn check_client_auth_is_on(
    tls: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let Some(children) = &tls.children else {
        return Ok(());
    };
    let entries = |setting: SingleSetting| {
        children
            .directives
            .get(setting.name())
            .into_iter()
            .flatten()
    };
    let turns_on = |setting: SingleSetting| entries(setting).find(|entry| entry.get_flag());
    let refuse = |entry: &ServerConfigurationDirectiveEntry, message: String| {
        Err(ConfigurationValidationError::from(message).with_span(entry_span(entry)))
    };

    if let Some(client_auth) = turns_on(SingleSetting::ClientAuth)
        && is_tls_disabled(tls)
    {
        return refuse(
            client_auth,
            "`client_auth` has no effect in `tls false`, which turns TLS off, so the content would \
             need no client certificate. Remove `false` to protect it, or remove `client_auth`"
                .to_owned(),
        );
    }
    if children
        .directives
        .contains_key(SingleSetting::ClientAuth.name())
    {
        return Ok(());
    }
    let ignored = [SingleSetting::ClientAuthCa, SingleSetting::ClientAuthCrl]
        .into_iter()
        .find_map(|setting| Some((setting, entries(setting).next()?)))
        .or_else(|| {
            let entry = turns_on(SingleSetting::ClientAuthRequired)?;
            Some((SingleSetting::ClientAuthRequired, entry))
        });
    ignored.map_or(Ok(()), |(setting, entry)| {
        let name = setting.name();
        refuse(
            entry,
            format!(
                "`{name}` has no effect without `client_auth`, so clients would need no \
                 certificate. Add `client_auth` to ask for one, or `client_auth false` to turn it \
                 off and keep the other settings"
            ),
        )
    })
}

/// Refuses settings of which only one counts, if another one differs.
fn check_single_values(
    tls: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let Some(children) = tls.children.as_ref().filter(|_| !is_tls_disabled(tls)) else {
        return Ok(());
    };
    let asks_for_certificate = children.get_flag(SingleSetting::ClientAuth.name());
    SingleSetting::IN_TLS
        .into_iter()
        .filter(|setting| asks_for_certificate || !setting.needs_client_auth())
        .try_for_each(|setting| check_single_value(children, setting))?;

    let ticket_keys = children
        .directives
        .get(SingleSetting::TicketKeys.name())
        .into_iter()
        .flatten();
    for block in ticket_keys.filter_map(|entry| entry.children.as_ref()) {
        SingleSetting::IN_TICKET_KEYS
            .into_iter()
            .try_for_each(|setting| check_single_value(block, setting))?;
    }
    Ok(())
}

fn check_single_value(
    block: &ServerConfigurationBlock,
    setting: SingleSetting,
) -> Result<(), ConfigurationValidationError> {
    let name = setting.name();
    let Some(entries) = block.directives.get(name) else {
        return Ok(());
    };
    let Some(first) = entries.first() else {
        return Ok(());
    };
    let is_same = |other: &ServerConfigurationDirectiveEntry| {
        !has_different_arguments(other)
            && (is_same_entry(first, other)
                || (is_same_argument(first, other)
                    && ![first, other]
                        .into_iter()
                        .any(|entry| setting.has_settings(entry))))
    };
    let Some(hidden) = entries.iter().find(|entry| !is_same(entry)) else {
        return Ok(());
    };
    let advice = setting.advice();
    // Without the values, as some are secret.
    Err(ConfigurationValidationError::from(format!(
        "`{name}` has several different values in one block, {} and {}, but only one of them \
         counts. {advice}",
        located_block(name, first.span.as_ref()),
        located_block(name, hidden.span.as_ref()),
    ))
    .with_span(entry_span(hidden)))
}

/// Refuses `client_auth*` settings that cannot be used, so that no default
/// replaces them.
fn check_client_auth_values(
    tls: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    tls.children
        .as_ref()
        .filter(|_| !is_tls_disabled(tls))
        .map_or(Ok(()), |children| {
            TlsClientAuthConfig::from_config(children).map(|_| ())
        })
}

/// Whether the values of a directive differ, as only one of them is used.
fn has_different_arguments(entry: &ServerConfigurationDirectiveEntry) -> bool {
    let mut arguments = entry.args.iter().map(argument_text);
    let first = arguments.next();
    arguments.any(|argument| Some(argument) != first)
}

/// Whether the block of an `ocsp` directive only repeats that it is on.
fn only_says_enabled(ocsp: &ServerConfigurationDirectiveEntry) -> bool {
    ocsp.children.as_ref().is_some_and(|block| {
        block.directives.iter().all(|(name, entries)| {
            name == "enabled"
                && entries
                    .iter()
                    .all(ServerConfigurationDirectiveEntry::get_flag)
        })
    })
}

/// Whether two directives of one name state the same, wherever they are.
fn is_same_entry(
    first: &ServerConfigurationDirectiveEntry,
    second: &ServerConfigurationDirectiveEntry,
) -> bool {
    let is_same_block = match (&first.children, &second.children) {
        (Some(first), Some(second)) => is_same_block(first, second),
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    };
    is_same_argument(first, second) && is_same_block
}

fn is_same_argument(
    first: &ServerConfigurationDirectiveEntry,
    second: &ServerConfigurationDirectiveEntry,
) -> bool {
    // Without a value, a directive turns something on.
    let argument = |entry: &ServerConfigurationDirectiveEntry| {
        entry
            .args
            .first()
            .map_or_else(|| true.to_string(), argument_text)
    };
    argument(first) == argument(second)
}

fn is_same_block(first: &ServerConfigurationBlock, second: &ServerConfigurationBlock) -> bool {
    first.directives.len() == second.directives.len()
        && first.directives.iter().all(|(name, entries)| {
            second.directives.get(name).is_some_and(|others| {
                entries.len() == others.len()
                    && entries
                        .iter()
                        .zip(others)
                        .all(|(first, second)| is_same_entry(first, second))
            })
        })
}

fn argument_text(value: &ServerConfigurationValue) -> String {
    match value {
        ServerConfigurationValue::String(..) | ServerConfigurationValue::InterpolatedString(..) => {
            value
                .as_string_with_interpolations(&HashMap::<String, String>::new())
                .unwrap_or_default()
        }
        ServerConfigurationValue::Number(number, _) => number.to_string(),
        ServerConfigurationValue::Float(number, _) => number.to_string(),
        ServerConfigurationValue::Boolean(value, _) => value.to_string(),
    }
}
