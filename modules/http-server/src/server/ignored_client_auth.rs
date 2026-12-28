//! `tls` settings that Ferron would ignore, although they state a protection.

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

use super::client_auth_conflicts::located_block;
use super::is_tls_disabled;
use crate::config::BlockDirective;

/// Refuses `tls` directives that are ignored or that state client authentication
/// without turning it on, in `block` and the blocks nested in it.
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
             in {}. The client connects with TLS before Ferron knows the path and the rest of the \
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
        .try_for_each(check_client_auth_is_on)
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
    let entries = |name: &str| children.directives.get(name).into_iter().flatten();
    let turns_on = |name: &str| entries(name).find(|entry| entry.get_flag());
    let refuse = |entry: &ServerConfigurationDirectiveEntry, message: String| {
        Err(ConfigurationValidationError::from(message).with_span(entry_span(entry)))
    };

    if let Some(client_auth) = turns_on("client_auth")
        && is_tls_disabled(tls)
    {
        return refuse(
            client_auth,
            "`client_auth` has no effect in `tls false`, which turns TLS off, so the content would \
             need no client certificate. Remove `false` to protect it, or remove `client_auth`"
                .to_owned(),
        );
    }
    for name in ["client_auth", "client_auth_required"] {
        // Only the first one counts.
        if let Some(entry) = turns_on(name)
            && !children.get_flag(name)
        {
            return refuse(
                entry,
                format!(
                    "`{name}` has no effect after `{name} false` in the same `tls` block. Keep \
                     only one of them"
                ),
            );
        }
    }
    if children.directives.contains_key("client_auth") {
        return Ok(());
    }
    let ignored = entries("client_auth_ca")
        .next()
        .map(|entry| ("client_auth_ca", entry))
        .or_else(|| {
            let entry = turns_on("client_auth_required")?;
            Some(("client_auth_required", entry))
        });
    ignored.map_or(Ok(()), |(name, entry)| {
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
