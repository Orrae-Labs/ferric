//! `tls` settings that Ferron would ignore, although they state a protection.

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

use super::client_auth_conflicts::located_block;
use crate::config::BlockDirective;

/// Refuses `tls` directives in the blocks nested in `block`, which are ignored.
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
    Ok(())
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
