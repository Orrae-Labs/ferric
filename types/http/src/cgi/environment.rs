//! The `environment` of a CGI-like directive.

use std::collections::BTreeMap;

use ferric_core::config::validator::{ConfigurationValidationError, entry_span};
use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

use crate::HttpContext;

/// The directive for a variable of the program.
const ENVIRONMENT: &str = "environment";

/// The configured variables of a CGI-like program, with names in uppercase. Of several for one
/// name, the last one counts.
#[must_use]
pub fn environment(
    block: Option<&ServerConfigurationBlock>,
    ctx: &HttpContext,
) -> BTreeMap<String, String> {
    entries(block)
        .filter_map(|entry| match entry.args.as_slice() {
            [name, value] => Some((
                name.as_str()?.to_uppercase(),
                value.as_string_with_interpolations(ctx)?,
            )),
            _ => None,
        })
        .collect()
}

/// Checks each `environment` in the block of a CGI-like directive.
///
/// # Errors
///
/// Returns an error for a name that no program can read or that only Ferric can set, and for
/// anything but two strings.
pub fn validate_environment(
    block: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for entry in entries(Some(block)) {
        check_entry(entry).map_err(|problem| {
            ConfigurationValidationError::from(format!("Invalid `environment`: {problem}"))
                .with_span(entry_span(entry))
        })?;
    }
    Ok(())
}

fn entries(
    block: Option<&ServerConfigurationBlock>,
) -> impl Iterator<Item = &ServerConfigurationDirectiveEntry> {
    block
        .and_then(|block| block.directives.get(ENVIRONMENT))
        .into_iter()
        .flatten()
}

/// # Errors
///
/// Says what is wrong with the entry.
fn check_entry(entry: &ServerConfigurationDirectiveEntry) -> Result<(), String> {
    let name = match entry.args.as_slice() {
        [
            ServerConfigurationValue::InterpolatedString(..),
            ServerConfigurationValue::String(..) | ServerConfigurationValue::InterpolatedString(..),
        ] => return Err("the name cannot have variables".to_owned()),
        [
            ServerConfigurationValue::String(name, _),
            ServerConfigurationValue::String(..) | ServerConfigurationValue::InterpolatedString(..),
        ] => name,
        _ => return Err("expected a name and a value, both strings".to_owned()),
    };
    if name.is_empty() || name.contains(['=', '\0']) {
        return Err(format!("{name:?} is not a name that a variable can have"));
    }
    protection(&name.to_uppercase()).map_or(Ok(()), |reason| {
        Err(format!("`{name}` cannot be changed, because {reason}"))
    })
}

/// Why only Ferric sets a variable, if that is so. `name` is in uppercase.
fn protection(name: &str) -> Option<&'static str> {
    match name {
        "CONTENT_LENGTH" => {
            Some("a program would take a part of the body for the whole or wait for more")
        }
        // Programs look for the first one to tell that `HTTP_PROXY` is the header of a client.
        "GATEWAY_INTERFACE" => Some("programs tell from it that they run for a web server"),
        "HTTP_PROXY" => Some(
            "it stands for a request header, so that programs ignore it or let clients choose their proxy (https://httpoxy.org/)",
        ),
        "REMOTE_ADDR" | "REMOTE_HOST" | "REMOTE_PORT" => Some(
            "programs trust it for the address of the client; use `client_ip_from_header` behind a proxy",
        ),
        "SCGI" => Some("it names the protocol"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationInterpolatedStringPart;

    use super::*;

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_owned(), None)
    }

    fn variable(name: &str) -> ServerConfigurationValue {
        let part = ServerConfigurationInterpolatedStringPart::Variable(name.to_owned());
        ServerConfigurationValue::InterpolatedString(vec![part], None)
    }

    fn block(entries: Vec<Vec<ServerConfigurationValue>>) -> ServerConfigurationBlock {
        let entries = entries
            .into_iter()
            .map(|args| ServerConfigurationDirectiveEntry {
                args,
                children: None,
                span: None,
            })
            .collect();
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((ENVIRONMENT.to_owned(), entries)).collect()),
            ..Default::default()
        }
    }

    // Requirement: names that differ only in their case are one variable, and the last value of
    // it counts.
    #[test]
    fn the_last_value_of_a_name_counts() {
        let block = block(vec![
            vec![string("app_env"), string("test")],
            vec![string("OTHER"), string("x")],
            vec![string("APP_env"), string("production")],
        ]);
        validate_environment(&block).unwrap();
        let variables = environment(Some(&block), &HttpContext::default());
        let expected = [("APP_ENV", "production"), ("OTHER", "x")]
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(variables, BTreeMap::from(expected));
    }

    // Requirement: a variable that the program would not get as configured is refused, and what
    // programs rely on for their security cannot be changed.
    #[test]
    fn unusable_and_protected_variables_are_refused() {
        for (args, is_valid) in [
            (vec![string("A"), string("b")], true),
            (vec![string("A"), variable("env.B")], true),
            (vec![string("QUERY_STRING"), string("q=1")], true),
            (vec![string("REMOTE_USER"), string("alice")], true),
            (vec![variable("env.A"), string("b")], false),
            (vec![string("A")], false),
            (vec![string("A"), string("b"), string("c")], false),
            (
                vec![string("A"), ServerConfigurationValue::Number(1, None)],
                false,
            ),
            (vec![string(""), string("b")], false),
            (vec![string("A=B"), string("b")], false),
            (vec![string("A\0"), string("b")], false),
            (vec![string("CONTENT_LENGTH"), string("1")], false),
            (vec![string("GATEWAY_INTERFACE"), string("x")], false),
            (vec![string("http_proxy"), string("x")], false),
            (vec![string("REMOTE_ADDR"), string("x")], false),
            (vec![string("REMOTE_HOST"), string("x")], false),
            (vec![string("REMOTE_PORT"), string("1")], false),
            (vec![string("SCGI"), string("x")], false),
        ] {
            let case = format!("{args:?}");
            let result = validate_environment(&block(vec![args]));
            assert_eq!(result.is_ok(), is_valid, "{case}: {result:?}");
        }
    }
}
