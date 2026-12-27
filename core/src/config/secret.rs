//! Reading secrets, such as bearer tokens, from directives.

use std::collections::HashMap;

use crate::config::{
    ServerConfigurationDirectiveEntry, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationValue, Variables,
};

/// Why a directive does not hold a usable secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// The directive has no value, or an empty or blank one.
    Blank,
    /// The value is not a string.
    NotString,
    /// A variable in the value has no value, such as an unset `env.NAME`.
    Unresolved { variable: String },
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blank => f.write_str("the value must not be empty"),
            Self::NotString => f.write_str("the value must be a string"),
            Self::Unresolved { variable } => {
                write!(f, "`{{{{{variable}}}}}` has no value")
            }
        }
    }
}

impl std::error::Error for SecretError {}

impl ServerConfigurationDirectiveEntry {
    /// Reads the first argument as a secret, with `{{env.NAME}}` resolved.
    ///
    /// Unlike [`ServerConfigurationValue::as_string_with_interpolations`],
    /// this never returns the text `{{env.NAME}}` for an unset variable, since
    /// anyone could guess that as the secret.
    ///
    /// # Errors
    ///
    /// Returns an error when the value is missing, blank, not a string, or
    /// holds a variable without a value.
    pub fn get_secret(&self) -> Result<String, SecretError> {
        self.get_secret_with(&HashMap::new())
    }

    fn get_secret_with(&self, variables: &impl Variables) -> Result<String, SecretError> {
        let secret = match self.args.first() {
            None => return Err(SecretError::Blank),
            Some(ServerConfigurationValue::String(secret, _)) => secret.clone(),
            Some(ServerConfigurationValue::InterpolatedString(parts, _)) => parts
                .iter()
                .map(|part| match part {
                    ServerConfigurationInterpolatedStringPart::String(text) => Ok(text.clone()),
                    ServerConfigurationInterpolatedStringPart::Variable(name) => name
                        .strip_prefix("env.")
                        .map_or_else(
                            || variables.resolve(name),
                            |env_name| variables.resolve_env(env_name),
                        )
                        .ok_or_else(|| SecretError::Unresolved {
                            variable: name.clone(),
                        }),
                })
                .collect::<Result<String, _>>()?,
            Some(
                ServerConfigurationValue::Number(..)
                | ServerConfigurationValue::Float(..)
                | ServerConfigurationValue::Boolean(..),
            ) => return Err(SecretError::NotString),
        };
        if secret.trim().is_empty() {
            return Err(SecretError::Blank);
        }
        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Environment;

    impl Variables for Environment {
        fn resolve(&self, _name: &str) -> Option<String> {
            None
        }

        fn resolve_env(&self, name: &str) -> Option<String> {
            match name {
                "TOKEN" => Some("s3cret".to_string()),
                "EMPTY" => Some(String::new()),
                _ => None,
            }
        }
    }

    fn secret(args: Vec<ServerConfigurationValue>) -> Result<String, SecretError> {
        ServerConfigurationDirectiveEntry {
            args,
            children: None,
            span: None,
        }
        .get_secret_with(&Environment)
    }

    fn text(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn variable(name: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                name.to_string(),
            )],
            None,
        )
    }

    #[test]
    fn a_secret_is_resolved_or_refused() {
        assert_eq!(secret(vec![text("abc")]), Ok("abc".to_string()));
        assert_eq!(
            secret(vec![variable("env.TOKEN")]),
            Ok("s3cret".to_string())
        );

        assert_eq!(secret(vec![]), Err(SecretError::Blank));
        assert_eq!(secret(vec![text(" \t")]), Err(SecretError::Blank));
        assert_eq!(secret(vec![variable("env.EMPTY")]), Err(SecretError::Blank));
        assert_eq!(
            secret(vec![ServerConfigurationValue::Boolean(true, None)]),
            Err(SecretError::NotString)
        );
        for name in ["env.UNSET", "TOKEN"] {
            let error = secret(vec![variable(name)]).unwrap_err();
            assert_eq!(error.to_string(), format!("`{{{{{name}}}}}` has no value"));
        }
    }
}
