//! Safe use of request and log data in log file paths.

use std::collections::HashMap;

use ferron_core::config::Variables;

/// Longest value put into a path, in bytes. File systems limit a file name to
/// 255 bytes, and a name over the limit would lose the log line.
const MAX_VALUE_LEN: usize = 128;

/// Event fields for a log file path. Clients choose many of the values, so
/// each one is turned into text that stays inside one path component.
/// `env.NAME` comes from the operator and is used as it is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PathVariables(pub(crate) HashMap<String, String>);

impl Variables for PathVariables {
    fn resolve(&self, name: &str) -> Option<String> {
        self.0.get(name).map(|value| path_component(value))
    }
}

const fn is_unsafe_in_file_name(c: char) -> bool {
    matches!(c, '/' | '\\')
        || c.is_control()
        || (cfg!(windows) && matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
}

/// Replaces separators and control characters with `_`. Dots at either end
/// are replaced too, so that no value, nor two values next to each other, can
/// form `..`.
fn path_component(value: &str) -> String {
    let value = value
        .char_indices()
        .take_while(|&(index, c)| index + c.len_utf8() <= MAX_VALUE_LEN)
        .map(|(_, c)| if is_unsafe_in_file_name(c) { '_' } else { c })
        .collect::<String>();
    let trimmed = value.trim_matches('.');
    if trimmed.is_empty() {
        return "_".to_string();
    }
    let start = value.len() - value.trim_start_matches('.').len();
    let end = value.len() - value.trim_end_matches('.').len();
    format!("{}{trimmed}{}", "_".repeat(start), "_".repeat(end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::{
        ServerConfigurationInterpolatedStringPart as Part, ServerConfigurationValue,
    };

    #[test]
    fn a_value_stays_inside_one_path_component() {
        for (value, expected) in [
            ("example.com", "example.com"),
            ("..", "_"),
            ("../../etc/cron.d/x", "___.._etc_cron.d_x"),
            ("..\\..\\x", "___.._x"),
            ("a\0b\nc", "a_b_c"),
            ("example.com.", "example.com_"),
            ("", "_"),
        ] {
            assert_eq!(path_component(value), expected, "{value:?}");
        }
        assert_eq!(path_component(&"a".repeat(5000)).len(), MAX_VALUE_LEN);
        assert_eq!(path_component(&"\u{e9}".repeat(5000)).len(), MAX_VALUE_LEN);
    }

    #[test]
    fn a_path_stays_inside_the_configured_directory() {
        let path = |value: &str| {
            let variables = PathVariables(HashMap::from([(
                "accesslog.header_host".to_string(),
                value.to_string(),
            )]));
            let variable = || Part::Variable("accesslog.header_host".to_string());
            ServerConfigurationValue::InterpolatedString(
                vec![
                    Part::String("/logs/".to_string()),
                    variable(),
                    variable(),
                    Part::String("/access.log".to_string()),
                ],
                None,
            )
            .as_string_with_interpolations(&variables)
            .unwrap()
        };
        for value in ["../../x", ".", "..", "/", "/etc", ""] {
            let path = path(value);
            let components: Vec<_> = std::path::Path::new(&path).components().collect();
            assert_eq!(components.len(), 4, "{path}");
            assert!(
                !components.contains(&std::path::Component::ParentDir),
                "{path}"
            );
        }
    }

    #[test]
    fn environment_values_keep_their_separators() {
        let variables = PathVariables(HashMap::new());
        assert_eq!(
            variables.resolve_env("CARGO_MANIFEST_DIR"),
            std::env::var("CARGO_MANIFEST_DIR").ok()
        );
    }
}
