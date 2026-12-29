//! Safe use of request and log data in log file paths.

use std::collections::HashMap;

use ferric_core::config::{ServerConfigurationValue, Variables};

/// Longest value put into a path, in bytes.
const MAX_VALUE_LEN: usize = 128;

/// Longest file or directory name in a path, in bytes. File systems limit one to
/// 255 bytes, and a name over the limit would lose the log line. The rest is for
/// the suffix of a rotated file.
const MAX_COMPONENT_LEN: usize = 240;

/// Event fields for a log file path. Clients choose many of the values, so
/// each one is turned into text that stays inside one path component.
/// `env.NAME` comes from the operator and is used as it is.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PathVariables(pub(crate) HashMap<String, String>);

impl PathVariables {
    /// Resolves a configured log file path.
    pub(crate) fn resolve_path(&self, path: &ServerConfigurationValue) -> Option<String> {
        path.as_string_with_interpolations(self)
            .map(|path| limit_components(&path))
    }
}

impl Variables for PathVariables {
    fn resolve(&self, name: &str) -> Option<String> {
        self.0.get(name).map(|value| path_component(value))
    }
}

/// Cuts each name in `path` to [`MAX_COMPONENT_LEN`]. Several values next to each
/// other can be longer than that, although each one is limited.
fn limit_components(path: &str) -> String {
    path.split_inclusive(std::path::is_separator)
        .flat_map(|part| {
            let name = part.trim_end_matches(std::path::is_separator);
            let (_, separator) = part.split_at(name.len());
            [
                &name[..name.floor_char_boundary(MAX_COMPONENT_LEN)],
                separator,
            ]
        })
        .collect()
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
    use ferric_core::config::ServerConfigurationInterpolatedStringPart as Part;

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
            let path = ServerConfigurationValue::InterpolatedString(
                vec![
                    Part::String("/logs/".to_string()),
                    variable(),
                    variable(),
                    Part::String("/access.log".to_string()),
                ],
                None,
            );
            variables.resolve_path(&path).unwrap()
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

    // Requirement: values that a client chose cannot make a name too long for the
    // file system, which would lose the log line.
    #[test]
    fn several_long_values_fit_in_one_file_name() {
        let variables = PathVariables(HashMap::from([
            ("host".to_string(), "h".repeat(300)),
            ("path".to_string(), "\u{e9}".repeat(300)),
        ]));
        let path = ServerConfigurationValue::InterpolatedString(
            vec![
                Part::String("/logs/".to_string()),
                Part::Variable("host".to_string()),
                Part::String("-".to_string()),
                Part::Variable("path".to_string()),
                Part::String(".log".to_string()),
            ],
            None,
        );
        let path = variables.resolve_path(&path).unwrap();
        let name = path.strip_prefix("/logs/").unwrap();
        // The name is cut in front of the two-byte character that crosses 240.
        assert_eq!(name.len(), MAX_COMPONENT_LEN - 1);
        assert!(name.starts_with("hhh") && name.ends_with('\u{e9}'));

        for short in ["/logs/access.log", "logs//a/access.log", "", "/"] {
            assert_eq!(limit_components(short), short);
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
