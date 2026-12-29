//! MIME type detection utilities.

use ferric_core::config::layer::LayeredConfiguration;

/// Get content type for a file path, respecting custom MIME type overrides.
///
/// A `mime_type` mapping whose value cannot be serialized as an HTTP header is
/// skipped, so the lookup falls through to the next mapping and then to the
/// built-in database. The configuration validator rejects such a mapping when
/// Ferric loads the configuration, so skipping it here is a fallback rather
/// than the normal path.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn get_content_type(
    path: &std::path::Path,
    config: &LayeredConfiguration,
) -> Option<String> {
    let extension = path
        .extension()
        .map_or_default(std::ffi::OsStr::to_string_lossy);

    // The last entry for an extension counts.
    let entries = config.get_entries_in_application_order("mime_type", false);
    for entry in entries.into_iter().rev() {
        if let [key_arg, type_arg, ..] = entry.args.as_slice()
            && let (Some(key), Some(mime_type)) = (key_arg.as_str(), type_arg.as_str())
            && (key == extension || key.strip_prefix('.') == Some(&*extension))
        {
            if http::HeaderValue::from_str(mime_type).is_ok() {
                return Some(mime_type.to_string());
            }
            ferric_core::log_warn!(
                "Ignoring `mime_type` mapping for `.{extension}`: the value is not a valid \
                         HTTP header value"
            );
        }
    }

    multi_mime_guess::lookup(&extension).map(std::string::ToString::to_string)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::get_content_type;

    // Requirement: a `mime_type` key names an extension with or without its
    // dot; the last mapping of an extension counts; a mapping that is not a
    // valid header value is skipped; other extensions use the built-in database.
    #[test]
    fn mime_type_keys_match_with_or_without_a_dot() {
        let mapping = |key: &str, mime_type: &str| ServerConfigurationDirectiveEntry {
            args: [key, mime_type]
                .map(|arg| ServerConfigurationValue::String(arg.to_owned(), None))
                .to_vec(),
            children: None,
            span: None,
        };
        let mappings = vec![
            mapping("foo", "application/x-plain"),
            mapping(".bar", "application/x-dotted"),
            mapping("..baz", "application/x-two-dots"),
            mapping("html", "bad\nvalue"),
            mapping("twice", "application/x-first"),
            mapping(".twice", "application/x-second"),
        ];
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("mime_type".to_owned(), mappings)).collect()),
            ..ServerConfigurationBlock::default()
        }));

        for (path, expected) in [
            ("a.foo", Some("application/x-plain")),
            ("a.bar", Some("application/x-dotted")),
            ("a.baz", None),
            ("a.html", Some("text/html")),
            ("a.twice", Some("application/x-second")),
            ("foo", None),
        ] {
            assert_eq!(
                get_content_type(Path::new(path), &config).as_deref(),
                expected,
                "{path}"
            );
        }
    }
}
