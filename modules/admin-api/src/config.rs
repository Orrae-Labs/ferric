use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ferric_core::config::{
    SecretError, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
};

/// Why the `admin` block cannot be used.
#[derive(Debug)]
pub enum AdminConfigError {
    /// `listen` is not a socket address.
    Listen(InvalidListen),
    /// `auth_token` holds no usable token.
    AuthToken(SecretError),
}

impl fmt::Display for AdminConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listen(error) => write!(f, "Invalid `listen` in the `admin` block: {error}"),
            Self::AuthToken(error) => {
                write!(f, "Invalid `auth_token` in the `admin` block: {error}")
            }
        }
    }
}

impl std::error::Error for AdminConfigError {}

/// A `listen` that is not a socket address.
#[derive(Debug)]
pub struct InvalidListen {
    /// What the configuration has, or `None` for a value that is no text.
    value: Option<String>,
}

impl fmt::Display for InvalidListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "expected an IP address with a port, such as `127.0.0.1:8081` or `[::1]:8081`"
        )?;
        self.value
            .as_ref()
            .map_or(Ok(()), |value| write!(f, ", got `{value}`"))
    }
}

impl std::error::Error for InvalidListen {}

#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent on/off switch for one endpoint, read from its own directive; every combination is valid, so there is no state machine to model"
)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    /// When `Some`, clients must send an `Authorization: Bearer <token>` header.
    /// The `/health` endpoint is always exempt from authentication.
    pub auth_token: Option<String>,
    pub health: bool,
    pub status: bool,
    pub config: bool,
    pub reload_post: bool,
    pub reload_get: bool,
    pub runtime: bool,
}

impl AdminConfig {
    /// Returns `None` when the global block has no `admin` directive or has
    /// `admin false`, which disables the admin API.
    ///
    /// # Errors
    ///
    /// Returns an error when `listen` is not a socket address or `auth_token`
    /// holds no usable token.
    pub fn from_global(
        global_config: &ServerConfigurationBlock,
    ) -> Result<Option<Self>, AdminConfigError> {
        let Some(admin_entry) = global_config
            .directives
            .get("admin")
            .and_then(|entries| entries.last())
            .filter(|entry| entry.get_flag())
        else {
            return Ok(None);
        };
        let empty_block = ServerConfigurationBlock::default();
        let admin_block = admin_entry.children.as_ref().unwrap_or(&empty_block);

        let listen = admin_block
            .directives
            .get("listen")
            .and_then(|entries| entries.last())
            .map_or(Ok(DEFAULT_LISTEN), parse_listen)
            .map_err(AdminConfigError::Listen)?;
        let auth_token = admin_block
            .directives
            .get("auth_token")
            .and_then(|entries| entries.last())
            .map(ServerConfigurationDirectiveEntry::get_secret)
            .transpose()
            .map_err(AdminConfigError::AuthToken)?;
        let health = parse_bool_flag(admin_block, "health").unwrap_or(true);
        let status = parse_bool_flag(admin_block, "status").unwrap_or(true);
        let config = parse_bool_flag(admin_block, "config").unwrap_or(true);
        let reload_post = parse_bool_flag(admin_block, "reload").unwrap_or(true);
        let reload_get = parse_bool_flag(admin_block, "reload_get").unwrap_or(true);
        let runtime = parse_bool_flag(admin_block, "runtime").unwrap_or(true);

        Ok(Some(Self {
            listen,
            auth_token,
            health,
            status,
            config,
            reload_post,
            reload_get,
            runtime,
        }))
    }
}

const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081);

/// # Errors
///
/// Returns an error when the entry has no socket address, also when it names an
/// environment variable that is not set.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_listen(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<SocketAddr, InvalidListen> {
    let value = entry
        .args
        .first()
        .and_then(|value| value.as_string_with_interpolations(&HashMap::new()));
    value
        .as_deref()
        .and_then(|address| address.parse().ok())
        .ok_or(InvalidListen { value })
}

/// Accepts `true`, `false`, or bare presence (counts as `true`).
fn parse_bool_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    let entries = block.directives.get(directive)?;
    let entry = entries.last()?;
    Some(entry.get_flag())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};
    use ferric_core::config::{
        ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    };

    fn admin(
        args: Vec<ServerConfigurationValue>,
        children: &[(&str, ServerConfigurationValue)],
    ) -> ServerConfigurationBlock {
        let block = |directives: Vec<(String, ServerConfigurationDirectiveEntry)>| {
            ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    directives
                        .into_iter()
                        .map(|(name, entry)| (name, vec![entry]))
                        .collect(),
                ),
                matchers: HashMap::default(),
                span: None,
            }
        };
        let children = children
            .iter()
            .map(|(name, value)| {
                let entry = ServerConfigurationDirectiveEntry {
                    args: vec![value.clone()],
                    children: None,
                    span: None,
                };
                ((*name).to_string(), entry)
            })
            .collect();
        block(vec![(
            "admin".to_string(),
            ServerConfigurationDirectiveEntry {
                args,
                children: Some(block(children)),
                span: None,
            },
        )])
    }

    fn is_enabled(global_config: &ServerConfigurationBlock) -> bool {
        AdminConfig::from_global(global_config).unwrap().is_some()
    }

    #[test]
    fn admin_false_disables_the_admin_api() {
        let flag = |value| vec![ServerConfigurationValue::Boolean(value, None)];
        assert!(!is_enabled(&admin(flag(false), &[])));
        assert!(is_enabled(&admin(flag(true), &[])));
        assert!(is_enabled(&admin(vec![], &[])));
        assert!(!is_enabled(&ServerConfigurationBlock::default()));
    }

    fn validate(config: &ServerConfigurationBlock) -> Result<(), String> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: true,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        crate::validator::AdminConfigurationValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    #[test]
    fn a_configured_token_is_used_or_refused() {
        let variable = |name: &str| {
            ServerConfigurationValue::InterpolatedString(
                vec![ServerConfigurationInterpolatedStringPart::Variable(
                    name.to_string(),
                )],
                None,
            )
        };
        // Cargo sets `CARGO_MANIFEST_DIR` for every test run.
        let from_env = admin(
            vec![],
            &[("auth_token", variable("env.CARGO_MANIFEST_DIR"))],
        );
        assert_eq!(validate(&from_env), Ok(()));
        let token = AdminConfig::from_global(&from_env)
            .unwrap()
            .and_then(|config| config.auth_token);
        assert_eq!(token, std::env::var("CARGO_MANIFEST_DIR").ok());

        for value in [
            variable("env.FERRIC_TEST_UNSET_TOKEN"),
            ServerConfigurationValue::String(String::new(), None),
        ] {
            let config = admin(vec![], &[("auth_token", value.clone())]);
            let error = validate(&config).unwrap_err();
            assert!(error.contains("`auth_token`"), "{error}");
            assert!(AdminConfig::from_global(&config).is_err());

            // A disabled admin API needs no token.
            let disabled = vec![ServerConfigurationValue::Boolean(false, None)];
            let config = admin(disabled, &[("auth_token", value)]);
            assert_eq!(validate(&config), Ok(()));
            assert!(!is_enabled(&config));
        }
    }

    // Requirement: the admin API listens on the configured address or not at all.
    #[test]
    fn an_unusable_listen_is_refused() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let unset = ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                "env.FERRIC_TEST_UNSET_LISTEN".to_string(),
            )],
            None,
        );
        for value in [
            text("localhost:8081"),
            text("0.0.0.0"),
            text(":8081"),
            unset,
        ] {
            let config = admin(vec![], &[("listen", value.clone())]);
            let error = validate(&config).unwrap_err();
            assert!(error.contains("Invalid `listen`"), "{error}");
            std::assert_matches!(
                AdminConfig::from_global(&config),
                Err(AdminConfigError::Listen(_))
            );

            // A disabled admin API needs no address.
            let disabled = vec![ServerConfigurationValue::Boolean(false, None)];
            assert_eq!(validate(&admin(disabled, &[("listen", value)])), Ok(()));
        }
        for (value, listen) in [(Some("[::1]:9000"), "[::1]:9000"), (None, "127.0.0.1:8081")] {
            let children: Vec<_> = value
                .map(|value| ("listen", text(value)))
                .into_iter()
                .collect();
            let config = admin(vec![], &children);
            assert_eq!(validate(&config), Ok(()));
            let config = AdminConfig::from_global(&config).unwrap().unwrap();
            assert_eq!(config.listen.to_string(), listen);
        }
    }

    // Requirement: a token in another block than the first is not ignored.
    #[test]
    fn a_second_admin_block_is_refused() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let mut config = admin(vec![], &[("listen", text("0.0.0.0:8081"))]);
        let with_token = admin(vec![], &[("auth_token", text("s3cret"))]);
        std::sync::Arc::make_mut(&mut config.directives)
            .get_mut("admin")
            .unwrap()
            .extend(with_token.directives["admin"].iter().cloned());

        let error = validate(&config).unwrap_err();
        assert!(error.contains("only one `admin` block"), "{error}");
        assert_eq!(validate(&with_token), Ok(()));
    }

    // Requirement: the admin API listens on one address, and does not ignore another one.
    #[test]
    fn a_second_listen_is_refused() {
        let text = |value: &str| ServerConfigurationValue::String(value.to_string(), None);
        let first = ("listen", text("127.0.0.1:8081"));
        let mut config = admin(vec![], std::slice::from_ref(&first));
        assert_eq!(validate(&config), Ok(()));
        let children = std::sync::Arc::make_mut(&mut config.directives)
            .get_mut("admin")
            .and_then(|entries| entries[0].children.as_mut())
            .unwrap();
        std::sync::Arc::make_mut(&mut children.directives)
            .get_mut("listen")
            .unwrap()
            .push(ServerConfigurationDirectiveEntry {
                args: vec![text("0.0.0.0:8081")],
                children: None,
                span: None,
            });
        let error = validate(&config).unwrap_err();
        assert!(error.contains("only one `listen`"), "{error}");
    }
}
