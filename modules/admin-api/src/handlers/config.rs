//! `/config` endpoint: returns sanitized server configuration as JSON.

use ferric_core::config::{
    ServerConfiguration, ServerConfigurationHostFilters, ServerConfigurationPort,
};
use serde_json::{Map, Value};

/// Known sensitive directive names (or substrings thereof) that should be redacted.
const SENSITIVE_DIRECTIVES: &[&str] = &[
    "key",
    "cert",
    "private_key",
    "password",
    "secret",
    "token",
    "ticket_keys",
    "bearer",
    "passwd",
    "htpasswd",
    "authorization",
    "ask_auth",
];

/// Sensitive directives whose names are too short or too specific to match as
/// a substring.
const SENSITIVE_DIRECTIVE_NAMES: &[&str] = &["eab", "service_account_json"];

/// Directives whose first argument is a name, and whose other arguments can
/// hold a credential, such as an API key for a backend.
const NAMED_VALUE_DIRECTIVES: &[&str] = &["request_header", "environment"];

const REDACTED: &str = "[redacted]";

fn is_sensitive(name: &str) -> bool {
    let name_lower = name.to_lowercase();
    SENSITIVE_DIRECTIVES
        .iter()
        .any(|sensitive| name_lower.contains(sensitive))
        || SENSITIVE_DIRECTIVE_NAMES.contains(&name_lower.as_str())
}

/// Replaces the username and password of every URL in `text`.
fn redact_url_credentials(text: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("://") {
        redacted.push_str(before);
        redacted.push_str("://");
        let authority_len = after
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(after.len());
        let (authority, tail) = after.split_at(authority_len);
        match authority.rsplit_once('@') {
            Some((_credentials, host)) => {
                redacted.push_str(REDACTED);
                redacted.push('@');
                redacted.push_str(host);
            }
            None => redacted.push_str(authority),
        }
        rest = tail;
    }
    redacted.push_str(rest);
    redacted
}

fn value_to_json(value: &ferric_core::config::ServerConfigurationValue) -> Value {
    match value {
        ferric_core::config::ServerConfigurationValue::String(s, _) => {
            Value::String(redact_url_credentials(s))
        }
        ferric_core::config::ServerConfigurationValue::Number(n, _) => Value::Number((*n).into()),
        ferric_core::config::ServerConfigurationValue::Float(f, _) => {
            serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number)
        }
        ferric_core::config::ServerConfigurationValue::Boolean(b, _) => Value::Bool(*b),
        ferric_core::config::ServerConfigurationValue::InterpolatedString(parts, _) => {
            let mut s = String::new();
            for part in parts {
                match part {
                    ferric_core::config::ServerConfigurationInterpolatedStringPart::String(t) => {
                        s.push_str(t);
                    }
                    ferric_core::config::ServerConfigurationInterpolatedStringPart::Variable(v) => {
                        s.push_str("{{");
                        s.push_str(v);
                        s.push_str("}}");
                    }
                }
            }
            Value::String(redact_url_credentials(&s))
        }
    }
}

/// Serialize a configuration block to JSON, recursively redacting sensitive directives.
fn block_to_json(
    block: &ferric_core::config::ServerConfigurationBlock,
    sanitize_all: bool,
) -> Value {
    let mut map = Map::new();

    for (name, entries) in block.directives.iter() {
        if sanitize_all || is_sensitive(name) {
            map.insert(name.clone(), Value::String(REDACTED.to_string()));
            continue;
        }

        let entries_json: Vec<Value> = entries
            .iter()
            .map(|entry| {
                let mut entry_map = Map::new();

                let mut args_json: Vec<Value> = entry.args.iter().map(value_to_json).collect();
                if NAMED_VALUE_DIRECTIVES.contains(&name.as_str()) {
                    for arg in args_json.iter_mut().skip(1) {
                        *arg = Value::String(REDACTED.to_string());
                    }
                }
                entry_map.insert("args".to_string(), Value::Array(args_json));

                if let Some(children) = &entry.children {
                    // FIXME: this is ferric-http-basicauth's redaction rule kept here as a
                    // name compare. If that block is renamed, or another module adds a
                    // credential block, its contents are shown by /config and nothing
                    // fails. Redaction should be declared with the directive.
                    let sensitive_users = name == "users";
                    entry_map.insert(
                        "children".to_string(),
                        block_to_json(children, sanitize_all || sensitive_users),
                    );
                }

                Value::Object(entry_map)
            })
            .collect();

        map.insert(name.clone(), Value::Array(entries_json));
    }

    Value::Object(map)
}

/// Sanitize the full server configuration for safe public exposure.
pub(super) fn sanitize_config(config: &ServerConfiguration) -> Value {
    let ServerConfiguration {
        global_config,
        ports,
    } = config;
    let mut result = Map::new();

    result.insert(
        "global_config".to_string(),
        block_to_json(global_config, false),
    );

    let ports_map: Map<String, Value> = ports
        .iter()
        .map(|(protocol, port_configs)| {
            let ports_json: Vec<Value> = port_configs
                .iter()
                .map(|port_config| {
                    let ServerConfigurationPort { port, hosts } = port_config;
                    let mut port_map = Map::new();
                    if let Some(port) = port {
                        port_map.insert("port".to_string(), Value::Number((*port).into()));
                    }
                    let hosts_json: Vec<Value> = hosts
                        .iter()
                        .map(|(filters, block)| {
                            let mut host_map = Map::new();

                            let ServerConfigurationHostFilters { ip, host } = filters;
                            let mut filters_map = Map::new();
                            if let Some(ip) = ip {
                                filters_map.insert("ip".to_string(), Value::String(ip.to_string()));
                            }
                            if let Some(host) = host {
                                filters_map.insert("host".to_string(), Value::String(host.clone()));
                            }
                            host_map.insert("filters".to_string(), Value::Object(filters_map));

                            host_map.insert("config".to_string(), block_to_json(block, false));

                            Value::Object(host_map)
                        })
                        .collect();
                    port_map.insert("hosts".to_string(), Value::Array(hosts_json));

                    Value::Object(port_map)
                })
                .collect();

            (protocol.clone(), Value::Array(ports_json))
        })
        .collect();

    result.insert("ports".to_string(), Value::Object(ports_map));
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sensitive_matches_known_substrings() {
        // Exact matches
        assert!(is_sensitive("password"));
        assert!(is_sensitive("private_key"));
        assert!(is_sensitive("htpasswd"));
        assert!(is_sensitive("secret"));

        // Compound names that should be redacted
        assert!(is_sensitive("tls_cert"));
        assert!(is_sensitive("ssl_private_key"));
        assert!(is_sensitive("auth_token"));
        assert!(is_sensitive("api_bearer"));
        assert!(is_sensitive("session_ticket_keys"));

        // Case insensitive
        assert!(is_sensitive("PASSWORD"));
        assert!(is_sensitive("Tls_Cert"));
    }

    #[test]
    fn is_sensitive_does_not_match_unrelated_directives() {
        // Unrelated directives that share no sensitive substring
        assert!(!is_sensitive("listen"));
        assert!(!is_sensitive("root"));
        assert!(!is_sensitive("server_name"));
        assert!(!is_sensitive("log_level"));
        assert!(!is_sensitive("max_connections"));

        // A keyword matches only as a whole substring, so one character
        // taken from a keyword does not match on its own.
        assert!(!is_sensitive("m"));
        assert!(!is_sensitive("k"));
        assert!(!is_sensitive("s"));
        assert!(!is_sensitive("h"));
    }

    // Requirement: `/config` shows no credential, whichever documented directive
    // holds it, and still shows what the directive applies to.
    #[test]
    fn credentials_are_redacted() {
        let block =
            |directives: &[(&str, &[&str])]| ferric_core::config::ServerConfigurationBlock {
                directives: std::sync::Arc::new(
                    directives
                        .iter()
                        .map(|(name, args)| {
                            let entry = ferric_core::config::ServerConfigurationDirectiveEntry {
                                args: args
                                    .iter()
                                    .map(|arg| {
                                        ferric_core::config::ServerConfigurationValue::String(
                                            (*arg).to_string(),
                                            None,
                                        )
                                    })
                                    .collect(),
                                children: None,
                                span: None,
                            };
                            ((*name).to_string(), vec![entry])
                        })
                        .collect(),
                ),
                ..Default::default()
            };
        let config = block(&[
            ("eab", &["key-id", "s3cret"]),
            ("on_demand_ask_auth", &["Bearer s3cret"]),
            ("authorization", &["Bearer s3cret"]),
            ("service_account_json", &["s3cret"]),
            ("request_header", &["+X-Api", "s3cret"]),
            ("environment", &["DB_PASS", "s3cret"]),
            ("url", &["valkey://user:s3cret@cache:6379/0"]),
            ("proxy", &["http://127.0.0.1:3000/@home"]),
        ]);

        assert_eq!(
            block_to_json(&config, false),
            serde_json::json!({
                "eab": "[redacted]",
                "on_demand_ask_auth": "[redacted]",
                "authorization": "[redacted]",
                "service_account_json": "[redacted]",
                "request_header": [{ "args": ["+X-Api", "[redacted]"] }],
                "environment": [{ "args": ["DB_PASS", "[redacted]"] }],
                "url": [{ "args": ["valkey://[redacted]@cache:6379/0"] }],
                "proxy": [{ "args": ["http://127.0.0.1:3000/@home"] }],
            })
        );
    }

    #[test]
    fn url_credentials_are_redacted_everywhere_in_a_value() {
        for (value, expected) in [
            ("plain", "plain"),
            ("user@example.com", "user@example.com"),
            ("valkey://:p@ss@cache", "valkey://[redacted]@cache"),
            (
                "curl http://a:b@one/x http://two/@y https://c@three?z",
                "curl http://[redacted]@one/x http://two/@y https://[redacted]@three?z",
            ),
        ] {
            assert_eq!(redact_url_credentials(value), expected);
        }
    }

    // Requirement: `/config` reports each port number and each host's IP and
    // host filters, and omits a filter or port that is not set.
    #[test]
    fn sanitize_config_reports_ports_and_host_filters() {
        let config = ServerConfiguration {
            global_config: std::sync::Arc::default(),
            ports: [(
                "http".to_string(),
                vec![
                    ServerConfigurationPort {
                        port: Some(8080),
                        hosts: vec![(
                            ServerConfigurationHostFilters {
                                ip: Some(std::net::IpAddr::from([192, 0, 2, 1])),
                                host: Some("example.com".to_string()),
                            },
                            ferric_core::config::ServerConfigurationBlock::default(),
                        )],
                    },
                    ServerConfigurationPort {
                        port: None,
                        hosts: vec![(
                            ServerConfigurationHostFilters::default(),
                            ferric_core::config::ServerConfigurationBlock::default(),
                        )],
                    },
                ],
            )]
            .into(),
        };

        assert_eq!(
            sanitize_config(&config),
            serde_json::json!({
                "global_config": {},
                "ports": {
                    "http": [
                        {
                            "port": 8080,
                            "hosts": [{
                                "filters": { "ip": "192.0.2.1", "host": "example.com" },
                                "config": {},
                            }],
                        },
                        {
                            "hosts": [{ "filters": {}, "config": {} }],
                        },
                    ],
                },
            })
        );
    }
}
