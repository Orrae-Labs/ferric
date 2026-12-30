use crate::MAX_BLOCK_DEPTH;
use crate::ParseErrorKind;
use crate::TokenKind;
use crate::ast::*;
use std::assert_matches;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Shorthands for these tests.
impl Config {
    fn find_directives(&self, name: &str) -> Vec<&Directive> {
        find_directives(&self.statements, name)
    }

    fn find_host_blocks(&self) -> Vec<&HostBlock> {
        self.statements
            .iter()
            .filter_map(|listed| {
                if let Statement::HostBlock(block) = &listed.statement {
                    Some(block)
                } else {
                    None
                }
            })
            .collect()
    }

    fn find_match_blocks(&self) -> Vec<&MatchBlock> {
        self.statements
            .iter()
            .filter_map(|listed| {
                if let Statement::MatchBlock(block) = &listed.statement {
                    Some(block)
                } else {
                    None
                }
            })
            .collect()
    }
}

impl Block {
    fn find_directives(&self, name: &str) -> Vec<&Directive> {
        find_directives(&self.statements, name)
    }

    fn find_directive(&self, name: &str) -> Option<&Directive> {
        self.find_directives(name).first().copied()
    }
}

fn find_directives<'a>(statements: &'a [ListedStatement], name: &str) -> Vec<&'a Directive> {
    statements
        .iter()
        .filter_map(|listed| {
            if let Statement::Directive(directive) = &listed.statement
                && directive.name == name
            {
                Some(directive)
            } else {
                None
            }
        })
        .collect()
}

impl Directive {
    fn get_string_arg(&self, index: usize) -> Option<&str> {
        self.args.get(index)?.as_str()
    }

    fn get_integer_arg(&self, index: usize) -> Option<i64> {
        self.args.get(index)?.as_i64()
    }

    fn get_boolean_arg(&self, index: usize) -> Option<bool> {
        if let Value::Boolean(value, _) = self.args.get(index)? {
            Some(*value)
        } else {
            None
        }
    }

    const fn has_block(&self) -> bool {
        self.block.is_some()
    }
}

impl Value {
    const fn as_i64(&self) -> Option<i64> {
        if let Self::Integer(value, _) = self {
            Some(*value)
        } else {
            None
        }
    }

    const fn as_f64(&self) -> Option<f64> {
        if let Self::Float(value, _) = self {
            Some(value.get())
        } else {
            None
        }
    }

    fn as_interpolated_string(&self) -> Option<&[StringPart]> {
        if let Self::InterpolatedString(parts, _) = self {
            Some(parts)
        } else {
            None
        }
    }
}

impl MatchBlock {
    const fn has_expressions(&self) -> bool {
        !self.expr.is_empty()
    }
}

impl HostBlock {
    fn get_host_patterns(&self) -> Vec<String> {
        self.hosts.iter().map(HostPattern::as_full_str).collect()
    }

    fn matches_host(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|pattern| pattern.to_host_and_port() == host)
    }
}

impl HostPattern {
    fn as_full_str(&self) -> String {
        self.protocol
            .iter()
            .cloned()
            .chain([self.to_host_and_port()])
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl Operand {
    fn as_str(&self) -> Option<&str> {
        if let Self::String(text, _) = self {
            Some(text)
        } else {
            None
        }
    }

    fn as_identifier(&self) -> Option<&[String]> {
        if let Self::Identifier(path, _) = self {
            Some(path)
        } else {
            None
        }
    }

    const fn as_i64(&self) -> Option<i64> {
        if let Self::Integer(value, _) = self {
            Some(*value)
        } else {
            None
        }
    }

    const fn as_f64(&self) -> Option<f64> {
        if let Self::Float(value, _) = self {
            Some(value.get())
        } else {
            None
        }
    }
}

fn error_kind(text: &str) -> ParseErrorKind {
    match Config::from_str(text) {
        Ok(config) => panic!("no error for {text}: {config:?}"),
        Err(error) => error.kind,
    }
}

const EXAMPLE: &str = r#"
# Global runtime settings
{
  runtime {
    io_uring true
  }
}

# Snippet
snippet set_curl {
  header X-Curl 1
}

# Matcher definition
match curl_client {
  request.header.user_agent ~ "curl"
}

# Edge case test ("true" would be classified as a boolean by the lexer here)
true.example {
  root {{env.TRUE_WWWROOT}}
}

# Default HTTP settings
http * {
  header X-Powered-By MyServer
}

# Main site
example.com {
  root /var/www/example

  if curl_client {
    use set_curl
  }
}

# Wildcard subdomains
*.example.com {
  reverse_proxy localhost:9000
}

# Wildcard host
*:8443 {
  root /var/www/wildcard
}

# TCP service
tcp *:5432 {
  proxy localhost:5432
}
"#;

#[test]
fn example_global_block() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let global_block = config
        .statements
        .iter()
        .find(|s| matches!(s.statement, Statement::GlobalBlock(_)))
        .expect("Global block not found");
    if let Statement::GlobalBlock(block) = &global_block.statement {
        let runtime = block
            .find_directive("runtime")
            .expect("runtime directive not found");
        assert!(runtime.has_block());
        let io_uring = runtime
            .block
            .as_ref()
            .unwrap()
            .find_directive("io_uring")
            .expect("io_uring not found");
        assert_eq!(io_uring.get_boolean_arg(0), Some(true));
    }
}

#[test]
fn example_snippet() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let snippet_block = config
        .statements
        .iter()
        .find(|s| matches!(s.statement, Statement::SnippetBlock(_)))
        .expect("Snippet block not found");
    if let Statement::SnippetBlock(sb) = &snippet_block.statement {
        assert_eq!(sb.name, "set_curl");
        let header = sb
            .block
            .find_directive("header")
            .expect("header directive not found");
        assert_eq!(header.get_string_arg(0), Some("X-Curl"));
        assert_eq!(header.get_integer_arg(1), Some(1));
    }
}

#[test]
fn example_matcher() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let match_blocks = config.find_match_blocks();
    let curl_client = match_blocks
        .iter()
        .find(|m| m.matcher == "curl_client")
        .expect("curl_client matcher not found");
    assert!(curl_client.has_expressions());
    let expr = &curl_client.expr[0];
    assert_eq!(expr.op, Operator::Regex);
    assert_eq!(
        expr.left.as_identifier().map(|v| v.join(".")),
        Some("request.header.user_agent".to_string())
    );
    assert_eq!(expr.right.as_str(), Some("curl"));
}

#[test]
fn example_true_example_host_block() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let true_example = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.matches_host("true.example") {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("true.example host block not found");

    let root = true_example
        .block
        .find_directive("root")
        .expect("root directive not found");
    if let Value::InterpolatedString(parts, _) = &root.args[0] {
        assert_eq!(
            parts,
            &vec![StringPart::Expression(vec![
                "env".to_string(),
                "TRUE_WWWROOT".to_string()
            ])]
        );
    } else {
        panic!("Expected interpolation for root argument");
    }
}

#[test]
fn example_http_host_block() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let http_star = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.hosts.iter().any(|h| {
                    h.protocol.as_deref() == Some("http")
                        && h.labels == crate::ast::HostLabels::Wildcard
                }) {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("http * host block not found");

    let powered_by = http_star
        .block
        .find_directive("header")
        .expect("header directive not found");
    assert_eq!(powered_by.get_string_arg(0), Some("X-Powered-By"));
    assert_eq!(powered_by.get_string_arg(1), Some("MyServer"));
}

#[test]
fn example_example_com_host_block() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let example_com = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.matches_host("example.com") {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("example.com host block not found");

    let root = example_com
        .block
        .find_directive("root")
        .expect("root directive not found");
    assert_eq!(root.get_string_arg(0), Some("/var/www/example"));

    let if_directive = example_com
        .block
        .find_directive("if")
        .expect("if directive not found");
    assert_eq!(if_directive.args[0].as_str(), Some("curl_client"));
}

#[test]
fn example_tcp_service() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let tcp_service = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb
                    .hosts
                    .iter()
                    .any(|h| h.protocol.as_deref() == Some("tcp") && h.port == Some(5432))
                {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("tcp *:5432 host block not found");

    let proxy = tcp_service
        .block
        .find_directive("proxy")
        .expect("proxy directive not found");
    assert_eq!(proxy.get_string_arg(0), Some("localhost:5432"));
}

#[test]
fn example_8443_block() {
    let config = Config::from_str(EXAMPLE).unwrap();
    let has_wildcard = config.statements.iter().any(|s| {
        if let Statement::HostBlock(hb) = &s.statement {
            hb.hosts
                .iter()
                .any(|h| h.labels == HostLabels::Wildcard && h.port == Some(8443))
        } else {
            false
        }
    });
    assert!(has_wildcard, "wildcard host block not found");
}

#[test]
fn test_complex_values() {
    let input = r#"
directive_float 3.25
directive_neg -10
directive_neg_float -3.25
directive_string "string with \"escape\""
directive_interp {{ nested.var }}
directive_interp_multi "prefix {{ nested.var }} suffix {{ other.value }}"
directive_bools true false
"#;
    let config = Config::from_str(input).expect("Failed to parse complex values");

    // Float
    let d_float = config.find_directives("directive_float")[0];
    assert_eq!(d_float.args[0].as_f64(), Some(3.25));

    // Negative Number
    let d_neg = config.find_directives("directive_neg")[0];
    assert_eq!(d_neg.args[0].as_i64(), Some(-10));

    // Negative Float
    let d_neg_float = config.find_directives("directive_neg_float")[0];
    assert_eq!(d_neg_float.args[0].as_f64(), Some(-3.25));

    // String Escapes
    let d_str = config.find_directives("directive_string")[0];
    assert_eq!(d_str.args[0].as_str(), Some("string with \"escape\""));

    // Interpolation
    let d_interp = config.find_directives("directive_interp")[0];
    assert_eq!(
        d_interp.args[0].as_interpolated_string(),
        Some(&[StringPart::Expression(vec![
            "nested".to_string(),
            "var".to_string()
        ])] as &[StringPart])
    );

    let d_interp_multi = config.find_directives("directive_interp_multi")[0];
    assert_eq!(
        d_interp_multi.args[0].as_interpolated_string(),
        Some(&[
            StringPart::Literal("prefix ".to_string()),
            StringPart::Expression(vec!["nested".to_string(), "var".to_string()]),
            StringPart::Literal(" suffix ".to_string()),
            StringPart::Expression(vec!["other".to_string(), "value".to_string()]),
        ] as &[StringPart])
    );

    // Booleans
    let d_bool = config.find_directives("directive_bools")[0];
    assert_eq!(d_bool.get_boolean_arg(0), Some(true));
    assert_eq!(d_bool.get_boolean_arg(1), Some(false));
}

#[test]
fn test_host_patterns() {
    let input = r"
[::1] {}
[2001:db8::1]:8080 {}
127.0.0.1 {}
";
    let config = Config::from_str(input).expect("Failed to parse host patterns");

    config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.hosts[0].labels
                    == crate::ast::HostLabels::IpAddr(std::net::IpAddr::V6(
                        std::net::Ipv6Addr::LOCALHOST,
                    ))
                {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("IPv6 localhost not found");

    let ipv6_port = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.hosts[0].port == Some(8080) {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("IPv6 with port not found");

    // Check IPv6 address explicitly
    if let crate::ast::HostLabels::IpAddr(std::net::IpAddr::V6(addr)) = &ipv6_port.hosts[0].labels {
        assert_eq!(addr.to_string(), "2001:db8::1");
    } else {
        panic!("Expected IPv6 address");
    }

    let ipv4 = config
        .statements
        .iter()
        .find_map(|s| {
            if let Statement::HostBlock(hb) = &s.statement {
                if hb.hosts[0].to_host_and_port() == "127.0.0.1" {
                    Some(hb)
                } else {
                    None
                }
            } else {
                None
            }
        })
        .expect("IPv4 not found");
    assert_matches!(
        ipv4.hosts[0].labels,
        crate::ast::HostLabels::IpAddr(std::net::IpAddr::V4(_))
    );
}

#[test]
fn test_top_level_ambiguity() {
    // Case 1: Directive with Quoted String and Block.
    let input_quoted = r#"
    dir_quoted "arg" {
        inside true
    }
    "#;
    let config = Config::from_str(input_quoted).expect("dir_quoted should parse");
    if let Statement::Directive(d) = &config.statements[0].statement {
        assert_eq!(d.name, "dir_quoted");
        assert_eq!(d.args[0].as_str(), Some("arg"));
        assert!(d.has_block());
    } else {
        panic!("dir_quoted did not parse as Directive");
    }

    // Case 2: Directive with Bare String and Block.
    // Parses as HostBlock.
    let input_bare = r"
    dir_bare arg { }
    ";
    let config = Config::from_str(input_bare).expect("dir_bare failed");
    if let Statement::HostBlock(hb) = &config.statements[0].statement {
        assert_eq!(hb.hosts[0].protocol.as_deref(), Some("dir_bare"));
        assert_eq!(hb.hosts[0].to_host_and_port(), "arg");
    } else {
        panic!("dir_bare did not parse as HostBlock");
    }
}

#[test]
fn test_mixed_string_edge_case() {
    let input = r#"
    dir_mixed "arg1" arg2 "arg3"
    "#;
    let config = Config::from_str(input).expect("dir_mixed failed");
    if let Statement::Directive(d) = &config.statements[0].statement {
        assert_eq!(d.name, "dir_mixed");
        assert_eq!(d.args[0].as_str(), Some("arg1"));
        assert_eq!(d.args[1].as_str(), Some("arg2"));
        assert_eq!(d.args[2].as_str(), Some("arg3"));
    } else {
        panic!("dir_quoted did not parse as Directive");
    }
}

#[test]
fn test_unclosed_interpolation_in_quoted_string() {
    // Quoted string contains an opening interpolation but no closing '}}'
    let input = r#"directive "prefix {{ missing""#;
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnterminatedVariable("{{ missing".to_string())
    );
}

#[test]
fn test_unclosed_interpolation_bare() {
    // Bare interpolation start without a closing '}}'
    let input = r"directive {{ missing";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnexpectedToken {
            expected: TokenKind::InterpEnd,
            found: TokenKind::Eof
        }
    );
}

// ============================================================================
// Error Path Tests
// ============================================================================

#[test]
fn test_error_empty_input() {
    let input = "";
    let res = Config::from_str(input);
    assert!(res.is_ok(), "Empty input should parse to an empty config");
    let config = res.unwrap();
    assert_eq!(config.statements.len(), 0);
}

#[test]
fn test_error_only_comments() {
    let input = "# just a comment\n# another comment\n";
    let config = Config::from_str(input).expect("only-comments should parse");
    assert_eq!(config.statements.len(), 2);
    assert!(
        config
            .statements
            .iter()
            .all(|listed| matches!(listed.statement, Statement::Comment(..)))
    );
}

#[test]
fn test_error_only_whitespace() {
    let input = "   \n\n  \t  \n";
    let config = Config::from_str(input).expect("only-whitespace should parse");
    assert_eq!(config.statements.len(), 0);
}

#[test]
fn test_error_unclosed_block() {
    let input = "example.com { nested {";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnexpectedToken {
            expected: TokenKind::RBrace,
            found: TokenKind::Eof
        }
    );
}

#[test]
fn test_error_unclosed_host_block() {
    let input = "* {";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnexpectedToken {
            expected: TokenKind::RBrace,
            found: TokenKind::Eof
        }
    );
}

#[test]
fn test_error_invalid_ipv6() {
    let input = "[gggg::1] {}";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidIpv6Address);
}

#[test]
fn test_error_ipv4_octet_out_of_range() {
    let input = "256.0.0.1 {}";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidIpv4Address);
}

#[test]
fn test_error_ipv4_last_octet_out_of_range() {
    let input = "1.2.3.256 {}";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidIpv4Address);
}

// Requirement: a number of an address has no zeros before it (section 8.2). Other programs read
// `010` as an octal number.
#[test]
fn zeros_before_a_number_of_an_ipv4_address_are_refused() {
    for host in ["010.0.0.1", "10.0.0.01", "10.00.0.1", "10.0.0.0001"] {
        let kind = error_kind(&format!("{host}:80 {{}}"));
        assert_eq!(kind, ParseErrorKind::InvalidIpv4Address, "{host}");
    }
    let config = Config::from_str("10.0.0.1 {}").unwrap();
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(
        config.find_host_blocks()[0].hosts[0].labels,
        HostLabels::IpAddr(address)
    );
}

#[test]
fn test_error_invalid_port_too_large() {
    let input = "example.com:99999 {}";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidPort);
}

#[test]
fn test_error_invalid_port_non_numeric() {
    let input = "example.com:abc {}";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidPort);
}

#[test]
fn test_error_missing_matcher_name() {
    let input = "match {}";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnexpectedToken {
            expected: TokenKind::Identifier,
            found: TokenKind::LBrace
        }
    );
}

#[test]
fn test_error_missing_snippet_name() {
    let input = "snippet {}";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::UnexpectedToken {
            expected: TokenKind::Identifier,
            found: TokenKind::LBrace
        }
    );
}

#[test]
fn test_error_invalid_operator_in_match() {
    let input = r"
match foo {
    a $$ b
}
";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::ExpectedOperator {
            found: TokenKind::StringBare
        }
    );
}

#[test]
fn test_error_missing_right_operand() {
    let input = r"
match foo {
    a ==
}
";
    assert_eq!(
        error_kind(input),
        ParseErrorKind::ExpectedOperand {
            found: TokenKind::RBrace
        }
    );
}

#[test]
fn test_error_empty_match_block() {
    let input = "match foo { }";
    let config = Config::from_str(input).expect("empty match block should parse");
    let match_blocks = config.find_match_blocks();
    assert_eq!(match_blocks.len(), 1);
    assert!(!match_blocks[0].has_expressions());
}

// ============================================================================
// AST Helper Method Edge Cases
// ============================================================================

#[test]
fn test_ast_value_as_str_on_non_string() {
    let input = "directive 42";
    let config = Config::from_str(input).expect("parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.args[0].as_str(), None);
}

#[test]
fn a_host_without_a_port_has_only_its_name() {
    let input = "example.com {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].to_host_and_port(), "example.com");
}

#[test]
fn a_host_with_a_port_has_both() {
    let input = "example.com:8080 {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].to_host_and_port(), "example.com:8080");
}

#[test]
fn a_host_without_a_protocol_has_none_in_its_text() {
    let input = "example.com {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].as_full_str(), "example.com");
}

#[test]
fn a_host_with_a_protocol_has_it_first_in_its_text() {
    let input = "http example.com {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].as_full_str(), "http example.com");
}

#[test]
fn the_text_of_a_wildcard_is_an_asterisk() {
    let input = "* {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].labels.to_text_without_brackets(), "*");
}

#[test]
fn the_text_of_a_host_name_has_its_dots() {
    let input = "example.com {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].labels.to_text_without_brackets(), "example.com");
}

#[test]
fn the_text_of_an_address_is_the_address() {
    let input = "127.0.0.1 {}";
    let config = Config::from_str(input).expect("parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].labels.to_text_without_brackets(), "127.0.0.1");
}

#[test]
fn test_ast_operator_as_str() {
    assert_eq!(Operator::Eq.as_str(), "==");
    assert_eq!(Operator::NotEq.as_str(), "!=");
    assert_eq!(Operator::Regex.as_str(), "~");
    assert_eq!(Operator::NotRegex.as_str(), "!~");
    assert_eq!(Operator::In.as_str(), "in");
}

#[test]
fn test_ast_matcher_expression_is_equality() {
    let input = r"
match foo {
    a == b
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.op, Operator::Eq);
}

#[test]
fn test_ast_matcher_expression_is_inequality() {
    let input = r"
match foo {
    a != b
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.op, Operator::NotEq);
}

#[test]
fn test_ast_matcher_expression_is_regex() {
    let input = r"
match foo {
    a ~ b
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.op, Operator::Regex);
}

#[test]
fn test_ast_matcher_expression_is_not_regex() {
    let input = r"
match foo {
    a !~ b
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.op, Operator::NotRegex);
}

#[test]
fn test_ast_operand_as_str() {
    let input = r#"
match foo {
    "hello" == "world"
}
"#;
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.left.as_str(), Some("hello"));
    assert_eq!(expr.right.as_str(), Some("world"));
}

#[test]
fn test_ast_operand_as_identifier() {
    let input = r#"
match foo {
    a.b.c == "d"
}
"#;
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(
        expr.left
            .as_identifier()
            .map(<[std::string::String]>::to_vec),
        Some(vec!["a".to_string(), "b".to_string(), "c".to_string()])
    );
    assert_eq!(expr.left.as_str(), None);
}

#[test]
fn test_ast_operand_as_i64() {
    let input = r"
match foo {
    42 == 42
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.left.as_i64(), Some(42));
    assert_eq!(expr.right.as_i64(), Some(42));
}

#[test]
fn test_ast_operand_as_f64() {
    let input = r"
match foo {
    3.25 == 3.25
}
";
    let config = Config::from_str(input).expect("parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.left.as_f64(), Some(3.25));
    assert_eq!(expr.right.as_f64(), Some(3.25));
}

// ============================================================================
// Edge Case Parsing Tests
// ============================================================================

#[test]
fn test_edge_empty_global_block() {
    let input = "{ }";
    let config = Config::from_str(input).expect("empty global block should parse");
    assert_eq!(config.statements.len(), 1);
    if let Statement::GlobalBlock(block) = &config.statements[0].statement {
        assert_eq!(block.statements.len(), 0);
    } else {
        panic!("Expected GlobalBlock");
    }
}

#[test]
fn test_edge_nested_blocks() {
    // "outer { inner { deep { } } }" is parsed as a host block
    // because "outer" followed by "{" triggers host block parsing
    let input = "outer { inner { deep { } } }";
    let config = Config::from_str(input).expect("nested blocks should parse");
    // The first statement is a HostBlock with hostname "outer"
    if let Statement::HostBlock(hb) = &config.statements[0].statement {
        assert_matches!(hb.hosts[0].labels, HostLabels::Hostname(ref labels) if labels[0] == "outer");
        let inner = hb.block.find_directive("inner");
        assert!(inner.is_some());
        let inner_block = inner.unwrap().block.as_ref().unwrap();
        let deep = inner_block.find_directive("deep");
        assert!(deep.is_some());
        assert!(deep.unwrap().has_block());
    } else {
        panic!("Expected HostBlock (outer is parsed as hostname)");
    }
}

#[test]
fn test_edge_nested_blocks_via_display() {
    // Test that nested block structure survives display + reparse
    let input = "outer { inner { deep { } } }";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    assert_outer_inner_deep(&Config::from_str(&formatted).unwrap());
}

fn assert_outer_inner_deep(config: &Config) {
    assert_eq!(config.statements.len(), 1);
    let host_block = config.find_host_blocks()[0];
    assert_eq!(host_block.get_host_patterns(), ["outer"]);
    let inner = host_block.block.find_directive("inner").unwrap();
    let deep = inner.block.as_ref().unwrap().find_directive("deep");
    assert!(deep.unwrap().has_block());
}

#[test]
fn test_edge_multiple_global_blocks() {
    let input = "{ a 1 } { b 2 }";
    let config = Config::from_str(input).expect("multiple global blocks should parse");
    let global_blocks = config
        .statements
        .iter()
        .filter(|s| matches!(s.statement, Statement::GlobalBlock(_)));
    assert_eq!(global_blocks.count(), 2);
}

#[test]
fn test_edge_snippet_with_nested_block() {
    let input = r"
snippet foo {
    nested {
        inside true
    }
}
";
    let config = Config::from_str(input).expect("snippet with nested block should parse");
    if let Statement::SnippetBlock(sb) = &config.statements[0].statement {
        assert_eq!(sb.name, "foo");
        let nested = sb.block.find_directive("nested");
        assert!(nested.is_some());
    } else {
        panic!("Expected SnippetBlock");
    }
}

#[test]
fn test_edge_all_match_operators() {
    let input = r"
match all_ops {
    a == b
    a != b
    a ~ b
    a !~ b
    a in b
}
";
    let config = Config::from_str(input).expect("all match operators should parse");
    let match_blocks = config.find_match_blocks();
    assert_eq!(match_blocks[0].expr.len(), 5);
    assert_eq!(match_blocks[0].expr[0].op, Operator::Eq);
    assert_eq!(match_blocks[0].expr[1].op, Operator::NotEq);
    assert_eq!(match_blocks[0].expr[2].op, Operator::Regex);
    assert_eq!(match_blocks[0].expr[3].op, Operator::NotRegex);
    assert_eq!(match_blocks[0].expr[4].op.as_str(), "in");
}

#[test]
fn test_edge_match_string_operands() {
    let input = r#"
match foo {
    "literal" == "literal"
}
"#;
    let config = Config::from_str(input).expect("string string match should parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.left.as_str(), Some("literal"));
    assert_eq!(expr.right.as_str(), Some("literal"));
}

#[test]
fn test_edge_match_number_operands() {
    let input = r"
match foo {
    100 == 100
}
";
    let config = Config::from_str(input).expect("number number match should parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.left.as_i64(), Some(100));
    assert_eq!(expr.right.as_i64(), Some(100));
}

#[test]
fn test_edge_match_mixed_operands() {
    let input = r#"
match foo {
    request.path ~ "/api"
}
"#;
    let config = Config::from_str(input).expect("mixed operand match should parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(
        expr.left.as_identifier().map(|v| v.join(".")),
        Some("request.path".to_string())
    );
    assert_eq!(expr.right.as_str(), Some("/api"));
}

#[test]
fn test_edge_multiple_comma_separated_hosts() {
    let input = "a.com, b.com:8080 {}";
    let config = Config::from_str(input).expect("multi-host block should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts.len(), 2);
    assert_eq!(hb.hosts[0].to_host_and_port(), "a.com");
    assert_eq!(hb.hosts[1].to_host_and_port(), "b.com:8080");
}

#[test]
fn test_edge_wildcard_host() {
    let input = "* {}";
    let config = Config::from_str(input).expect("wildcard host should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].labels, HostLabels::Wildcard);
}

#[test]
fn test_edge_protocol_with_bare_string() {
    let input = "http example.com {}";
    let config = Config::from_str(input).expect("protocol with bare string should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].protocol.as_deref(), Some("http"));
    assert_eq!(hb.hosts[0].to_host_and_port(), "example.com");
}

#[test]
fn test_edge_protocol_with_number() {
    let input = "123 example.com {}";
    let config = Config::from_str(input).expect("protocol with number should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].protocol.as_deref(), Some("123"));
    assert_eq!(hb.hosts[0].to_host_and_port(), "example.com");
}

#[test]
fn test_edge_ipv4_with_port() {
    let input = "127.0.0.1:8080 {}";
    let config = Config::from_str(input).expect("IPv4 with port should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].port, Some(8080));
    if let HostLabels::IpAddr(IpAddr::V4(addr)) = hb.hosts[0].labels {
        assert_eq!(addr, Ipv4Addr::LOCALHOST);
    } else {
        panic!("Expected IPv4 address");
    }
}

#[test]
fn test_edge_empty_host_block_body() {
    let input = "* { }";
    let config = Config::from_str(input).expect("empty host block should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.block.statements.len(), 0);
}

#[test]
fn test_edge_negative_zero() {
    let input = "directive -0";
    let config = Config::from_str(input).expect("-0 should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.args[0].as_i64(), Some(0));
}

#[test]
fn test_edge_leading_zeros_in_number() {
    let input = "directive 007";
    let config = Config::from_str(input).expect("leading zeros should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.args[0].as_i64(), Some(7));
}

#[test]
fn test_edge_empty_quoted_string() {
    let input = "directive \"\"";
    let config = Config::from_str(input).expect("empty quoted string should parse");
    let d = config.find_directives("directive")[0];
    if let Value::String(s, _) = &d.args[0] {
        assert_eq!(s, "");
    } else {
        panic!("Expected string value");
    }
}

#[test]
fn test_edge_all_escape_sequences() {
    let input = r#"directive "\n\r\t\\""#;
    let config = Config::from_str(input).expect("all escape sequences should parse");
    let d = config.find_directives("directive")[0];
    if let Value::String(s, _) = &d.args[0] {
        assert_eq!(s, "\n\r\t\\");
    } else {
        panic!("Expected string value");
    }
}

#[test]
fn test_edge_comment_without_trailing_newline() {
    let input = "dir # comment";
    let config = Config::from_str(input).expect("comment without newline should parse");
    assert_eq!(config.statements.len(), 1);
}

#[test]
fn test_edge_multiple_consecutive_comments() {
    let input = "# a\n# b\n# c\n";
    let config = Config::from_str(input).expect("consecutive comments should parse");
    assert_eq!(config.statements.len(), 3);
    assert!(
        config
            .statements
            .iter()
            .all(|listed| matches!(listed.statement, Statement::Comment(..)))
    );
}

#[test]
fn test_edge_unicode_in_quoted_string() {
    let input = "directive \"hello 世界\"";
    let config = Config::from_str(input).expect("unicode in string should parse");
    let d = config.find_directives("directive")[0];
    if let Value::String(s, _) = &d.args[0] {
        assert_eq!(s, "hello 世界");
    } else {
        panic!("Expected string value");
    }
}

#[test]
fn test_edge_bare_string_after_operator() {
    let input = r"
match foo {
    a ~ bare_string
}
";
    let config = Config::from_str(input).expect("bare string after operator should parse");
    let match_blocks = config.find_match_blocks();
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.right.as_str(), Some("bare_string"));
}

// ============================================================================
// Display / Round-Trip Tests
// ============================================================================

#[test]
fn test_display_simple_host_block() {
    let input = "example.com { root /var/www }";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    assert_eq!(reparsed.statements.len(), 1);
    assert_eq!(
        reparsed.find_host_blocks()[0].hosts[0].to_host_and_port(),
        "example.com"
    );
}

#[test]
fn test_display_interpolated_string() {
    let input = "directive \"{{app.root}}/www\"";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let d = reparsed.find_directives("directive")[0];
    if let Value::InterpolatedString(parts, _) = &d.args[0] {
        // Parts: Expression(["app","root"]), Literal("/www")
        assert_eq!(parts.len(), 2);
        if let StringPart::Expression(v) = &parts[0] {
            assert_eq!(v, &["app", "root"]);
        } else {
            panic!("Expected expression part");
        }
        if let StringPart::Literal(s) = &parts[1] {
            assert_eq!(s, "/www");
        } else {
            panic!("Expected literal part");
        }
    } else {
        panic!("Expected interpolated string");
    }
}

#[test]
fn test_display_ipv6_address() {
    let input = "[::1]:8080 {}";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let hb = reparsed.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].port, Some(8080));
    if let HostLabels::IpAddr(IpAddr::V6(addr)) = hb.hosts[0].labels {
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
    } else {
        panic!("Expected IPv6 address");
    }
}

#[test]
fn test_display_multi_host_block() {
    let input = "a.com, b.com:8080 {}";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let hb = reparsed.find_host_blocks()[0];
    assert_eq!(hb.hosts.len(), 2);
    assert_eq!(hb.hosts[0].to_host_and_port(), "a.com");
    assert_eq!(hb.hosts[1].to_host_and_port(), "b.com:8080");
}

#[test]
fn test_display_nested_blocks() {
    let input = "outer { inner { deep { } } }";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    // Verify the formatted output contains expected structure
    assert!(formatted.contains("outer"));
    assert!(formatted.contains("inner"));
    assert!(formatted.contains("deep"));
    // Parse the formatted output and verify structure
    assert_outer_inner_deep(&Config::from_str(&formatted).unwrap());
}

#[test]
fn test_display_all_value_types() {
    let input = r#"
str_val "hello"
int_val 42
float_val 3.25
bool_val true
interp_val "{{app.root}}"
"#;
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");

    assert_eq!(
        reparsed.find_directives("str_val")[0].get_string_arg(0),
        Some("hello")
    );
    assert_eq!(
        reparsed.find_directives("int_val")[0].get_integer_arg(0),
        Some(42)
    );
    assert_eq!(
        reparsed.find_directives("float_val")[0].get_integer_arg(0),
        None
    );
    assert_eq!(
        reparsed.find_directives("bool_val")[0].get_boolean_arg(0),
        Some(true)
    );
}

#[test]
fn test_display_empty_config() {
    let config = Config { statements: vec![] };
    let formatted = config.to_string();
    assert_eq!(formatted, "");
}

#[test]
fn test_display_match_block() {
    let input = r#"
match foo {
    a ~ "b"
}
"#;
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let match_blocks = reparsed.find_match_blocks();
    assert_eq!(match_blocks.len(), 1);
    assert_eq!(match_blocks[0].matcher, "foo");
    assert_eq!(match_blocks[0].expr.len(), 1);
}

#[test]
fn test_display_snippet_block() {
    let input = r"
snippet foo {
    bar true
}
";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    // Verify the formatted output contains expected structure
    assert!(formatted.contains("snippet"));
    assert!(formatted.contains("foo"));
    assert!(formatted.contains("bar"));
    // Verify round-trip works when snippet is on its own line
    let reparsed = Config::from_str(&formatted).unwrap();
    let Statement::SnippetBlock(sb) = &reparsed.statements[0].statement else {
        panic!("Expected SnippetBlock");
    };
    assert_eq!(sb.name, "foo");
    let bar = sb.block.find_directive("bar").unwrap();
    assert_eq!(bar.get_boolean_arg(0), Some(true));
}

#[test]
fn test_display_global_block() {
    let input = "{\n  runtime {\n    io_uring true\n  }\n}";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let global_blocks = reparsed
        .statements
        .iter()
        .filter(|s| matches!(s.statement, Statement::GlobalBlock(_)));
    assert_eq!(global_blocks.count(), 1);
}

#[test]
fn test_display_host_block_with_protocol() {
    let input = "http example.com {}";
    let config = Config::from_str(input).expect("parse");
    let formatted = config.to_string();
    let reparsed = Config::from_str(&formatted).expect("round-trip");
    let hb = reparsed.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].protocol.as_deref(), Some("http"));
    assert_eq!(hb.hosts[0].to_host_and_port(), "example.com");
}

#[test]
fn test_number_trailing_dot_is_error() {
    // A numeric literal with a trailing dot (e.g., `3.`) should be invalid
    let input = r"directive 3.";
    assert_eq!(error_kind(input), ParseErrorKind::InvalidNumber);
}

#[test]
fn a_comment_inside_a_match_block_is_kept_before_it() {
    // Requirement: a match block has only expressions. A comment in it is kept before the block.
    let input = r#"
match curl_client {
    # comment here
    request.header.user_agent ~ "curl"
}
"#;
    let config = Config::from_str(input).expect("Failed to parse match block with comment inside");
    let Statement::Comment(comment, _) = &config.statements[0].statement else {
        panic!("Expected Comment");
    };
    assert_eq!(comment, "# comment here");
    let match_blocks = config.find_match_blocks();
    assert_eq!(match_blocks.len(), 1);
    let expr = &match_blocks[0].expr[0];
    assert_eq!(expr.op, Operator::Regex);
    assert_eq!(
        expr.left.as_identifier().map(|v| v.join(".")),
        Some("request.header.user_agent".to_string())
    );
    assert_eq!(expr.right.as_str(), Some("curl"));
}

// ============================================================================
// Extended Bare String Character Tests
// ============================================================================

#[test]
fn test_bare_string_percent() {
    let input = "directive /path%20name";
    let config = Config::from_str(input).expect("bare string with % should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("/path%20name"));
}

#[test]
fn test_bare_string_query_params() {
    let input = "directive /path?a&b&c";
    let config = Config::from_str(input).expect("bare string with ? and & should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("/path?a&b&c"));
}

#[test]
fn test_bare_string_email() {
    let input = "contact admin@example.com";
    let config = Config::from_str(input).expect("bare string with @ should parse");
    let d = config.find_directives("contact")[0];
    assert_eq!(d.get_string_arg(0), Some("admin@example.com"));
}

#[test]
fn test_bare_string_ipv6_in_url() {
    let input = r"proxy http://[::1]:8080/path";
    let config = Config::from_str(input).expect("bare string with [ and ] should parse");
    let d = config.find_directives("proxy")[0];
    assert_eq!(d.get_string_arg(0), Some("http://[::1]:8080/path"));
}

#[test]
fn test_bare_string_ipv6_inside_host() {
    let input = r"http localhost {
    host [::1]
}";
    let config = Config::from_str(input).expect("bare string with [ and ] should parse");
    let hb = config.find_host_blocks()[0];
    let d = hb.block.find_directives("host")[0];
    assert_eq!(d.get_string_arg(0), Some("[::1]"));
}

#[test]
fn test_bare_string_ipv4_inside_host() {
    let input = r"http localhost {
    host 192.168.1.1
}";
    let config = Config::from_str(input).expect("bare string with IPv4 addr should parse");
    let hb = config.find_host_blocks()[0];
    let d = hb.block.find_directives("host")[0];
    assert_eq!(d.get_string_arg(0), Some("192.168.1.1"));
}

#[test]
fn test_bare_string_ipv6_with_port_inside_host() {
    let input = r"http localhost {
    host [::1]:8080
}";
    let config = Config::from_str(input).expect("bare string with [ and ] should parse");
    let hb = config.find_host_blocks()[0];
    let d = hb.block.find_directives("host")[0];
    assert_eq!(d.get_string_arg(0), Some("[::1]:8080"));
}

#[test]
fn test_bare_string_ipv4_with_port_inside_host() {
    let input = r"http localhost {
    host 192.168.1.1:8080
}";
    let config = Config::from_str(input).expect("bare string with IPv4 addr should parse");
    let hb = config.find_host_blocks()[0];
    let d = hb.block.find_directives("host")[0];
    assert_eq!(d.get_string_arg(0), Some("192.168.1.1:8080"));
}

#[test]
fn test_host_block_protocol_ipv6_bare_string() {
    let input = "http [::1]:8080 {}";
    let config = Config::from_str(input).expect("protocol + IPv6 bare string should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].protocol.as_deref(), Some("http"));
    if let HostLabels::IpAddr(IpAddr::V6(addr)) = hb.hosts[0].labels {
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
    } else {
        panic!("Expected IPv6 address");
    }
    assert_eq!(hb.hosts[0].port, Some(8080));
}

#[test]
fn test_host_block_protocol_ipv6_no_port() {
    let input = "tcp [::1] {}";
    let config = Config::from_str(input).expect("protocol + IPv6 without port should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].protocol.as_deref(), Some("tcp"));
    if let HostLabels::IpAddr(IpAddr::V6(addr)) = hb.hosts[0].labels {
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
    } else {
        panic!("Expected IPv6 address");
    }
    assert_eq!(hb.hosts[0].port, None);
}

#[test]
fn test_ipv6_host_block() {
    let input = "[::1] {}";
    let config = Config::from_str(input).expect("standalone IPv6 host block should parse");
    let hb = config.find_host_blocks()[0];
    if let HostLabels::IpAddr(IpAddr::V6(addr)) = hb.hosts[0].labels {
        assert_eq!(addr, Ipv6Addr::LOCALHOST);
    } else {
        panic!("Expected IPv6 address");
    }
}

#[test]
fn test_ipv6_with_port_host_block() {
    let input = "[2001:db8::1]:8080 {}";
    let config = Config::from_str(input).expect("IPv6 with port should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.hosts[0].port, Some(8080));
    if let HostLabels::IpAddr(IpAddr::V6(addr)) = hb.hosts[0].labels {
        assert_eq!(addr.to_string(), "2001:db8::1");
    } else {
        panic!("Expected IPv6 address");
    }
}

#[test]
fn test_semicolon_delimiter_between_directives() {
    // `;` is an optional delimiter between directives (newlines are idiomatic).
    let input = "server_name example.com; enabled true";
    let config = Config::from_str(input).expect("semicolon-delimited directives should parse");
    assert_eq!(config.find_directives("server_name").len(), 1);
    assert_eq!(
        config.find_directives("server_name")[0].get_string_arg(0),
        Some("example.com")
    );
    assert_eq!(config.find_directives("enabled").len(), 1);
    assert_eq!(
        config.find_directives("enabled")[0].get_boolean_arg(0),
        Some(true)
    );
}

#[test]
fn test_semicolon_delimiter_inside_block() {
    let input = "example.com {\n    root /var/www; index index.html\n}";
    let config = Config::from_str(input).expect("semicolon inside block should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.block.find_directives("root").len(), 1);
    assert_eq!(hb.block.find_directives("index").len(), 1);
}

#[test]
fn test_semicolon_delimiter_match_block() {
    let input = r#"
match foo {
    a == b; c ~ "d"
}
"#;
    let config = Config::from_str(input).expect("semicolon inside match block should parse");
    let match_blocks = config.find_match_blocks();
    assert_eq!(match_blocks.len(), 1);
    assert_eq!(match_blocks[0].expr.len(), 2);
}

#[test]
fn test_invalid_bare_string_jammed_tokens_fails() {
    let input = "directive 34[::1]34";
    assert_eq!(error_kind(input), ParseErrorKind::BracketAfterNumber);
}

// Requirement: a port needs its colon, also after an IPv6 address.
#[test]
fn an_address_with_a_number_and_no_colon_is_refused() {
    for (text, kind) in [
        ("directive 34 [::1]34", ParseErrorKind::ValuesNotSeparated),
        ("directive [::1]34", ParseErrorKind::ValuesNotSeparated),
        ("[::1]34 {\n}", ParseErrorKind::InvalidPort),
    ] {
        assert_eq!(error_kind(text), kind, "{text}");
    }
}

#[test]
fn test_jammed_string_quoted_adjacent() {
    let input = r#"directive "a""a""#;
    assert_eq!(error_kind(input), ParseErrorKind::ValuesNotSeparated);
}

#[test]
fn test_jammed_quoted_string_with_number() {
    let input = r#"directive "a"3.5"#;
    assert_eq!(error_kind(input), ParseErrorKind::ValuesNotSeparated);
}

#[test]
fn test_jammed_quoted_string_with_boolean() {
    let input = r#"directive "g"true"#;
    assert_eq!(error_kind(input), ParseErrorKind::ValuesNotSeparated);
}

#[test]
fn test_jammed_number_with_number_via_sign() {
    // `80-443` produces two Number tokens jammed without whitespace:
    // Number("80") and Number("-443").
    let input = "directive 80-443";
    assert_eq!(error_kind(input), ParseErrorKind::ValuesNotSeparated);
}

#[test]
fn test_jammed_number_with_number_plus() {
    // `3+3` produces two Number tokens jammed without whitespace:
    // Number("3") and Number("3").
    let input = "directive 3+3";
    assert_eq!(error_kind(input), ParseErrorKind::ValuesNotSeparated);
}

#[test]
fn test_jammed_plus_float_parses_as_string_ok() {
    // `+3.5+3.5` tokenizes as Number("3") + StringBare(".5+3.5"), then the
    // parser merges them into a single String value (IP-like path).
    // This is one value, not two jammed values.
    let input = "directive +3.5+3.5";
    let config = Config::from_str(input).expect("+3.5+3.5 should parse as a single string");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("+3.5+3.5"));
}

#[test]
fn test_jammed_values_with_whitespace_ok() {
    // With whitespace, these are all fine.
    let input = r#"directive 80 443 "a" "g" true +3.5 +3.5"#;
    let config = Config::from_str(input).expect("separated values should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_integer_arg(0), Some(80));
    assert_eq!(d.get_integer_arg(1), Some(443));
    assert_eq!(d.get_string_arg(2), Some("a"));
    assert_eq!(d.get_string_arg(3), Some("g"));
    assert_eq!(d.get_boolean_arg(4), Some(true));
}

#[test]
fn test_invalid_escape_sequence_errors() {
    let input = r#"directive "\z""#;
    assert_eq!(
        error_kind(input),
        ParseErrorKind::InvalidEscapeSequence(Some('z'))
    );
}

#[test]
fn test_invalid_escape_sequence_hex_errors() {
    let input = r#"directive "\x41""#;
    assert_eq!(
        error_kind(input),
        ParseErrorKind::InvalidEscapeSequence(Some('x'))
    );
}

#[test]
fn test_valid_escape_sequences_ok() {
    let input = r#"directive "\n\r\t\\""#;
    let config = Config::from_str(input).expect("valid escapes should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("\n\r\t\\"));
}

#[test]
fn test_escaped_quote_ok() {
    let input = r#"directive "hello \"world\"""#;
    let config = Config::from_str(input).expect("escaped quotes should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("hello \"world\""));
}

#[test]
fn test_raw_string_basic() {
    let input = r#"directive r"^/api/v1(?:/|$)""#;
    let config = Config::from_str(input).expect("raw string should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("^/api/v1(?:/|$)"));
}

#[test]
fn test_raw_string_backslash_literal() {
    // In raw strings, backslash is literal — no escape processing.
    let input = r#"directive r"\n\r\t""#;
    let config = Config::from_str(input).expect("raw string should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("\\n\\r\\t"));
}

#[test]
fn test_raw_string_empty() {
    let input = "directive r\"\"";
    let config = Config::from_str(input).expect("empty raw string should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some(""));
}

#[test]
fn test_raw_string_in_match_expression() {
    let input = r#"
match api_route {
    request.uri.path ~ r"^/api/v1(?:/|$)"
}
"#;
    let config = Config::from_str(input).expect("raw string in match should parse");
    let mb = config.find_match_blocks()[0];
    if let Operand::String(s, _) = &mb.expr[0].right {
        assert_eq!(s, "^/api/v1(?:/|$)");
    } else {
        panic!("Expected string operand");
    }
}

#[test]
fn test_raw_string_not_interpolated() {
    // Raw strings should NOT process {{interpolation}}.
    let input = r#"directive r"{{env.HOST}}""#;
    let config = Config::from_str(input).expect("raw string should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("{{env.HOST}}"));
}

#[test]
fn test_escaped_dollar_in_quoted_string() {
    let input = r#"directive "\$""#;
    assert_eq!(
        error_kind(input),
        ParseErrorKind::InvalidEscapeSequence(Some('$'))
    );
}

#[test]
fn test_line_continuation_basic() {
    let input = "directive foo \\\n    bar";
    eprintln!("input bytes: {:?}", input.as_bytes());
    let config = Config::from_str(input).expect("line continuation should parse");
    let d = config.find_directives("directive")[0];
    eprintln!("args={:?}", d.args);
    assert_eq!(d.get_string_arg(0), Some("foo"));
    assert_eq!(d.get_string_arg(1), Some("bar"));
}

#[test]
fn test_line_continuation_with_comment() {
    let input = "directive foo \\ # comment\n    bar";
    let config = Config::from_str(input).expect("line continuation with comment should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("foo"));
    assert_eq!(d.get_string_arg(1), Some("bar"));
}

#[test]
fn test_line_continuation_multiple() {
    let input = "directive \\\n    foo \\\n    bar";
    let config = Config::from_str(input).expect("multiple line continuations should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("foo"));
    assert_eq!(d.get_string_arg(1), Some("bar"));
}

#[test]
fn test_line_continuation_in_block() {
    let input = "example.com {\n    root /var/www \\\n        html\n}";
    let config = Config::from_str(input).expect("line continuation in block should parse");
    let hb = config.find_host_blocks()[0];
    assert_eq!(hb.block.find_directives("root").len(), 1);
}

#[test]
fn test_backslash_in_bare_string_no_continuation() {
    // `\` followed by a non-newline char is just a bare string character.
    let input = r"directive foo\bar";
    let config = Config::from_str(input).expect("backslash in bare string should parse");
    let d = config.find_directives("directive")[0];
    assert_eq!(d.get_string_arg(0), Some("foo\\bar"));
}

#[test]
fn test_stray_closing_curly_brace() {
    let input = r"directive foo }";
    let kind = ParseErrorKind::ExpectedStatement {
        found: TokenKind::RBrace,
    };
    assert_eq!(error_kind(input), kind);
}

#[test]
fn test_http_ip_port() {
    let input = r"http 127.0.0.1:18081 {
    root /var/www/html
}";
    let config = Config::from_str(input).expect("http ip port should parse");
    let host_blocks = config.find_host_blocks();
    assert_eq!(host_blocks.len(), 1);
    let host_block = &host_blocks[0];
    let host_patterns = host_block.get_host_patterns();
    assert_eq!(host_patterns.len(), 1);
    assert_eq!(host_patterns[0], "http 127.0.0.1:18081");
}

#[test]
fn test_http_ip_port_multi() {
    let input = r"http 127.0.0.1:18081, http 10.0.0.1:18081 {
    root /var/www/html
}";
    let config = Config::from_str(input).expect("http ip port should parse");
    let host_blocks = config.find_host_blocks();
    assert_eq!(host_blocks.len(), 1);
    let host_block = &host_blocks[0];
    let host_patterns = host_block.get_host_patterns();
    assert_eq!(host_patterns.len(), 2);
    assert_eq!(host_patterns[0], "http 127.0.0.1:18081");
    assert_eq!(host_patterns[1], "http 10.0.0.1:18081");
}

#[test]
fn test_jammed_ip_addresses() {
    let input = r"example.com {
    ip 127.0.0.1 ::1 192.168.1.0/24
}";
    let config = Config::from_str(input).expect("config should parse");
    let host_blocks = config.find_host_blocks();
    assert_eq!(host_blocks.len(), 1);
    let host_block = &host_blocks[0];
    let ip = host_block
        .block
        .statements
        .first()
        .expect("expected a statement");
    let Statement::Directive(directive) = &ip.statement else {
        panic!("expected a directive, got {ip:?}");
    };
    assert_eq!(directive.name, "ip");
    assert_eq!(directive.args.len(), 3);
    assert_eq!(directive.args[0].as_str(), Some("127.0.0.1"));
    assert_eq!(directive.args[1].as_str(), Some("::1"));
    assert_eq!(directive.args[2].as_str(), Some("192.168.1.0/24"));
}

// Requirement: every host of a list is read as if it was alone.
#[test]
fn hosts_in_a_list_are_read_like_single_hosts() {
    let names = [
        "localhost",
        "app.test",
        "1.example",
        "*",
        "*.app.test",
        "127.0.0.1",
        "[::1]",
        "[2001:db8::1]",
        "[fe80::a]",
    ];
    let hosts: Vec<String> = names
        .iter()
        .flat_map(|name| [name.to_string(), format!("{name}:82")])
        .collect();
    let read = |text: &str| {
        let config = Config::from_str(&format!("{text} {{\n}}\n"));
        let config = config.unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(config.statements.len(), 1, "{text}");
        let hosts = config.find_host_blocks()[0].hosts.iter();
        let hosts = hosts.map(|host| (host.labels.clone(), host.port, host.as_full_str()));
        hosts.collect::<Vec<_>>()
    };
    for host in &hosts {
        let alone = read(host);
        assert_eq!(alone.len(), 1, "{host}");
        assert_eq!(alone[0].2, host.replace(['[', ']'], ""), "{host}");
    }
    for first in &hosts {
        for second in &hosts {
            for third in &hosts {
                for separator in [", ", ",", ",\n", " , "] {
                    let text = [first.as_str(), second, third].join(separator);
                    let expected: Vec<_> = [first, second, third]
                        .into_iter()
                        .flat_map(|host| read(host))
                        .collect();
                    assert_eq!(read(&text), expected, "{text}");
                }
            }
        }
    }
}

#[test]
fn a_protocol_is_for_one_host_of_a_list() {
    let config = Config::from_str("http localhost:80, tcp 127.0.0.1, http [::1]:80, a {\n}\n");
    let config = config.unwrap();
    let hosts: Vec<_> = config.find_host_blocks()[0]
        .hosts
        .iter()
        .map(super::ast::HostPattern::as_full_str)
        .collect();
    assert_eq!(
        hosts,
        ["http localhost:80", "tcp 127.0.0.1", "http ::1:80", "a"]
    );
}

// Requirement: a value keeps each of its characters, also after a backslash at its start.
#[test]
fn a_backslash_at_the_start_of_a_value_stays() {
    for value in [r"\srv\www", r"\\server\share", r"\ab", r"\a", r"\", r"\é"] {
        for text in [format!("root {value}"), format!("root {value} other")] {
            let config = Config::from_str(&text).unwrap();
            let args = &config.find_directives("root")[0].args;
            assert_eq!(args[0].as_str(), Some(value), "{text}");
        }
    }
}

// Requirement: a comment between the hosts of a list changes nothing, and it is kept.
#[test]
fn comments_between_the_hosts_of_a_list() {
    let expected = Config::from_str("a.test, [::1]:80, b.test {\n}\n").unwrap();
    for text in [
        "a.test, # one\n[::1]:80, # two\nb.test {\n}\n",
        "a.test, # one\n# two\n[::1]:80, b.test {\n}\n",
        "a.test,\n# one\n[::1]:80,\n\n# two\nb.test {\n}\n",
    ] {
        let config = Config::from_str(text).unwrap();
        let [comments @ .., host_block] = config.statements.as_slice() else {
            panic!("no statement in {text}");
        };
        let without_comments = Config {
            statements: vec![host_block.clone()],
        };
        assert_equal_except_layout(&without_comments, &expected, text);
        let comments: Vec<_> = comments
            .iter()
            .map(|comment| {
                let Statement::Comment(comment, _) = &comment.statement else {
                    panic!("{comment:?} in {text}");
                };
                comment.as_str()
            })
            .collect();
        assert_eq!(comments, ["# one", "# two"], "{text}");
    }
}

// Requirement: a comma at the start of a line is not ignored, as the end of the line before it
// already ended the statement.
#[test]
fn a_line_does_not_start_with_a_comma() {
    for text in [
        "a.test\n, b.test { }",
        "a.test # one\n    , b.test { }",
        "a.test,\n, b.test { }",
        "a 1\n, 2",
        "a 1\r\n, 2",
        ", a 1",
        "# a\n, b 1",
    ] {
        let error = Config::from_str(text).unwrap_err();
        assert_eq!(error.kind, ParseErrorKind::CommaAtLineStart, "{text}");
    }
    for text in ["a.test,\nb.test { }", "a 1 \\\n, 2", "a 1 , 2"] {
        assert!(Config::from_str(text).is_ok(), "{text}");
    }
}

// Requirement: files with Windows line ends mean the same as others.
#[test]
fn a_backslash_joins_lines_with_windows_line_ends() {
    let text = "a 1 \\\n    2 \\ # why\n    www\nb\n";
    let config = Config::from_str(text).unwrap();
    assert_eq!(config.find_directives("a")[0].args.len(), 3);
    for line_end in ["\r\n", "\r"] {
        let text = text.replace('\n', line_end);
        assert_equal_except_layout(&Config::from_str(&text).unwrap(), &config, &text);
    }
}

// Requirement: a comment without a comma ends a directive before a host block.
#[test]
fn a_comment_after_a_directive_is_not_in_a_list_of_hosts() {
    let config = Config::from_str("log true # on\na.test {\n}\n").unwrap();
    assert_eq!(config.find_directives("log").len(), 1);
    let host_blocks = config.find_host_blocks();
    assert_eq!(host_blocks[0].get_host_patterns(), ["a.test"]);
}

fn values(text: &str) -> Vec<String> {
    let config = Config::from_str(&format!("x {{\n{text}\n}}\n")).unwrap();
    let statements = &config.find_host_blocks()[0].block.statements;
    assert_eq!(statements.len(), 1, "{statements:?}");
    let Statement::Directive(directive) = &statements[0].statement else {
        panic!("no directive: {statements:?}");
    };
    directive.args.iter().map(ToString::to_string).collect()
}

// Requirement: whitespace ends a value, whatever the value ends with.
#[test]
fn whitespace_separates_values() {
    for (text, expected) in [
        ("allow [::1] 192.0.2.1", &["\"[::1]\"", "\"192.0.2.1\""][..]),
        ("allow [::1] 5", &["\"[::1]\"", "5"]),
        ("allow [::1] [::2]:80", &["\"[::1]\"", "\"[::2]:80\""]),
        ("proxy http://[::1]:80 b", &["\"http://[::1]:80\"", "\"b\""]),
        ("proxy a [b]", &["\"a\"", "\"[b]\""]),
        ("proxy {{a.b}} c", &["\"{{a.b}}\"", "\"c\""]),
        ("size 3 .5", &["3", "\".5\""]),
        ("size 10 .5.x", &["10", "\".5.x\""]),
    ] {
        assert_eq!(values(text), expected, "{text}");
    }
}

// Requirement: a value without whitespace in it is read as it is written.
#[test]
fn brackets_are_part_of_a_value() {
    for value in [
        "http://[::1]/path",
        "http://[::1]:80/path",
        "http://[2001:db8::1]:80/a[b]c[d]",
        "[::1]/128",
        "[1+5]",
        "+1.2.3",
    ] {
        assert_eq!(values(&format!("x {value}")), [format!("{value:?}")]);
    }
}

// Requirement: a value that is not complete or not separate from the next one is refused.
#[test]
fn values_that_are_not_clear_are_refused() {
    for text in [
        "x [::1",
        "x [::1\n",
        "x [::1 ::2]",
        "x [::1, ::2]",
        "x [::1 # comment\n]",
        "x [a;b]",
        "x [a[b]]",
    ] {
        assert_eq!(
            error_kind(text),
            ParseErrorKind::UnterminatedBracket,
            "{text}"
        );
    }
    for text in ["x {{a.b}}c", "x {{a.b}}/c"] {
        assert_eq!(
            error_kind(text),
            ParseErrorKind::ValuesNotSeparated,
            "{text}"
        );
    }
}

// Requirement: no part of a file is left out without an error.
#[test]
fn text_that_cannot_be_read_is_refused() {
    for (text, message) in [
        ("_admin on", "Unexpected character '_'"),
        ("a.test {\n    /srv\n}\n", "Unexpected character '/'"),
        (":8080 {\n}\n", "Unexpected character ':'"),
        ("a.test {\n    john.doe on\n}\n", "after the name `john`"),
        ("a.test {\n    a:b\n}\n", "after the name `a`"),
        ("root \"/srv", "no closing quote"),
        ("root r\"/srv", "no closing quote"),
        ("a on\n\u{feff}b on", "Unexpected character '\\u{feff}'"),
    ] {
        let error = Config::from_str(text).unwrap_err().to_string();
        assert!(error.contains(message), "{text}: {error}");
    }
}

#[test]
fn a_byte_order_mark_at_the_start_is_skipped() {
    let config = Config::from_str("\u{feff}root /srv").unwrap();
    assert_eq!(config.find_directives("root").len(), 1);
}

// Requirement: deeply nested blocks are an error, not the end of the process.
#[test]
fn deeply_nested_blocks_are_refused() {
    for opening in ["a {", "{", "snippet a {", "a.test {"] {
        let nested = |depth: usize| {
            let first = opening.to_owned();
            let inner = "a {".repeat(depth - 1);
            Config::from_str(&format!("{first}{inner}{}", "} ".repeat(depth)))
        };
        let config = nested(MAX_BLOCK_DEPTH).unwrap();
        assert_eq!(config, config.clone());
        assert!(format!("{config}{config:?}").contains('a'));
        for depth in [MAX_BLOCK_DEPTH + 1, 200_000] {
            let error = nested(depth).unwrap_err().to_string();
            assert!(error.contains("nested deeper"), "{error}");
        }
    }
}

// Requirement: a configuration that is written as text and read again is the same.
#[test]
fn a_block_after_a_directive_stays_its_own_statement() {
    let config = Config::from_str("a 1; { b 2; { c 3 } }").unwrap();
    let text = "a 1;\n\n{\n    b 2;\n    {\n        c 3\n    }\n}";
    assert_eq!(config.to_string(), text);
    assert_eq!(Config::from_str(text).unwrap().to_string(), text);
}

#[test]
fn written_text_reads_back_equal() {
    let texts = [
        "# one\na 1 -2 1.0 -0.5 true # two\n# three",
        "a \"it's\" \"line\\nnext\\ttab\\r\" \"quote \\\" \\\\\" \"\u{7f}\u{0}\u{ad}\"",
        "a \"it's {{b.c}} \\\" \\\\ \\n\" {{d}}",
        "a r\"{{not.a.variable}}\" r\"\\d+\" r\"{{two\n  lines\"",
        "snippet a {\n b\n snippet c {\n d {\n e r\"{{x\n y\"\n }\n }\n}",
        "{\n a {\n # b\n c 1 # d\n }\n}",
        "match a {\n b.c == \"it's\"\n b ~ r\"^\\d{{2}}\"\n 1.0 != 2\n \"en\" in d\n} # e",
        "http a.test:80, *.b.test, [::1]:81, 127.0.0.1, * {\n a\n} # b",
    ];
    for text in texts {
        let config = Config::from_str(text).unwrap();
        let written = config.to_string();
        let again = Config::from_str(&written).unwrap_or_else(|error| panic!("{error}: {written}"));
        assert_eq!(again.statements.len(), config.statements.len(), "{written}");
        assert_eq!(again.to_string(), written);
        assert_equal_except_layout(&again, &config, &written);
    }
}

/// Each text of up to `length` characters that braces, quotes and escapes can make ambiguous.
fn ambiguous_texts(length: usize) -> Vec<String> {
    let mut longest = vec![String::new()];
    let mut texts = longest.clone();
    for _ in 0..length {
        longest = longest
            .iter()
            .flat_map(|text| ['{', '}', '"', '\\', 'a', '.'].map(|next| format!("{text}{next}")))
            .collect();
        texts.extend_from_slice(&longest);
    }
    texts
}

// Requirement: `\{` in a quoted string is a brace that starts no variable (section 5.1).
#[test]
fn an_escaped_brace_starts_no_variable() {
    let text = |text: &str| StringPart::Literal(text.to_string());
    let variable = |name: &str| StringPart::Expression(vec![name.to_string()]);
    for (source, expected) in [
        (r#""\{{a}} \"b\"""#, vec![text("{{a}} \"b\"")]),
        (r#""{\{a}}""#, vec![text("{{a}}")]),
        (r#""\{\{a}}""#, vec![text("{{a}}")]),
        (r#""\{ {""#, vec![text("{ {")]),
        (r#""\{{{a}}""#, vec![text("{"), variable("a")]),
        (r#""{{a}}\{{b}}""#, vec![variable("a"), text("{{b}}")]),
        (r#""é\{{b}}{{a}}""#, vec![text("é{{b}}"), variable("a")]),
    ] {
        let config = Config::from_str(&format!("x {source}")).unwrap();
        let value = &config.find_directives("x")[0].args[0];
        let parts = value.as_interpolated_string().map_or_else(
            || vec![StringPart::Literal(value.as_str().unwrap().to_string())],
            <[StringPart]>::to_vec,
        );
        assert_eq!(parts, expected, "{source}");
    }
    let error = Config::from_str(r#"x "{{a""#).unwrap_err().to_string();
    assert!(error.contains(r#"write "\{{" in quotes"#), "{error}");
    let error = Config::from_str(r#"x "{{}}""#).unwrap_err().to_string();
    assert!(error.contains(r#"write "\{{" in quotes"#), "{error}");
}

// Requirement: in a condition, only a whole text in braces is a variable, and `\{` prevents it.
#[test]
fn an_operand_is_a_variable_or_text() {
    for (source, is_variable) in [
        (r#""{{b.c}}""#, true),
        (r#""{{ b.c }}""#, true),
        (r#"r"{{b.c}}""#, true),
        (r#""\{{b.c}}""#, false),
        (r#""{{b}}""#, false),
        (r#""^\\d{{2}}$""#, false),
        (r#""x{{b.c}}""#, false),
    ] {
        let config = Config::from_str(&format!("match a {{ x == {source} }}")).unwrap();
        let operand = &config.find_match_blocks()[0].expr[0].right;
        assert_eq!(
            matches!(operand, Operand::Placeholder(path, _) if path == &["b", "c"]),
            is_variable,
            "{source}"
        );
        assert_eq!(operand.as_str().is_none(), is_variable, "{source}");
        let written = config.to_string();
        assert_equal_except_layout(&Config::from_str(&written).unwrap(), &config, &written);
    }
    let name = "b..c".to_string();
    assert_eq!(
        error_kind("match a { x == \"{{b..c}}\" }"),
        ParseErrorKind::EmptyVariablePart { name }
    );
}

// Requirement: only a number that a file can have (section 5.2) can be in a configuration.
#[test]
fn a_decimal_number_is_finite() {
    for number in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        assert_eq!(FiniteFloat::new(number), None, "{number}");
    }
    let span = crate::Span { line: 1, column: 1 };
    for number in [0.0, -0.0, 1.5, f64::MAX, f64::MIN_POSITIVE] {
        let number = FiniteFloat::new(number).unwrap();
        let config = Config::from_str(&format!("a {}", Value::Float(number, span))).unwrap();
        let read = config.find_directives("a")[0].args[0].as_f64().unwrap();
        assert_eq!(read.to_bits(), number.get().to_bits());
    }
}

// Requirement: each text can be written, whatever braces and quotes it has.
#[test]
fn each_text_reads_back_equal() {
    let span = crate::Span { line: 1, column: 1 };
    let directive = |args| {
        Statement::Directive(Directive {
            name: "x".to_string(),
            args,
            block: None,
            span,
        })
    };
    let assert_reads_back = |statements: Vec<Statement>| {
        let config = Config {
            statements: statements.into_iter().map(ListedStatement::from).collect(),
        };
        let written = config.to_string();
        let again = Config::from_str(&written).unwrap_or_else(|error| panic!("{error}: {written}"));
        assert_equal_except_layout(&again, &config, &written);
    };

    let texts = ambiguous_texts(5);
    assert_eq!(texts.len(), 9331);
    let values = texts.iter().map(|text| Value::String(text.clone(), span));
    assert_reads_back(vec![directive(values.collect())]);
    // Text around a dotted name, which could be a variable of a condition.
    let operands = texts
        .iter()
        .flat_map(|text| [text.clone(), format!("{{{{a.b{text}")]);
    let expr = operands.map(|text| MatcherExpression {
        left: Operand::String(text, span),
        op: Operator::Eq,
        right: Operand::Integer(1, span),
        span,
    });
    assert_reads_back(vec![Statement::MatchBlock(MatchBlock {
        matcher: "a".to_string(),
        expr: expr.collect(),
        span,
    })]);

    let mut short_texts = ambiguous_texts(3);
    short_texts.retain(|text| !text.is_empty());
    let mut values = Vec::new();
    for before in &short_texts {
        for after in &short_texts {
            let parts = vec![
                StringPart::Literal(before.clone()),
                StringPart::Expression(vec!["a".to_string()]),
                StringPart::Literal(after.clone()),
            ];
            values.push(Value::InterpolatedString(parts, span));
        }
    }
    assert_reads_back(vec![directive(values)]);
}

fn assert_equal_except_layout(one: &Config, other: &Config, text: &str) {
    assert!(
        one.clone().is_equal_except_layout(other.clone()),
        "{text}\n{one:?}\n{other:?}"
    );
}

// Requirement: configurations are compared without their layout only where this is asked for.
#[test]
fn only_the_layout_is_left_out_of_a_comparison() {
    let text = "a.test, http b {\n x 1 1.5 true \"t\" \"{{v}}\" { y } # c\n}\n# d\n{ z }\n\
                match m {\n v == \"t\"\n 1 != 1.5\n}\nsnippet s { w }";
    let config = Config::from_str(text).unwrap();
    let other_layout = Config::from_str(&text.replace('\n', "\n\n\n ")).unwrap();
    assert_ne!(config, other_layout);
    assert_equal_except_layout(&config, &other_layout, text);
    for (part, other) in [
        ("a.test", "c.test"),
        ("http b", "tcp b"),
        ("x 1 ", "x 2 "),
        ("1.5 true", "2.5 true"),
        ("true", "false"),
        ("\"t\" \"", "\"u\" \""),
        ("{{v}}", "{{w}}"),
        ("{ y }", "{ x }"),
        ("# c", "# e"),
        ("# d", "# e"),
        ("{ z }", "{ x }"),
        ("match m", "match n"),
        ("==", "!="),
        ("1 != 1.5", "1 != 2.5"),
        ("snippet s", "snippet t"),
        ("{ w }", "{ x }"),
    ] {
        let changed = Config::from_str(&text.replacen(part, other, 1)).unwrap();
        assert!(!changed.is_equal_except_layout(config.clone()), "{part}");
    }
}

#[test]
fn errors_at_different_positions_are_not_equal() {
    let first = Config::from_str("_a").unwrap_err();
    let second = Config::from_str("\n_a").unwrap_err();
    assert_eq!(first.kind, second.kind);
    assert_ne!(first, second);
}

#[test]
fn a_comment_ends_before_all_carriage_returns() {
    let config = Config::from_str("# a\r\r\nb # c \r\r").unwrap();
    assert_eq!(config.to_string(), "# a\n\nb # c ");
}

// Requirement: a line ends with LF, CR LF or CR alone (sections 2.2 and 9.1), and no text after
// a comment is lost.
#[test]
fn each_kind_of_line_end_ends_a_line() {
    let text = "# a\nroot /x # b\n\n\nx \"c\nd\" r\"e\nf\" \\ # g\n 1\ny";
    let expected = Config::from_str(text).unwrap();
    assert_eq!(expected.find_directives("root").len(), 1);
    for line_end in ["\r\n", "\r"] {
        // The line ends in strings are a part of their values.
        let with_line_end = |text: &str| text.replace('\n', line_end);
        let config = Config::from_str(&with_line_end(text)).unwrap();
        assert_eq!(
            config
                .to_string()
                .replace("\\r\\n", "\\n")
                .replace("\\r", "\\n"),
            expected.to_string()
        );
        assert_eq!(
            blank_lines_of(&config.statements),
            blank_lines_of(&expected.statements)
        );
        let error = Config::from_str(&with_line_end(&format!("{text}\n  _z"))).unwrap_err();
        assert_eq!(
            (error.span.line, error.span.column),
            (10, 3),
            "{line_end:?}"
        );
    }
}

fn blank_lines_of(statements: &[ListedStatement]) -> Vec<usize> {
    let blank_lines = statements.iter().map(|listed| listed.blank_lines_before);
    blank_lines.collect()
}

// Requirement: blank lines are counted for the statement after them, with each kind of line end.
#[test]
fn blank_lines_are_counted() {
    for (text, expected) in [
        ("a\n\n\nb\nc", [0, 2, 0]),
        ("a\r\n\r\nb\r\nc", [0, 1, 0]),
        ("a.test, b.test, c.test {\n}\n\nb\nc", [0, 1, 0]),
    ] {
        let config = Config::from_str(text).unwrap();
        assert_eq!(blank_lines_of(&config.statements), expected, "{text:?}");
    }
    let config = Config::from_str("# a\r\nb # c\r\n").unwrap();
    assert_eq!(config.to_string(), "# a\n\nb # c");
}

// Requirement: the time to read a file grows with its length, not with its square, which would
// take minutes here.
#[test]
fn many_statements_are_read_in_time() {
    for part in [
        "a\n", "a;", "a [b]\n", "a 1\n", "# a\n", "a # b\n", "a \\\n",
    ] {
        let text = part.repeat(200_000);
        assert!(Config::from_str(&text).is_ok(), "{part:?}");
    }
    // The list of hosts has no block.
    let kind = ParseErrorKind::TextAfterDirectiveName {
        name: "a".to_string(),
    };
    assert_eq!(error_kind(&"a.test, ".repeat(200_000)), kind);
}

#[test]
fn numbers_are_read_exactly() {
    let smallest = "a -9223372036854775808";
    let config = Config::from_str(smallest).unwrap();
    assert_eq!(
        config.find_directives("a")[0].args[0].as_i64(),
        Some(i64::MIN)
    );
    for (text, expected) in [
        ("0.3", 0.3),
        ("-0.7", -0.7),
        ("+1.005", 1.005),
        ("2.236067977499789696409173", 2.236_067_977_499_79),
        ("9223372036854775808.5", 9_223_372_036_854_775_808.0),
    ] {
        let config = Config::from_str(&format!("a {text}")).unwrap();
        let number = config.find_directives("a")[0].args[0].as_f64();
        assert_eq!(number, Some(expected), "{text}");
    }
    for text in ["1.", "9223372036854775808", "-9223372036854775809"] {
        let kind = error_kind(&format!("a {text}"));
        assert_eq!(kind, ParseErrorKind::InvalidNumber, "{text}");
    }
}

#[test]
fn no_part_of_a_host_is_lost() {
    let hosts = |text: &str| {
        let config = Config::from_str(text).unwrap();
        config.find_host_blocks()[0].get_host_patterns()
    };
    assert_eq!(hosts("http a b.example { }"), ["http a", "b.example"]);
    assert_eq!(hosts("http a:80 b { }"), ["http a:80", "b"]);
    assert_eq!(hosts("http true { }"), ["http true"]);
    for (text, kind) in [
        ("a:80.b { }", ParseErrorKind::InvalidPort),
        ("a.b:+80 { }", ParseErrorKind::InvalidPort),
        ("127.0.0.1:+80 { }", ParseErrorKind::InvalidPort),
        ("[::1]:+80 { }", ParseErrorKind::InvalidPort),
        ("*:-1 { }", ParseErrorKind::InvalidPort),
        ("a.b: { }", ParseErrorKind::InvalidPort),
        ("http . { }", ParseErrorKind::InvalidHost),
        ("http .example { }", ParseErrorKind::InvalidHost),
        ("[] { }", ParseErrorKind::InvalidIpv6Address),
        ("[example] { }", ParseErrorKind::InvalidIpv6Address),
        ("[127.0.0.1] { }", ParseErrorKind::InvalidIpv6Address),
    ] {
        assert_eq!(error_kind(text), kind, "{text}");
    }
}

// Requirement: each label of a host and each part of the name of a variable has at least one
// character (sections 4.2 and 6). A dot at the end of a host name is allowed.
#[test]
fn two_dots_in_a_row_are_refused() {
    for host in [
        "a..example.com",
        "a.example.com..",
        "127.0..0.1",
        "*..example.com",
    ] {
        for text in [
            format!("{host} {{ }}"),
            format!("a.test, http {host}:80 {{ }}"),
        ] {
            let host = host.to_string();
            assert_eq!(
                error_kind(&text),
                ParseErrorKind::EmptyHostLabel { host },
                "{text}"
            );
        }
    }
    for (host, expected) in [
        ("example.com.", "example.com"),
        ("example.com.:80", "example.com:80"),
        ("http localhost.", "http localhost"),
        ("127.0.0.1.", "127.0.0.1"),
    ] {
        let config = Config::from_str(&format!("{host} {{ }}")).unwrap();
        assert_eq!(config.find_host_blocks()[0].get_host_patterns(), [expected]);
    }
    let config = Config::from_str("http. a.test { }").unwrap();
    let hosts = config.find_host_blocks()[0].get_host_patterns();
    assert_eq!(hosts, ["http. a.test"]);
    for name in ["request..path", "request.path.", "request."] {
        for text in [
            format!("match a {{ {name} == b }}"),
            format!("a {{{{{name}}}}}"),
            format!("a \"b {{{{ {name} }}}} c\""),
        ] {
            let name = name.to_string();
            assert_eq!(
                error_kind(&text),
                ParseErrorKind::EmptyVariablePart { name },
                "{text}"
            );
        }
    }
}

// Requirement: the name of a variable starts with an identifier, and the other parts have any
// characters of text (section 6).
#[test]
fn a_variable_name_starts_with_an_identifier() {
    for name in ["*", "*.a", "9a.b", "_a", "$a", "a*", "a/b.c", "1", "b c"] {
        Config::from_str(&format!("a {{{{{name}}}}}")).unwrap_err();
        let text = format!("a \"b {{{{ {name} }}}} c\"");
        let name = name.to_string();
        let kind = ParseErrorKind::InvalidVariableName { name };
        assert_eq!(error_kind(&text), kind, "{text}");
    }
    for name in ["a", "a-b_1", "env.*", "request.header.x/y", "größe"] {
        for text in [format!("a {{{{{name}}}}}"), format!("a \"{{{{{name}}}}}\"")] {
            Config::from_str(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
        }
    }
    // In a condition, other text in braces is text.
    let config = Config::from_str("match a { b.c == \"{{1.5}}\" }").unwrap();
    std::assert_matches!(
        &config.find_match_blocks()[0].expr[0].right,
        Operand::String(text, _) if text == "{{1.5}}"
    );
}

// Requirement: a label of a host has only ASCII characters (section 4.2), as clients send other
// names in their `xn--` form. Other names can have any letters (section 2.1).
#[test]
fn a_host_name_that_is_not_ascii_is_refused() {
    for host in [
        "münchen.example",
        "*.münchen.example",
        "a.例え",
        "a.b½",
        "a.☃",
    ] {
        for text in [format!("http {host} {{ }}"), format!("a, {host}:80 {{ }}")] {
            let host = host.to_string();
            let kind = ParseErrorKind::NonAsciiHost { host };
            assert_eq!(error_kind(&text), kind, "{text}");
        }
    }
    let error = Config::from_str("bücher.example { }").unwrap_err();
    assert!(error.to_string().contains("`xn--` form"), "{error}");

    let text = "xn--bcher-kva.example {\n größe ñandú {{env.größe}}\n}\n\
                match größe {\n größe.é == größe\n}\nsnippet größe { }";
    let config = Config::from_str(text).unwrap();
    let block = &config.find_host_blocks()[0].block;
    let directive = block.find_directive("größe").unwrap();
    assert_eq!(directive.get_string_arg(0), Some("ñandú"));
    assert_eq!(config.find_match_blocks()[0].matcher, "größe");
}

// Requirement: a `*` is the whole name of a host or its whole first label (section 4.2). The
// server has no other patterns.
#[test]
fn a_wildcard_is_only_the_first_label() {
    for host in [
        "a.*.b", "a.*", "*.*", "*.*.a", "www*.a", "*www.a", "**", "1.*.0.1",
    ] {
        for text in [
            format!("http {host} {{ }}"),
            format!("b.test, tcp {host}:80 {{ }}"),
        ] {
            let host = host.to_string();
            let kind = ParseErrorKind::MisplacedWildcard { host };
            assert_eq!(error_kind(&text), kind, "{text}");
        }
    }
    for host in ["*", "*:80", "*.a", "*.a.b:80", "tcp *"] {
        let config = Config::from_str(&format!("{host} {{ }}")).unwrap();
        assert_eq!(config.find_host_blocks()[0].get_host_patterns(), [host]);
    }
}

// Requirement: an `include` or `use` ends at the end of its line. A global block after it is not a
// part of it, and the path is no host.
#[test]
fn an_include_ends_at_the_end_of_its_line() {
    for include in [
        "include a.conf",
        "include \"a.conf\"",
        "include \\\n    a.conf",
        "include a.conf # why",
        "use common",
    ] {
        for between in ["\n", "\n\n# next\n", "\r\n"] {
            let text = format!("{include}{between}{{\n    root /b\n}}\n");
            let config = Config::from_str(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
            let written = Config::from_str(&config.to_string()).unwrap();
            for config in [&config, &written] {
                let directives = config.find_directives("root");
                assert!(directives.is_empty(), "{text}");
                let [first, .., last] = config.statements.as_slice() else {
                    panic!("{text}: {config:?}");
                };
                let (Statement::Directive(directive), Statement::GlobalBlock(block)) =
                    (&first.statement, &last.statement)
                else {
                    panic!("{text}: {config:?}");
                };
                assert_eq!(directive.block, None, "{text}");
                assert_eq!(block.statements.len(), 1, "{text}");
            }
        }
    }
    for text in [
        "include a.conf {\n}",
        "include \"a.conf\" { }",
        "a { use b { } }",
    ] {
        let error = Config::from_str(text).unwrap_err();
        assert_matches!(
            error.kind,
            ParseErrorKind::BlockAfterInclude { .. },
            "{text}"
        );
    }
    // These are hosts.
    for text in [
        "include { }",
        "include, b { }",
        "include:80 { }",
        "use.example { }",
    ] {
        let config = Config::from_str(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(config.find_host_blocks().len(), 1, "{text}");
    }
}

#[test]
fn a_semicolon_ends_the_directive_before_a_host() {
    for text in [
        "include conf.d/a.conf; example.com { }",
        "a; example.com { }",
        "a 1; example.com { }",
    ] {
        let config = Config::from_str(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(config.statements.len(), 2, "{text}");
        assert_eq!(
            config.find_host_blocks()[0].get_host_patterns(),
            ["example.com"],
            "{text}"
        );
    }
}

#[test]
fn comments_can_stand_after_any_brace_or_semicolon() {
    let text = "{ # 1
    a 1; # 2

    # 3

    b { # 4
        c 1
    }
} # 5
# 6

example.com, # 7
example.org { # 8
}
match x { # 9
    a == 1; # 10
    # 11
}
";
    let expected = "{
    # 1
    a 1 # 2
    # 3
    b {
        # 4
        c 1
    }
} # 5

# 6

# 7

example.com, example.org {
    # 8
}

# 9

# 10

# 11

match x {
    a == 1
}";
    let config = Config::from_str(text).unwrap();
    assert_eq!(config.to_string(), expected);
    let blank_lines = blank_lines_of(&config.statements);
    assert_eq!(blank_lines, [0, 0, 1, 0, 0, 0, 0, 0]);
    let Statement::GlobalBlock(block) = &config.statements[0].statement else {
        panic!("no global block");
    };
    assert_eq!(blank_lines_of(&block.statements), [0, 0, 1, 1]);
}

#[test]
fn hosts_can_start_with_digits() {
    for host in [
        "1and1.example",
        "3com",
        "0.pool.example:81",
        "2true.example",
    ] {
        let config = Config::from_str(&format!("{host}, http {host} {{ }}")).unwrap();
        assert_eq!(
            config.find_host_blocks()[0].get_host_patterns(),
            [host.to_string(), format!("http {host}")]
        );
    }
    for (text, kind) in [
        ("tcp[::1] { }", ParseErrorKind::HostsNotSeparated),
        ("a:80[::1] { }", ParseErrorKind::HostsNotSeparated),
        ("a.b[::1] { }", ParseErrorKind::HostsNotSeparated),
        ("a/b { }", ParseErrorKind::InvalidHost),
    ] {
        assert_eq!(error_kind(text), kind, "{text}");
    }
}

// Requirement: the settings of a block apply only to the hosts that are written for it.
#[test]
fn a_directive_is_not_a_host_of_the_block_on_the_next_line() {
    for directive in [
        "include /etc/ferric/a.conf",
        "include conf.d/a.conf",
        "include a.conf b.conf # comment",
        "enabled;",
        "enabled true",
        "number 5",
    ] {
        for host in ["example.com", "*", "http example.com:80", "[::1]:80"] {
            let text = format!("{directive}\n\n{host} {{\n}}\n");
            let config = Config::from_str(&text).unwrap_or_else(|error| panic!("{text}: {error}"));
            assert_eq!(config.statements.len(), 2, "{text}");
            assert_eq!(
                config.find_host_blocks()[0].get_host_patterns(),
                [host.replace(['[', ']'], "")],
                "{text}"
            );
        }
    }
    let kind = ParseErrorKind::TextAfterDirectiveName {
        name: "a".to_string(),
    };
    assert_eq!(error_kind("a.example\nb.example { }"), kind);
    let hosts = Config::from_str("a.example,\nb.example,c.example\n{ }").unwrap();
    assert_eq!(
        hosts.find_host_blocks()[0].get_host_patterns(),
        ["a.example", "b.example", "c.example"]
    );
}

// Requirement: a host whose comma is missing never loses the settings of its block without an
// error.
#[test]
fn a_name_alone_before_a_host_block_is_refused() {
    for text in [
        "localhost\nexample.com { }",
        "localhost\n\n# Main site\nexample.com { }",
        "localhost # local\n*:8080 { }",
        "a 1\nlocalhost\n[::1] { }",
        "localhost\nhttp example.com { }",
    ] {
        let error = Config::from_str(text).unwrap_err();
        let kind = ParseErrorKind::NameBeforeHostBlock {
            name: "localhost".to_string(),
        };
        assert_eq!(error.kind, kind, "{text}");
        assert!(error.to_string().contains("`localhost,`"), "{error}");
    }
    for text in ["localhost, a.example\nexample.com { }", "root, /srv"] {
        let error = Config::from_str(text).unwrap_err();
        assert_matches!(
            error.kind,
            ParseErrorKind::CommaAfterDirectiveName { .. },
            "{text}"
        );
    }
    for (text, hosts) in [
        ("localhost,\nexample.com { }", 2),
        ("enabled;\nexample.com { }", 1),
        ("enabled # comment\n; example.com { }", 1),
        ("enabled; # comment\n# comment\nexample.com { }", 1),
        ("enabled\nmatch a { }\nexample.com { }", 1),
        ("enabled\n\"a\" { b }\nexample.com { }", 1),
    ] {
        let config = Config::from_str(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(config.find_host_blocks()[0].hosts.len(), hosts, "{text}");
        let written = config.to_string();
        let read_back = Config::from_str(&written).unwrap_or_else(|e| panic!("{written}: {e}"));
        assert_equal_except_layout(&read_back, &config, &written);
    }
}

// Requirement: a block of its own, such as one with access rules, never becomes a part of the
// directive before it without an error.
#[test]
fn a_block_on_the_line_after_a_directive_is_refused() {
    for before in [
        "root /srv",
        "root /srv\n\n",
        "root",
        "root /a \\\n /b",
        "root {{x}}",
    ] {
        for text in [
            format!("localhost {{\n{before}\n{{ block 0.0.0.0/0 }}\n}}"),
            format!("snippet s {{\n{before}\r\n{{ block 0.0.0.0/0 }}\n}}"),
        ] {
            let error = Config::from_str(&text).unwrap_err();
            let kind = ParseErrorKind::BlockOnNextLine {
                name: "root".to_string(),
            };
            assert_eq!(error.kind, kind, "{text}");
        }
    }
    let error = Config::from_str("root \"/srv\"\n{\n}").unwrap_err();
    assert_eq!((error.span.line, error.span.column), (2, 1));

    for (text, statements) in [
        ("a { root /srv {\n b 1 } }", 1),
        ("a { root /srv \\\n { b 1 } }", 1),
        ("a { root /srv;\n{ b 1 } }", 2),
        ("a { root /srv # comment\n{ b 1 } }", 2),
        ("a {\n{ b 1 }\n{ c 1 }\n}", 2),
        ("a\n{ b 1 }", 1),
        ("a { match x\n{ } }", 1),
    ] {
        let config = Config::from_str(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        let block = &config.find_host_blocks()[0].block;
        assert_eq!(block.statements.len(), statements, "{text}");
        let written = config.to_string();
        let read_back = Config::from_str(&written).unwrap_or_else(|e| panic!("{written}: {e}"));
        assert_equal_except_layout(&read_back, &config, &written);
    }
}

// Requirement: a variable without quotes is the one that is written there, or an error.
#[test]
fn the_name_of_a_variable_has_no_whitespace() {
    for (text, name) in [
        ("a {{ env.HOME }}", "env.HOME"),
        ("a {{env.x/y.z}}", "env.x/y.z"),
        (r#"a "{{x.\"y}}""#, "x.\"y"),
        (r#"a "{{x.y} }}""#, "x.y}"),
    ] {
        let config = Config::from_str(text).unwrap();
        let value = &config.find_directives("a")[0].args[0];
        let [StringPart::Expression(path)] = value.as_interpolated_string().unwrap() else {
            panic!("no variable in {text}");
        };
        assert_eq!(path.join("."), name);
        assert_eq!(path.len(), name.split('.').count(), "{path:?}");
        let read_back = Config::from_str(&config.to_string()).unwrap();
        assert_equal_except_layout(&config, &read_back, text);
    }
    for text in ["a {{ b c }}", "a {{b, c}}"] {
        let kind = ParseErrorKind::UnexpectedToken {
            expected: TokenKind::InterpEnd,
            found: TokenKind::StringBare,
        };
        assert_eq!(error_kind(text), kind, "{text}");
    }
    let kind = ParseErrorKind::ExpectedVariableName {
        found: TokenKind::InterpEnd,
    };
    for text in ["a {{ }}", "a \"{{}}\"", "a \"b {{ }} c\""] {
        assert_eq!(error_kind(text), kind, "{text}");
    }
}

#[test]
fn text_without_quotes_is_on_the_line_of_its_operator() {
    for text in [
        "match a { x == b }",
        "match a { x == \\\n b }",
        "match a { x == \n \"b\" }",
    ] {
        let config = Config::from_str(text).unwrap();
        let expression = &config.find_match_blocks()[0].expr[0];
        assert_eq!(expression.right.as_str(), Some("b"), "{text}");
    }
    assert_eq!(
        error_kind("match a { x ==\n b }"),
        ParseErrorKind::OperandOnNextLine
    );
}

// The inputs that made the target `fuzz_ferricconf` fail.
#[test]
fn seeds_of_the_fuzz_target_read_back_equal() {
    let seeds = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/seed/fuzz_ferricconf"
    );
    let mut seed_count = 0;
    let mut refused = Vec::new();
    for entry in std::fs::read_dir(seeds).unwrap() {
        let path = entry.unwrap().path();
        seed_count += 1;
        let config = match Config::from_str(&std::fs::read_to_string(&path).unwrap()) {
            Ok(config) => config,
            Err(error) => {
                refused.push((path.file_name().unwrap().to_owned(), error.kind));
                continue;
            }
        };
        let written = config.to_string();
        let read_back = Config::from_str(&written).unwrap();
        assert_eq!(read_back.to_string(), written, "{}", path.display());
        assert_equal_except_layout(&read_back, &config, &written);
    }
    assert_eq!(seed_count, 5);
    let operand = "operand_on_next_line.conf".into();
    assert_eq!(refused, [(operand, ParseErrorKind::OperandOnNextLine)]);
}
