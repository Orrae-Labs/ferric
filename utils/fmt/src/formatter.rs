#[cfg(test)]
use std::str::FromStr;

use ferricconf::{
    Block, Config, HostBlock, HostLabels, HostPattern, ListedStatement, MatchBlock, Operand,
    SnippetBlock, Span, Statement, StringPart, Value,
};

use crate::config::FormatConfig;
use crate::quoting::should_quote;
use crate::source_analysis::SourceAnalysis;
use crate::tree::split_brace_comment;

/// If `source` is provided, line continuations and raw strings (`r"..."`) from
/// the original input are preserved.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn format_config_with_analysis(
    config: &Config,
    config_fmt: &FormatConfig,
    source: Option<&SourceAnalysis>,
) -> String {
    let mut output = String::new();
    let mut formatter = Formatter::new(config_fmt, source);
    formatter.format_config(config, &mut output);
    output
}

#[cfg(test)]
fn format_config(config: &Config, config_fmt: &FormatConfig) -> String {
    format_config_with_analysis(config, config_fmt, None)
}

struct Formatter<'a> {
    config: &'a FormatConfig,
    source: Option<&'a SourceAnalysis>,
    depth: usize,
}

impl<'a> Formatter<'a> {
    const fn new(config: &'a FormatConfig, source: Option<&'a SourceAnalysis>) -> Self {
        Self {
            config,
            source,
            depth: 0,
        }
    }

    fn indent(&self) -> String {
        self.config.indent_at(self.depth)
    }

    fn format_config(&mut self, config: &Config, output: &mut String) {
        self.format_statements(&config.statements, output);
        if !self.config.trailing_newline && output.ends_with('\n') {
            output.pop();
        }
    }

    fn format_statements(&mut self, statements: &[ListedStatement], output: &mut String) {
        for (index, listed) in statements.iter().enumerate() {
            if index > 0 {
                let blank_lines = listed.blank_lines_before.min(self.config.max_blank_lines);
                for _ in 0..blank_lines {
                    output.push('\n');
                }
            }
            output.push_str(&self.indent());
            self.format_statement(&listed.statement, output);
            if listed.needs_semicolon_before(statements.iter().skip(index + 1)) {
                output.push(';');
            }
            if let Some(comment) = &listed.trailing_comment {
                output.push(' ');
                output.push_str(comment);
            }
            output.push('\n');
        }
    }

    fn format_statement(&mut self, stmt: &Statement, output: &mut String) {
        match stmt {
            Statement::Directive(d) => self.format_directive(d, output),
            Statement::HostBlock(h) => self.format_host_block(h, output),
            Statement::MatchBlock(m) => self.format_match_block(m, output),
            Statement::GlobalBlock(b) => self.format_block(b, output),
            Statement::SnippetBlock(s) => self.format_snippet_block(s, output),
            Statement::Comment(text, _) => output.push_str(text),
        }
    }

    fn format_directive(&mut self, d: &ferricconf::Directive, output: &mut String) {
        output.push_str(&d.name);

        for arg in &d.args {
            self.format_gap_before(arg.span(), output);
            match arg {
                // Without quotes, `tls manual {` would be the host `manual`.
                Value::String(_, span)
                    if self.depth == 0 && d.block.is_some() && !self.is_raw(*span) =>
                {
                    output.push_str(&arg.to_string());
                }
                Value::String(..)
                | Value::Integer(..)
                | Value::Float(..)
                | Value::Boolean(..)
                | Value::InterpolatedString(..) => self.format_value(arg, output),
            }
        }

        if let Some(block) = &d.block {
            self.format_gap_before(block.span, output);
            self.format_block(block, output);
        }
    }

    /// Separates the token at `span` from the one before it in a directive, with the line
    /// continuations that the source has there.
    fn format_gap_before(&self, span: Span, output: &mut String) {
        output.push(' ');
        let continuations = self
            .source
            .map_or(&[][..], |source| source.continuations_before(span));
        if continuations.is_empty() {
            return;
        }
        let line_start = format!("\n{}", self.config.indent_at(self.depth + 1));
        let mut comments = continuations
            .iter()
            .filter_map(|joined| joined.comment.as_ref())
            .map(|(comment, _)| comment)
            .peekable();
        // Without a comment, one `\` does what several do.
        if comments.peek().is_none() {
            output.push('\\');
            output.push_str(&line_start);
        }
        for comment in comments {
            output.push_str("\\ ");
            output.push_str(comment);
            output.push_str(&line_start);
        }
    }

    fn format_host_block(&mut self, h: &HostBlock, output: &mut String) {
        for (i, host) in h.hosts.iter().enumerate() {
            if i > 0 {
                output.push_str(", ");
            }
            Self::format_host_pattern(host, output);
        }
        output.push(' ');
        self.format_block(&h.block, output);
    }

    fn format_match_block(&mut self, m: &MatchBlock, output: &mut String) {
        output.push_str("match ");
        output.push_str(&m.matcher);
        output.push_str(" {\n");
        self.depth += 1;
        for expr in &m.expr {
            output.push_str(&self.indent());
            self.format_operand(&expr.left, output);
            output.push(' ');
            output.push_str(expr.op.as_str());
            output.push(' ');
            self.format_operand(&expr.right, output);
            output.push('\n');
        }
        self.depth -= 1;
        output.push_str(&self.indent());
        output.push('}');
    }

    fn format_snippet_block(&mut self, s: &SnippetBlock, output: &mut String) {
        output.push_str("snippet ");
        output.push_str(&s.name);
        output.push(' ');
        self.format_block(&s.block, output);
    }

    fn format_block(&mut self, block: &Block, output: &mut String) {
        output.push('{');
        let statements = if let Some((comment, behind)) = split_brace_comment(block) {
            output.push(' ');
            output.push_str(comment);
            behind
        } else {
            &block.statements
        };
        output.push('\n');
        self.depth += 1;
        self.format_statements(statements, output);
        self.depth -= 1;
        output.push_str(&self.indent());
        output.push('}');
    }

    fn is_raw(&self, span: Span) -> bool {
        self.source.is_some_and(|source| source.is_raw(span))
    }

    /// Whether the text at `span` keeps the form without quotes that it has in the source.
    fn stays_bare(&self, span: Span) -> bool {
        !self.config.normalize_quotes && self.source.is_some_and(|source| !source.has_quotes(span))
    }

    fn format_raw_string(text: &str, output: &mut String) {
        output.push_str("r\"");
        output.push_str(text);
        output.push('"');
    }

    fn format_value(&self, value: &Value, output: &mut String) {
        match value {
            Value::String(text, span) if self.is_raw(*span) => {
                Self::format_raw_string(text, output);
            }
            Value::String(text, _)
                if self.config.normalize_quotes && !should_quote(text, self.config.quote_style) =>
            {
                output.push_str(text);
            }
            Value::String(text, span) if self.stays_bare(*span) => output.push_str(text),
            Value::InterpolatedString(parts, span) if self.stays_bare(*span) => {
                for part in parts {
                    match part {
                        StringPart::Literal(text) => output.push_str(text),
                        StringPart::Expression(name) => {
                            output.push_str("{{");
                            output.push_str(&name.join("."));
                            output.push_str("}}");
                        }
                    }
                }
            }
            Value::Integer(i, _) => {
                output.push_str(&i.to_string());
            }
            // Unlike `f64`, a value writes `1.0` with its point. It also separates the name of
            // a variable that ends with a brace from the braces after it.
            Value::String(..) | Value::Float(..) | Value::InterpolatedString(..) => {
                output.push_str(&value.to_string());
            }
            Value::Boolean(b, _) => {
                output.push_str(if *b { "true" } else { "false" });
            }
        }
    }

    fn format_host_pattern(pattern: &HostPattern, output: &mut String) {
        if let Some(protocol) = &pattern.protocol {
            output.push_str(protocol);
            output.push(' ');
        }
        Self::format_host_labels(&pattern.labels, output);
        if let Some(port) = pattern.port {
            output.push(':');
            output.push_str(&port.to_string());
        }
    }

    fn format_host_labels(labels: &HostLabels, output: &mut String) {
        match labels {
            HostLabels::Hostname(parts) => {
                output.push_str(&parts.join("."));
            }
            HostLabels::IpAddr(ip) => match ip {
                std::net::IpAddr::V4(v4) => {
                    output.push_str(&v4.to_string());
                }
                std::net::IpAddr::V6(v6) => {
                    output.push('[');
                    output.push_str(&v6.to_string());
                    output.push(']');
                }
            },
            HostLabels::Wildcard => {
                output.push('*');
            }
        }
    }

    fn format_operand(&self, operand: &Operand, output: &mut String) {
        match operand {
            Operand::Identifier(parts, _) => {
                output.push_str(&parts.join("."));
            }
            Operand::Placeholder(parts, span) if self.is_raw(*span) => {
                Self::format_raw_string(&format!("{{{{{}}}}}", parts.join(".")), output);
            }
            Operand::String(text, span) if self.is_raw(*span) => {
                Self::format_raw_string(text, output);
            }
            Operand::String(text, span) if self.stays_bare(*span) => output.push_str(text),
            Operand::Integer(i, _) => {
                output.push_str(&i.to_string());
            }
            // Text stays in quotes. Without them, a name is a variable, and an address such as
            // `203.0.113.10` or a path is a syntax error.
            Operand::Placeholder(..) | Operand::String(..) | Operand::Float(..) => {
                output.push_str(&operand.to_string());
            }
        }
    }
}

#[cfg(test)]
fn assert_idempotent(input: &str, config_fmt: &FormatConfig) {
    let analysis = crate::source_analysis::analyze_input(input);
    let config1 = Config::from_str(input).unwrap();
    let formatted1 = format_config_with_analysis(&config1, config_fmt, Some(&analysis));
    let analysis2 = crate::source_analysis::analyze_input(&formatted1);
    let config2 = Config::from_str(&formatted1).unwrap();
    let formatted2 = format_config_with_analysis(&config2, config_fmt, Some(&analysis2));
    assert_eq!(formatted1, formatted2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FormatConfig, Indent, QuoteStyle};
    use clap::Parser as _;
    use std::str::FromStr;

    fn default_config() -> FormatConfig {
        crate::Cli::parse_from(["ferric-fmt"]).format_config()
    }

    #[test]
    fn test_format_simple_directive() {
        let input = "root /var/www";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "root /var/www\n");
    }

    #[test]
    fn test_format_host_block() {
        let input = "example.com {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "example.com {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_global_block() {
        let input = "{\n    default_http_port 8080\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "{\n    default_http_port 8080\n}\n");
    }

    // Requirement: a top-level directive with a block does not become a host block.
    #[test]
    fn a_top_level_directive_with_a_block_keeps_its_quotes() {
        let input =
            "log \"access\" r\"b\" {\n    format json\n    a \"b\" {\n    }\n}\nroot \"/b\"\n";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
        let expected = "log \"access\" r\"b\" {\n    format json\n    a b {\n    }\n}\nroot /b\n";
        assert_eq!(output, expected);
        assert!(crate::tree::reads_back_as(&output, config));
    }

    // Requirement: a text in a condition stays a text, also if it could be a name or a number.
    #[test]
    fn operands_keep_their_quotes() {
        let input = "match m {\n    \"en\" in \"{{request.header.accept_language}}\"\n    \
                     remote.ip != \"203.0.113.10\"\n    \"de\" == \"request.header.x\"\n    \
                     request.method in \"GET,POST\"\n    request.uri.path ~ r\"^/a\\.b\"\n    \
                     \"1\" == 1\n}\n";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        for options in [
            &["ferric-fmt"][..],
            &["ferric-fmt", "--no-normalize-quotes"],
            &["ferric-fmt", "--quote-style", "always-double"],
        ] {
            let format = crate::Cli::parse_from(options).format_config();
            let output = format_config_with_analysis(&config, &format, Some(&analysis));
            assert_eq!(output, input, "{options:?}");
        }
    }

    #[test]
    fn test_format_match_block() {
        let input = "match curl_client {\n    request.header.user_agent ~ \"curl\"\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(
            output,
            "match curl_client {\n    request.header.user_agent ~ \"curl\"\n}\n"
        );
    }

    #[test]
    fn test_format_snippet_block() {
        let input = "snippet tls_acme {\n    tls {\n        provider \"acme\"\n    }\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(
            output,
            "snippet tls_acme {\n    tls {\n        provider acme\n    }\n}\n"
        );
    }

    #[test]
    fn test_format_standalone_comment() {
        let input = "# This is a comment\nroot /var/www";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "# This is a comment\nroot /var/www\n");
    }

    #[test]
    fn test_format_trailing_comment() {
        let input = "root /var/www # main site";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "root /var/www # main site\n");
    }

    #[test]
    fn test_format_comment_in_block() {
        let input = "example.com {\n    # Root directory\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(
            output,
            "example.com {\n    # Root directory\n    root /var/www\n}\n"
        );
    }

    #[test]
    fn test_format_multiple_comments() {
        let input = "# Comment 1\n# Comment 2\nroot /var/www";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "# Comment 1\n# Comment 2\nroot /var/www\n");
    }

    #[test]
    fn test_format_nested_blocks() {
        let input = "example.com {\n    tls {\n        provider \"acme\"\n        challenge http-01\n    }\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(
            output,
            "example.com {\n    tls {\n        provider acme\n        challenge http-01\n    }\n}\n"
        );
    }

    #[test]
    fn test_format_host_with_port() {
        let input = "example.com:443 {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "example.com:443 {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_host_with_protocol() {
        let input = "http example.com {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "http example.com {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_ipv6() {
        let input = "[2001:db8::1]:8080 {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "[2001:db8::1]:8080 {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_wildcard_host() {
        let input = "*.example.com {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "*.example.com {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_comma_separated_hosts() {
        let input = "a.com, b.com:8080 {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "a.com, b.com:8080 {\n    root /var/www\n}\n");
    }

    #[test]
    fn test_format_directive_with_block() {
        let input = "tls {\n    provider \"acme\"\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        // Auto mode: "acme" is a valid bare string, so quotes are removed
        assert_eq!(output, "tls {\n    provider acme\n}\n");
    }

    #[test]
    fn test_format_directive_with_trailing_comment() {
        let input = "tls {\n    provider \"acme\" # auto TLS\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "tls {\n    provider acme # auto TLS\n}\n");
    }

    #[test]
    fn test_format_boolean_values() {
        let input = "enabled true\ndisabled false";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "enabled true\ndisabled false\n");
    }

    #[test]
    fn test_format_number_values() {
        let input = "port 80\nratio 3.14";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "port 80\nratio 3.14\n");
    }

    #[test]
    fn test_format_interpolation() {
        let input = "cert \"{{env.TLS_CERT}}\"";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "cert \"{{env.TLS_CERT}}\"\n");
    }

    // Requirement: a variable keeps its name, also if it has a brace, quote or line break.
    #[test]
    fn names_of_variables_are_kept() {
        for (input, expected) in [
            ("a \"{{\nb.b{\n} }}c\"", "a \"{{b.b{\\n} }}c\"\n"),
            ("a \"x\\\"{{b.\\\"}}\\n\"", "a \"x\\\"{{b.\\\"}}\\n\"\n"),
        ] {
            let config = Config::from_str(input).unwrap();
            let output = format_config(&config, &default_config());
            assert_eq!(output, expected);
            assert!(crate::tree::reads_back_as(&output, config));
        }
    }

    #[test]
    fn test_format_match_operators() {
        let input = "match test {\n    a == b\n    c != d\n    e ~ f\n    g !~ h\n    i in j\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(
            output,
            "match test {\n    a == \"b\"\n    c != \"d\"\n    e ~ \"f\"\n    g !~ \"h\"\n    i in \"j\"\n}\n"
        );
    }

    #[test]
    fn test_format_empty_config() {
        let config = Config::from_str("").unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "");
    }

    #[test]
    fn test_format_empty_block() {
        let input = "example.com { }";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "example.com {\n}\n");
    }

    #[test]
    fn test_format_2_spaces_indent() {
        let mut fmt = default_config();
        fmt.indent = Indent::Spaces { width: 2 };
        let input = "example.com {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &fmt);
        assert_eq!(output, "example.com {\n  root /var/www\n}\n");
    }

    #[test]
    fn test_format_tabs_indent() {
        let mut fmt = default_config();
        fmt.indent = Indent::Tabs;
        let input = "example.com {\n    root /var/www\n}";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &fmt);
        assert_eq!(output, "example.com {\n\troot /var/www\n}\n");
    }

    #[test]
    fn test_format_always_double_quotes() {
        let mut fmt = default_config();
        fmt.quote_style = QuoteStyle::AlwaysDouble;
        let input = "root /var/www";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &fmt);
        assert_eq!(output, "root \"/var/www\"\n");
    }

    #[test]
    fn test_format_quote_normalization_auto() {
        // "true" as a bare string should be quoted (would be parsed as boolean)
        let input = "directive \"true\"";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "directive \"true\"\n");
    }

    #[test]
    fn test_format_idempotent() {
        let input =
            "example.com {\n    root /var/www\n    tls {\n        provider acme\n    }\n}\n";
        assert_idempotent(input, &default_config());
    }

    #[test]
    fn test_format_idempotent_with_comments() {
        let input = "# Global\nexample.com {\n    # Root\n    root /var/www\n}\n";
        assert_idempotent(input, &default_config());
    }

    #[test]
    fn test_format_idempotent_with_trailing_comments() {
        let input = "root /var/www # main site\n";
        assert_idempotent(input, &default_config());
    }

    #[test]
    fn test_format_preserves_blank_lines() {
        let input = "a 1\n\nb 2\n";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert_eq!(output, "a 1\n\nb 2\n");
    }

    #[test]
    fn comments_and_the_blank_lines_around_them_are_kept() {
        let input = "{\n    a 1\n\n    # Comment\n\n    b 2\n} # Global\n\n# Hosts\n\n* {\n}\n";
        let config = Config::from_str(input).unwrap();
        assert_eq!(format_config(&config, &default_config()), input);
    }

    #[test]
    fn a_block_after_a_directive_stays_its_own_statement() {
        let input = "a 1;\n{\n    b 2;\n    {\n        c 3\n    }\n}\n";
        let config = Config::from_str(input).unwrap();
        assert_eq!(format_config(&config, &default_config()), input);
    }

    #[test]
    fn a_name_before_a_host_block_keeps_its_semicolon() {
        let input = "a; # Comment\n# Host\nexample.com {\n}\nb;\n*.example {\n}\n";
        let config = Config::from_str(input).unwrap();
        assert_eq!(format_config(&config, &default_config()), input);
    }

    #[test]
    fn whole_decimals_keep_their_point() {
        let input = "a 1.0 2 3.5\nmatch b {\n    c == 4.0\n}\n";
        let config = Config::from_str(input).unwrap();
        assert_eq!(format_config(&config, &default_config()), input);
    }

    #[test]
    fn test_format_max_blank_lines() {
        let mut fmt = default_config();
        fmt.max_blank_lines = 1;
        let input = "a 1\n\n\n\nb 2\n";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &fmt);
        // The parser tracks blank lines. With 3 blank lines (4 newlines), max_blank_lines=1 trims to 1
        assert_eq!(output, "a 1\n\nb 2\n");
    }

    #[test]
    fn test_format_no_trailing_newline() {
        let mut fmt = default_config();
        fmt.trailing_newline = false;
        let input = "root /var/www\n";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &fmt);
        assert_eq!(output, "root /var/www");
    }

    #[test]
    fn test_format_complex_config() {
        let input = r#"# Global settings
{
    default_http_port 8080
}

# Snippet
snippet tls_acme {
    tls {
        provider "acme"
        challenge http-01
    }
}

# Main site
example.com:443 {
    use tls_acme
    root /var/www/example

    # Proxy
    proxy http://localhost:3000 {
        keepalive true
    }
}
"#;
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        // Requirement: layout, comments and blank lines are kept; quotes
        // around a value that can be bare are dropped.
        assert_eq!(output, input.replace("\"acme\"", "acme"));
        assert_idempotent(&output, &default_config());
    }

    #[test]
    fn test_format_raw_string_preserved() {
        let input = "match test {\n    request.uri.path ~ r\"^/api/v1$\"\n}";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
        assert!(output.contains("r\"^/api/v1$\""));
        assert!(!output.contains("\"\\^/api/v1\\$\""));
    }

    #[test]
    fn test_format_raw_string_idempotent() {
        let input = "match test {\n    request.uri.path ~ r\"^/api/v1$\"\n}\n";
        assert_idempotent(input, &default_config());
    }

    #[test]
    fn test_format_raw_string_not_confused_with_quoted() {
        // A regular quoted string should NOT become raw
        let input = "match test {\n    request.uri.path ~ \"hello world\"\n}";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
        // "hello world" contains a space so it stays quoted, but should NOT become raw
        assert!(output.contains("\"hello world\""));
        assert!(!output.contains("r\""));
    }

    #[test]
    fn test_format_line_continuation_preserved() {
        let input = "proxy http://localhost:3000 \\\n    http://localhost:3001\n";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
        assert_eq!(output, input);
    }

    /// The output for `input`, which means the same and is formatted.
    fn format_source(input: &str, options: &[&str]) -> String {
        let args = std::iter::once("ferric-fmt").chain(options.iter().copied());
        let format = crate::Cli::parse_from(args).format_config();
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &format, Some(&analysis));
        assert!(crate::tree::reads_back_as(&output, config), "{output}");
        let output_analysis = crate::source_analysis::analyze_input(&output);
        assert!(output_analysis.has_comments_of(&analysis), "{output}");
        assert_idempotent(input, &format);
        output
    }

    // Requirement: a continued line is indented one level deeper than its directive, and the
    // comment behind the `\` stays there.
    #[test]
    fn continued_lines_are_indented() {
        for (input, output) in [
            (
                "a {\nb \\ # 1\nc \\\nd\n}\n",
                "a {\n    b \\ # 1\n        c \\\n        d\n}\n",
            ),
            ("a b \\\n{\nc\n}\n", "a b {\n    c\n}\n"),
            (
                "{\na b \\ # 1\n{\nc\n}\n}\n",
                "{\n    a b \\ # 1\n        {\n        c\n    }\n}\n",
            ),
            ("a \\\n\\ # 1\n\\ # 2\nb\n", "a \\ # 1\n    \\ # 2\n    b\n"),
            ("a \"b\\\\\" \\\n c\\d\n", "a b\\ \\\n    c\\d\n"),
            (
                "# \u{e9}\na \u{e9}; b \"X\u{ef}\" \\\n c\n",
                "# \u{e9}\na \u{e9}\nb X\u{ef} \\\n    c\n",
            ),
        ] {
            assert_eq!(format_source(input, &[]), output, "{input}");
        }
    }

    // Requirement: a comment behind a `\` that is not between the values of a directive moves
    // before its statement, or stays behind the last one.
    #[test]
    fn no_comment_behind_a_continuation_is_lost() {
        for (input, output) in [
            ("a.b, \\ # 1\nc.d {\n}\n", "# 1\na.b, c.d {\n}\n"),
            (
                "snippet \\ # 1\na {\nb\n}\n",
                "# 1\nsnippet a {\n    b\n}\n",
            ),
            (
                "match a {\nb == \\ # 1\n1\n}\n",
                "# 1\nmatch a {\n    b == 1\n}\n",
            ),
            ("a \\ # 1\n# 2\n", "a\n# 1\n# 2\n"),
            ("a b \\ # 1\n;c\n", "a b\n# 1\nc\n"),
            ("a b \\ # 1\n", "a b\n# 1\n"),
            ("{\na b \\ # 1\n}\n", "{\n    a b\n    # 1\n}\n"),
        ] {
            assert_eq!(format_source(input, &[]), output, "{input}");
        }
    }

    // Requirement: a comment behind a `{` stays there.
    #[test]
    fn a_comment_behind_a_brace_stays_there() {
        let input =
            "a.b { # 1\n    # 2\n    c { # 3\n    }\n    d { # 4\n        e # 5\n    }\n}\n";
        assert_eq!(format_source(input, &[]), input);
        assert_eq!(format_source("{\n# 1\n}\n", &[]), "{\n    # 1\n}\n");
    }

    // Requirement: `--no-normalize-quotes` changes no quotes.
    #[test]
    fn quotes_are_kept_without_normalization() {
        let input = "a \"b\" b r\"b\" [::1]:80 192.0.2.1 {{c.d}} \"{{c.d}}/e\"\nmatch m {\n    \
                     a in b\n    a in \"b\"\n}\n";
        assert_eq!(format_source(input, &["--no-normalize-quotes"]), input);
    }

    // Requirement: the time to format a file grows with its length, not with its square, which
    // would take minutes here.
    #[test]
    fn many_directives_are_formatted_in_time() {
        for part in ["a b\n", "a b;", "# c\n"] {
            let source = part.repeat(200_000);
            let config = Config::from_str(&source).unwrap();
            let analysis = crate::source_analysis::analyze_input(&source);
            let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
            assert_eq!(output.lines().count(), 200_000, "{part:?}");
        }
    }

    // Requirement: braces that are text stay text, in the form that they have.
    #[test]
    fn braces_that_are_text_are_kept() {
        let input = "a \"\\{{b}} \\\"c\\\"\" r\"{{b}}\"\nmatch m {\n    a ~ \"^b{{2}}$\"\n    \
                     a == \"\\{{b.c}}\"\n    a == \"{{b.c}}\"\n    a == r\"{{b.c}}\"\n}\n";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        for options in [
            &["ferric-fmt"][..],
            &["ferric-fmt", "--no-normalize-quotes"],
        ] {
            let format = crate::Cli::parse_from(options).format_config();
            let output = format_config_with_analysis(&config, &format, Some(&analysis));
            assert_eq!(output, input, "{options:?}");
        }
        assert!(crate::tree::reads_back_as(input, config));
    }

    // Requirement: a comment ends at each kind of line end, and nothing after it is lost.
    #[test]
    fn a_comment_ends_at_each_kind_of_line_end() {
        let input = "# a\nroot /x # b\nindex a \\ # c\n    b\ncors\n";
        for line_end in ["\n", "\r\n", "\r"] {
            let input = input.replace('\n', line_end);
            let config = Config::from_str(&input).unwrap();
            let analysis = crate::source_analysis::analyze_input(&input);
            let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
            assert_eq!(
                output, "# a\nroot /x # b\nindex a \\ # c\n    b\ncors\n",
                "{line_end:?}"
            );
        }
    }

    #[test]
    fn test_format_no_continuation_without_source() {
        // Without source text, no continuations are preserved
        let input = "proxy http://localhost:3000 \\\n    http://localhost:3001\n";
        let config = Config::from_str(input).unwrap();
        let output = format_config(&config, &default_config());
        assert!(!output.contains("\\\n"));
        assert!(output.contains("proxy http://localhost:3000 http://localhost:3001"));
    }

    #[test]
    fn test_format_raw_string_in_directive() {
        let input = "proxy http://localhost:3000 r\"^/api\"\n";
        let config = Config::from_str(input).unwrap();
        let analysis = crate::source_analysis::analyze_input(input);
        let output = format_config_with_analysis(&config, &default_config(), Some(&analysis));
        assert_eq!(output, input);
    }
}
