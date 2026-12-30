use ferric_http::format_page;
use ferric_http::status::status_description;
use ferric_http::util::anti_xss::anti_xss;

#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn generate_default_error_page(
    status_code: http::StatusCode,
    server_administrator_email: Option<&str>,
    trace_id: Option<&str>,
) -> String {
    let status_code_name = status_code.canonical_reason().map_or_else(
        || format!("{}", status_code.as_u16()),
        |reason| format!("{} {}", status_code.as_u16(), reason),
    );

    let status = status_code.as_u16();
    let advice = match (status, server_administrator_email) {
        (404, _) => " Double-check the URL if entered manually.".to_string(),
        (500, None) => {
            " You may need to contact the server administrator to resolve the error.".to_string()
        }
        (500, Some(email)) => format!(
            " You may need to contact the server administrator at {email} to resolve the error."
        ),
        _ => String::new(),
    };
    let description = format!("{}{advice}", status_description(status));

    let trace_block = trace_id.filter(|id| !id.is_empty()).map(|id| {
        format!(
            "<p class=\"error-trace\">\
<span class=\"error-trace-label\">Trace ID</span>\
<code class=\"error-trace-id\">{}</code>\
</p>",
            anti_xss(id)
        )
    });

    let css_error = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/error.css"));
    format_page!(
        format!(
            "<main class=\"error-container\">\
<h1>\
<span class=\"error-code\">{}</span>\
{}\
</h1>\
<p class=\"error-description\">{}</p>\
{}\
</main>",
            status_code.as_u16(),
            status_code
                .canonical_reason()
                .map_or_else(String::new, |r| format!(
                    "<span class=\"error-message\">{}</span>",
                    anti_xss(r)
                )),
            &anti_xss(&description),
            trace_block.as_deref().unwrap_or("")
        ),
        &status_code_name,
        vec![ferric_http::util::CSS_COMMON, css_error]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_email_is_html_escaped() {
        let page = generate_default_error_page(
            http::StatusCode::INTERNAL_SERVER_ERROR,
            Some("<script>alert(1)</script>@example.test"),
            None,
        );
        assert!(!page.contains("<script>alert(1)"));
        assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;@example.test"));
    }
}
