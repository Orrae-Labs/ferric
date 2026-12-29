use std::{fmt, io::Error, net::SocketAddr, path::Path, pin::Pin};

use bytes::Bytes;
use futures_util::Stream;
use http_body::Body;

use crate::CgiEnvironment;

pub struct CgiBuilder {
    inner: hashlink::LinkedHashMap<String, String>,
}

impl CgiBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: hashlink::LinkedHashMap::new(),
        }
    }

    #[must_use]
    pub fn var(mut self, key: &str, value: String) -> Self {
        self.inner.insert(key.to_uppercase(), value);
        self
    }

    #[must_use]
    pub fn var_noreplace(mut self, key: &str, value: String) -> Self {
        if let hashlink::linked_hash_map::Entry::Vacant(entry) =
            self.inner.entry(key.to_uppercase())
        {
            entry.insert(value);
        }
        self
    }

    #[must_use]
    pub fn auth(mut self, auth_type: Option<String>, username: String) -> Self {
        if let Some(auth_type) = auth_type {
            self.inner.insert("AUTH_TYPE".to_string(), auth_type);
        }
        self.inner.insert("REMOTE_USER".to_string(), username);
        self
    }

    #[must_use]
    pub fn server(mut self, server_software: String) -> Self {
        self.inner
            .insert("SERVER_SOFTWARE".to_string(), server_software);
        self
    }

    #[must_use]
    pub fn server_admin(mut self, server_admin: String) -> Self {
        self.inner.insert("SERVER_ADMIN".to_string(), server_admin);
        self
    }

    #[must_use]
    pub fn server_address(mut self, server_address: SocketAddr) -> Self {
        self.inner.insert(
            "SERVER_ADDR".to_string(),
            server_address.ip().to_canonical().to_string(),
        );
        self.inner
            .insert("SERVER_PORT".to_string(), server_address.port().to_string());
        self
    }

    /// `REMOTE_HOST` is the address as well, since no name is looked up (RFC 3875 section 4.1.9).
    #[must_use]
    pub fn client_address(mut self, client_address: SocketAddr) -> Self {
        let address = client_address.ip().to_canonical().to_string();
        self.inner
            .insert("REMOTE_HOST".to_string(), address.clone());
        self.inner.insert("REMOTE_ADDR".to_string(), address);
        self.inner
            .insert("REMOTE_PORT".to_string(), client_address.port().to_string());
        self
    }

    #[must_use]
    pub fn hostname(mut self, server_name: String) -> Self {
        self.inner.insert("SERVER_NAME".to_string(), server_name);
        self
    }

    #[must_use]
    pub fn script_path(
        mut self,
        script_path: &Path,
        wwwroot: &Path,
        path_info: Option<&str>,
    ) -> Self {
        self.inner.insert(
            "SCRIPT_FILENAME".to_string(),
            script_path.to_string_lossy().to_string(),
        );
        if let Ok(script_path) = script_path.strip_prefix(wwwroot) {
            let script_path = script_path.to_string_lossy();
            let script_name = if cfg!(windows) {
                format!("/{}", script_path.replace('\\', "/"))
            } else {
                format!("/{script_path}")
            };
            self.inner.insert("SCRIPT_NAME".to_string(), script_name);
        }
        self.inner.insert(
            "DOCUMENT_ROOT".to_string(),
            wwwroot.to_string_lossy().to_string(),
        );
        let (path_info, path_translated) = path_info.map_or_default(|path_info| {
            // An absolute path would replace the document root.
            let path_translated = wwwroot.join(path_info.trim_start_matches('/'));
            (
                format!("/{path_info}"),
                path_translated.to_string_lossy().to_string(),
            )
        });
        self.inner.insert("PATH_INFO".to_string(), path_info);
        self.inner
            .insert("PATH_TRANSLATED".to_string(), path_translated);
        self
    }

    /// Inserts the path information for an application that answers every path itself.
    ///
    /// No part of the path names such an application, so `SCRIPT_NAME` is empty, but has to be
    /// set (RFC 3875 section 4.1.13). `path_info` is the whole path, decoded.
    #[must_use]
    pub fn whole_path_info(mut self, path_info: String) -> Self {
        self.inner.insert("SCRIPT_NAME".to_string(), String::new());
        self.inner.insert("PATH_INFO".to_string(), path_info);
        self
    }

    #[must_use]
    pub fn https(mut self) -> Self {
        self.inner.insert("HTTPS".to_string(), "on".to_string());
        self
    }

    #[must_use]
    pub fn request_uri(mut self, uri: &http::Uri) -> Self {
        self.inner
            .insert("REQUEST_URI".to_string(), request_uri(uri));
        self
    }

    #[must_use]
    pub fn build<B>(mut self, request: http::Request<B>) -> (CgiEnvironment, CgiRequest<B>)
    where
        B: Body,
        B::Data: AsRef<[u8]> + Send + 'static,
        B::Error: Into<std::io::Error>,
    {
        let (parts, body) = request.into_parts();
        self.inner.insert(
            "QUERY_STRING".to_string(),
            parts.uri.query().unwrap_or_default().to_string(),
        );
        self.inner
            .insert("REQUEST_METHOD".to_string(), parts.method.to_string());
        self.inner
            .entry("REQUEST_URI".to_string())
            .or_insert_with(|| request_uri(&parts.uri));
        self.inner.insert(
            "SERVER_PROTOCOL".to_string(),
            match parts.version {
                http::Version::HTTP_09 => "HTTP/0.9".to_string(),
                http::Version::HTTP_10 => "HTTP/1.0".to_string(),
                http::Version::HTTP_11 => "HTTP/1.1".to_string(),
                http::Version::HTTP_2 => "HTTP/2.0".to_string(),
                http::Version::HTTP_3 => "HTTP/3.0".to_string(),
                _ => "HTTP/Unknown".to_string(),
            },
        );
        for (header_name, header_value) in &parts.headers {
            let value = String::from_utf8_lossy(header_value.as_bytes());
            let variable = match *header_name {
                http::header::CONTENT_LENGTH => "CONTENT_LENGTH".to_string(),
                http::header::CONTENT_TYPE => "CONTENT_TYPE".to_string(),
                _ => {
                    let variable = header_variable(header_name);
                    if let Some(values) = self.inner.get_mut(&variable) {
                        // See https://stackoverflow.com/a/1801191
                        let is_cookie = *header_name == http::header::COOKIE;
                        values.push_str(if is_cookie { "; " } else { ", " });
                        values.push_str(&value);
                        continue;
                    }
                    variable
                }
            };
            self.inner.insert(variable, value.into_owned());
        }
        self.inner
            .insert("GATEWAY_INTERFACE".to_string(), "CGI/1.1".to_string());
        (
            CgiEnvironment { inner: self.inner },
            CgiRequest {
                body: Box::pin(body),
            },
        )
    }
}

fn request_uri(uri: &http::Uri) -> String {
    let path = uri.path();
    uri.query()
        .map_or_else(|| path.to_string(), |query| format!("{path}?{query}"))
}

/// The variable of a header: `HTTP_` and its name, with `_` for anything but letters and digits.
fn header_variable(name: &http::HeaderName) -> String {
    let name = name.as_str().bytes().map(|byte| {
        if byte.is_ascii_alphanumeric() {
            char::from(byte.to_ascii_uppercase())
        } else {
            '_'
        }
    });
    "HTTP_".chars().chain(name).collect()
}

impl Default for CgiBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// The body of a request, which fails with an error that has [`UploadBrokenOff`] inside.
pub struct CgiRequest<B> {
    body: Pin<Box<B>>,
}

/// Why the body of a request ended early. It is the inner error of an [`Error`] of the same kind.
#[derive(Debug)]
pub struct UploadBrokenOff(Error);

impl UploadBrokenOff {
    #[must_use]
    pub fn is_reason_of(error: &Error) -> bool {
        error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Self>)
    }
}

impl fmt::Display for UploadBrokenOff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the upload broke off: {}", self.0)
    }
}

impl std::error::Error for UploadBrokenOff {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // The message has the error itself already.
        self.0.source()
    }
}

impl From<UploadBrokenOff> for Error {
    fn from(reason: UploadBrokenOff) -> Self {
        Self::new(reason.0.kind(), reason)
    }
}

impl<B> Stream for CgiRequest<B>
where
    B: Body,
    B::Data: AsRef<[u8]> + Send + 'static,
    B::Error: Into<std::io::Error>,
{
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.body.as_mut().poll_frame(cx).map(|frame| match frame? {
            // Only trailers have no data, and they end the body.
            Ok(frame) => frame.into_data().ok().map(Bytes::from_owner).map(Ok),
            Err(err) => Some(Err(UploadBrokenOff(err.into()).into())),
        })
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    fn variable(environment: &CgiEnvironment, name: &str) -> Option<String> {
        let mut variables = environment.iter();
        variables.find_map(|(key, value)| (key == name).then(|| value.clone()))
    }

    // Requirement: each header becomes one variable, and repeated headers are joined.
    #[test]
    fn headers_become_variables() {
        let request = http::Request::builder()
            .uri("/a?b=c")
            .header("x-foo", "1")
            .header("x-foo", "2")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .header("content-type", "text/plain")
            .header("content-length", "3")
            .body(String::new())
            .unwrap();
        let request = request.map(|body| body.map_err(std::io::Error::other));
        let (environment, _) = CgiBuilder::new().build(request);
        for (name, value) in [
            ("HTTP_X_FOO", Some("1, 2")),
            ("HTTP_COOKIE", Some("a=1; b=2")),
            ("CONTENT_TYPE", Some("text/plain")),
            ("CONTENT_LENGTH", Some("3")),
            ("HTTP_CONTENT_LENGTH", None),
            ("QUERY_STRING", Some("b=c")),
            ("REQUEST_URI", Some("/a?b=c")),
            ("GATEWAY_INTERFACE", Some("CGI/1.1")),
        ] {
            assert_eq!(variable(&environment, name).as_deref(), value, "{name}");
        }
    }

    // Requirement: RFC 3875 section 4.1.9, `REMOTE_HOST` is set, to the address if the name is not
    // known.
    #[test]
    fn the_client_address_stands_for_its_name() {
        for (client, address) in [
            ("192.0.2.1:5000", "192.0.2.1"),
            ("[::ffff:192.0.2.1]:5000", "192.0.2.1"),
            ("[2001:db8::1]:5000", "2001:db8::1"),
        ] {
            let environment = CgiBuilder::new()
                .client_address(client.parse().unwrap())
                .inner;
            assert_eq!(environment["REMOTE_ADDR"], address);
            assert_eq!(environment["REMOTE_HOST"], address);
            assert_eq!(environment["REMOTE_PORT"], "5000");
        }
    }

    // Requirement: a client cannot make `PATH_TRANSLATED` name a path outside the document root.
    #[test]
    fn a_translated_path_stays_in_the_document_root() {
        let environment = CgiBuilder::new()
            .script_path(
                Path::new("/srv/a.php"),
                Path::new("/srv"),
                Some("/etc/passwd"),
            )
            .inner;
        assert_eq!(environment["PATH_INFO"], "//etc/passwd");
        assert_eq!(environment["PATH_TRANSLATED"], "/srv/etc/passwd");
    }

    #[test]
    fn the_script_path_sets_the_path_variables() {
        let builder = |path_info| {
            CgiBuilder::new()
                .script_path(Path::new("/srv/a.php"), Path::new("/srv"), path_info)
                .inner
        };
        let with_path_info = builder(Some("b/c"));
        assert_eq!(with_path_info["SCRIPT_NAME"], "/a.php");
        assert_eq!(with_path_info["PATH_INFO"], "/b/c");
        assert_eq!(with_path_info["PATH_TRANSLATED"], "/srv/b/c");
        let without_path_info = builder(None);
        assert_eq!(without_path_info["PATH_INFO"], "");
        assert_eq!(without_path_info["PATH_TRANSLATED"], "");
    }
}
