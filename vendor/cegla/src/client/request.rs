use std::{
    ffi::{OsStr, OsString},
    fmt,
    io::Error,
    net::SocketAddr,
    path::Path,
    pin::Pin,
};

use bytes::Bytes;
use futures_util::Stream;
use http_body::Body;

use crate::CgiEnvironment;

pub struct CgiBuilder {
    inner: hashlink::LinkedHashMap<String, OsString>,
}

impl CgiBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: hashlink::LinkedHashMap::new(),
        }
    }

    fn set(&mut self, key: &str, value: impl Into<OsString>) {
        self.inner.insert(key.to_string(), value.into());
    }

    #[must_use]
    pub fn var(mut self, key: &str, value: String) -> Self {
        self.inner.insert(key.to_uppercase(), value.into());
        self
    }

    #[must_use]
    pub fn var_noreplace(mut self, key: &str, value: String) -> Self {
        if let hashlink::linked_hash_map::Entry::Vacant(entry) =
            self.inner.entry(key.to_uppercase())
        {
            entry.insert(value.into());
        }
        self
    }

    #[must_use]
    pub fn auth(mut self, auth_type: Option<String>, username: String) -> Self {
        if let Some(auth_type) = auth_type {
            self.set("AUTH_TYPE", auth_type);
        }
        self.set("REMOTE_USER", username);
        self
    }

    #[must_use]
    pub fn server(mut self, server_software: String) -> Self {
        self.set("SERVER_SOFTWARE", server_software);
        self
    }

    #[must_use]
    pub fn server_admin(mut self, server_admin: String) -> Self {
        self.set("SERVER_ADMIN", server_admin);
        self
    }

    #[must_use]
    pub fn server_address(mut self, server_address: SocketAddr) -> Self {
        self.set(
            "SERVER_ADDR",
            server_address.ip().to_canonical().to_string(),
        );
        self.set("SERVER_PORT", server_address.port().to_string());
        self
    }

    /// `REMOTE_HOST` is the address as well, since no name is looked up (RFC 3875 section 4.1.9).
    #[must_use]
    pub fn client_address(mut self, client_address: SocketAddr) -> Self {
        let address = client_address.ip().to_canonical().to_string();
        self.set("REMOTE_HOST", address.clone());
        self.set("REMOTE_ADDR", address);
        self.set("REMOTE_PORT", client_address.port().to_string());
        self
    }

    #[must_use]
    pub fn hostname(mut self, server_name: String) -> Self {
        self.set("SERVER_NAME", server_name);
        self
    }

    #[must_use]
    pub fn script_path(
        mut self,
        script_path: &Path,
        wwwroot: &Path,
        path_info: Option<&str>,
    ) -> Self {
        self.set("SCRIPT_FILENAME", script_path);
        if let Ok(script_path) = script_path.strip_prefix(wwwroot) {
            let segments: Vec<_> = script_path.iter().collect();
            let mut script_name = OsString::from("/");
            script_name.push(segments.join(OsStr::new("/")));
            self.set("SCRIPT_NAME", script_name);
        }
        self.set("DOCUMENT_ROOT", wwwroot);
        let (path_info, path_translated) = path_info.map_or_default(|path_info| {
            // An absolute path would replace the document root.
            let path_translated = wwwroot.join(path_info.trim_start_matches('/'));
            (format!("/{path_info}"), path_translated.into_os_string())
        });
        self.set("PATH_INFO", path_info);
        self.set("PATH_TRANSLATED", path_translated);
        self
    }

    /// Inserts the path information for an application that answers every path itself.
    ///
    /// No part of the path names such an application, so `SCRIPT_NAME` is empty, but has to be
    /// set (RFC 3875 section 4.1.13). `path_info` is the whole path, decoded.
    #[must_use]
    pub fn whole_path_info(mut self, path_info: String) -> Self {
        self.set("SCRIPT_NAME", "");
        self.set("PATH_INFO", path_info);
        self
    }

    #[must_use]
    pub fn https(mut self) -> Self {
        self.set("HTTPS", "on");
        self
    }

    #[must_use]
    pub fn request_uri(mut self, uri: &http::Uri) -> Self {
        self.set("REQUEST_URI", request_uri(uri));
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
        let protocol = match parts.version {
            http::Version::HTTP_09 => "HTTP/0.9",
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_11 => "HTTP/1.1",
            http::Version::HTTP_2 => "HTTP/2.0",
            http::Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/Unknown",
        };
        let query = parts.uri.query().unwrap_or_default().to_string();
        self = self
            .var_noreplace("QUERY_STRING", query)
            .var_noreplace("REQUEST_METHOD", parts.method.to_string())
            .var_noreplace("REQUEST_URI", request_uri(&parts.uri))
            .var_noreplace("SERVER_PROTOCOL", protocol.to_string());
        for (header_name, header_value) in &parts.headers {
            let value = header_text(header_value);
            let variable = match *header_name {
                http::header::CONTENT_LENGTH => "CONTENT_LENGTH".to_string(),
                http::header::CONTENT_TYPE => "CONTENT_TYPE".to_string(),
                _ => {
                    let variable = header_variable(header_name);
                    if let Some(values) = self.inner.get_mut(&variable) {
                        // See https://stackoverflow.com/a/1801191
                        let is_cookie = *header_name == http::header::COOKIE;
                        values.push(if is_cookie { "; " } else { ", " });
                        values.push(value);
                        continue;
                    }
                    variable
                }
            };
            self.inner.insert(variable, value);
        }
        self.set("GATEWAY_INTERFACE", "CGI/1.1");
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

/// The value of a header with its exact bytes. Variables are Unicode on systems other than Unix,
/// where U+FFFD replaces the bytes that are not UTF-8.
fn header_text(value: &http::HeaderValue) -> OsString {
    cfg_select! {
        unix => <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(value.as_bytes()).to_owned(),
        _ => String::from_utf8_lossy(value.as_bytes()).into_owned().into(),
    }
}

/// The bytes of a value for an application behind a socket. On Unix, these are the exact ones.
///
/// # Errors
///
/// Returns an error on other systems for a value that is not Unicode, because it has no bytes
/// that an application could read.
pub fn variable_bytes(value: &OsStr) -> Result<&[u8], Error> {
    cfg_select! {
        unix => Ok(std::os::unix::ffi::OsStrExt::as_bytes(value)),
        _ => value.to_str().map(str::as_bytes).ok_or_else(|| {
            Error::new(
                std::io::ErrorKind::InvalidInput,
                "a variable is not valid Unicode",
            )
        }),
    }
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

    fn variable(environment: &CgiEnvironment, name: &str) -> Option<OsString> {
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
            assert_eq!(
                variable(&environment, name),
                value.map(OsString::from),
                "{name}"
            );
        }
    }

    // Requirement: a program gets the bytes of a header as the client sent them.
    #[cfg(unix)]
    #[test]
    fn a_header_keeps_its_bytes() {
        let value = |bytes| http::HeaderValue::from_bytes(bytes).unwrap();
        let request = http::Request::builder()
            .header("x-foo", value(b"caf\xe9"))
            .header("x-foo", value(b"\xff"))
            .body(String::new())
            .unwrap();
        let request = request.map(|body| body.map_err(std::io::Error::other));
        let (environment, _) = CgiBuilder::new().build(request);
        let received = variable(&environment, "HTTP_X_FOO").unwrap();
        assert_eq!(variable_bytes(&received).unwrap(), b"caf\xe9, \xff");
    }

    // Requirement: the server can replace what describes the request, but not the variable that
    // tells programs that they run for a web server.
    #[test]
    fn given_variables_replace_those_of_the_request() {
        let request = http::Request::new(String::new());
        let request = request.map(|body| body.map_err(std::io::Error::other));
        let names = [
            "QUERY_STRING",
            "REQUEST_METHOD",
            "REQUEST_URI",
            "SERVER_PROTOCOL",
            "GATEWAY_INTERFACE",
        ];
        let builder = names.iter().fold(CgiBuilder::new(), |builder, name| {
            builder.var(name, "given".to_string())
        });
        let (environment, _) = builder.build(request);
        for name in names {
            let expected = if name == "GATEWAY_INTERFACE" {
                "CGI/1.1"
            } else {
                "given"
            };
            assert_eq!(variable(&environment, name).unwrap(), expected, "{name}");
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

    // Requirement: a program can open the file that a variable names, also when its path is not
    // UTF-8.
    #[cfg(unix)]
    #[test]
    fn a_path_keeps_its_bytes() {
        use std::os::unix::ffi::OsStrExt;

        let path = |bytes| Path::new(OsStr::from_bytes(bytes));
        let environment = CgiBuilder::new()
            .script_path(
                path(b"/srv/caf\xe9/\xff/a.php"),
                path(b"/srv/caf\xe9"),
                Some("b/c"),
            )
            .inner;
        for (name, value) in [
            ("SCRIPT_FILENAME", &b"/srv/caf\xe9/\xff/a.php"[..]),
            ("SCRIPT_NAME", b"/\xff/a.php"),
            ("DOCUMENT_ROOT", b"/srv/caf\xe9"),
            ("PATH_INFO", b"/b/c"),
            ("PATH_TRANSLATED", b"/srv/caf\xe9/b/c"),
        ] {
            assert_eq!(variable_bytes(&environment[name]).unwrap(), value, "{name}");
        }
    }
}
