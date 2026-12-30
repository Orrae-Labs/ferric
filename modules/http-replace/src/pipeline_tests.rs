//! The stage between dynamic compression, the cache, a backend and the static
//! file server, in the order in which the server runs them.

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ferric_compression_dictionary::{DictionaryCoding, DictionaryHash, sidecar_file_name};
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationHostFilters, ServerConfigurationPort, ServerConfigurationValue,
};
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{Pipeline, PipelineError, Stage, StageOutcome};
use ferric_core::registry::RegistryBuilder;
use ferric_http::configuration_id::ConfigurationId;
use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferric_http::{HttpContext, HttpFileContext, HttpResponse};
use http::header::{self, HeaderMap, HeaderValue};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt as _, Empty, Full};
use parking_lot::Mutex;

use crate::HttpReplaceModuleLoader;

/// `replace` hides `secret` and shows `public` in its place.
const PAGE: &str = "<p>the secret text</p>";
const REPLACED: &str = "<p>the public text</p>";
/// Long enough for the static file server to compress it.
const REPEAT: usize = 100;

/// Every way in which a client can ask for encoded content.
const ENCODINGS: [&str; 7] = [
    "zstd",
    "br",
    "gzip",
    "deflate",
    "*",
    "GZIP",
    "identity;q=0, *",
];

const DICTIONARY: &[u8] = b"<p>the dictionary</p>";

/// A backend that encodes what the client accepts, and lets the cache keep it.
#[derive(Default)]
struct Backend {
    requests: Mutex<Vec<HeaderMap>>,
}

#[async_trait(?Send)]
impl Stage<HttpContext> for Backend {
    fn name(&self) -> &'static str {
        "reverse_proxy"
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let headers = ctx.req.as_ref().unwrap().headers().clone();
        let accepts = |name| headers.get(name).is_some_and(|value| value != "identity");
        let is_encoded = ["accept-encoding", "available-dictionary", "a-im"]
            .into_iter()
            .any(accepts);
        let mut response = http::Response::new(
            Full::new(Bytes::from_static(PAGE.as_bytes()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        let response_headers = response.headers_mut();
        response_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response_headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        response_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        if is_encoded {
            response_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("x-test"));
        }
        self.requests.lock().push(headers);
        ctx.res = Some(HttpResponse::Custom(response));
        Ok(StageOutcome::Continue)
    }
}

enum Source {
    Backend,
    /// `page.html` in the web root.
    File,
}

struct Server {
    runtime: zincio::Runtime,
    dir: tempfile::TempDir,
    global: Arc<ServerConfigurationBlock>,
    block: Arc<ServerConfigurationBlock>,
    backend: Arc<Backend>,
    pipeline: Arc<Pipeline<HttpContext>>,
    file_pipeline: Arc<Pipeline<HttpFileContext>>,
}

struct Reply {
    headers: HeaderMap,
    body: Vec<u8>,
    /// The request headers after the last stage.
    request_headers: HeaderMap,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

fn directive(args: &[&str]) -> Vec<ServerConfigurationDirectiveEntry> {
    vec![ServerConfigurationDirectiveEntry {
        args: args
            .iter()
            .map(|arg| match *arg {
                "true" => ServerConfigurationValue::Boolean(true, None),
                text => ServerConfigurationValue::String(text.to_owned(), None),
            })
            .collect(),
        children: None,
        span: None,
    }]
}

impl Server {
    /// A host with `replace "secret" "public"` and `settings`.
    fn new(source: &Source, settings: &[(&str, &[&str])]) -> Self {
        Self::with(source, settings, &[("replace", &["secret", "public"])])
    }

    fn with(source: &Source, settings: &[(&str, &[&str])], rules: &[(&str, &[&str])]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("page.html"), PAGE.repeat(REPEAT)).unwrap();
        let dictionary = dir.path().join("page.dict");
        std::fs::write(&dictionary, DICTIONARY).unwrap();
        let mut directives: rustc_hash::FxHashMap<_, _> = settings
            .iter()
            .chain(rules)
            .map(|(name, args)| ((*name).to_owned(), directive(args)))
            .collect();
        directives.insert(
            "root".to_owned(),
            directive(&[dir.path().to_str().unwrap()]),
        );
        if directives.contains_key("dynamic_compressed") {
            directives.insert(
                "compression_dictionary".to_owned(),
                directive(&[dictionary.to_str().unwrap(), "/page*"]),
            );
        }
        let block = Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            ..ServerConfigurationBlock::default()
        });

        let config = Arc::new(ServerConfiguration {
            global_config: Arc::default(),
            ports: BTreeMap::from([(
                "http".to_owned(),
                vec![ServerConfigurationPort {
                    port: Some(443),
                    hosts: vec![(
                        ServerConfigurationHostFilters::default(),
                        ServerConfigurationBlock::clone(&block),
                    )],
                }],
            )]),
        });
        let backend = Arc::new(Backend::default());
        let mut loaders: [Box<dyn ModuleLoader>; 4] = [
            Box::new(ferric_http_static::StaticFileModuleLoader),
            Box::new(ferric_http_cache::HttpCacheModuleLoader::default()),
            Box::new(ferric_http_compression::HttpCompressionModuleLoader::default()),
            Box::new(HttpReplaceModuleLoader),
        ];
        let mut builder = RegistryBuilder::new();
        for loader in &mut loaders {
            builder = loader.register_stages(builder);
        }
        if matches!(source, Source::Backend) {
            let stage = Arc::clone(&backend);
            builder = builder.with_stage::<HttpContext, _>(move || Arc::clone(&stage) as _);
        }
        let registry = builder.build();
        let mut modules = Vec::new();
        for loader in &mut loaders {
            loader.prepare_configuration(&config).unwrap();
            loader
                .register_modules(Arc::clone(&registry), &mut modules, Arc::clone(&config))
                .unwrap();
        }
        // `reverse_proxy` is the backend above, which has no directive.
        let pipeline = registry
            .get_stage_registry::<HttpContext>()
            .unwrap()
            .build_matching(|stage| {
                stage.name() == "reverse_proxy" || stage.is_applicable(Some(&block))
            })
            .unwrap();
        let file_pipeline = registry
            .get_stage_registry::<HttpFileContext>()
            .unwrap()
            .build_with_config(Some(&block))
            .unwrap();
        Self {
            runtime: zincio::RuntimeBuilder::new().build().unwrap(),
            dir,
            global: Arc::clone(&config.global_config),
            block,
            backend,
            pipeline: Arc::new(pipeline),
            file_pipeline: Arc::new(file_pipeline),
        }
    }

    /// The answer to a `GET` for `/page.html` over HTTPS.
    fn get(&self, headers: &[(&str, &str)]) -> Reply {
        let mut request = http::Request::builder()
            .uri("/page.html")
            .header(header::HOST, "example.com");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut ctx = HttpContext::default();
        ctx.req = Some(request.body(empty_body()).unwrap());
        ctx.original_uri = Some("/page.html".parse().unwrap());
        ctx.configuration = LayeredConfiguration::new();
        // The global configuration is the first layer, the host the second.
        ctx.configuration.add_layer(Arc::clone(&self.global));
        ctx.configuration.add_layer(Arc::clone(&self.block));
        ctx.configuration_id = Some(ConfigurationId::from_bytes([1; 16]));
        ctx.hostname = Some("example.com".to_owned());
        ctx.encrypted = true;

        let pipeline = Arc::clone(&self.pipeline);
        let file_pipeline = Arc::clone(&self.file_pipeline);
        let root = self.dir.path().to_path_buf();
        self.runtime.block_on(async move {
            let pass = pipeline.execute_without_inverse(&mut ctx).await;
            pass.result.unwrap();
            if ctx.res.is_none() {
                let mut file_ctx = HttpFileContext::default();
                file_ctx.http = ctx;
                file_ctx.file_path = root.join("page.html");
                file_ctx.etag = "abc".to_owned();
                file_ctx.file = Some(
                    ReusedFile::open_with_symlink_mode(
                        &file_ctx.file_path,
                        &root,
                        SymlinkMode::Off,
                    )
                    .await
                    .unwrap(),
                );
                file_ctx.file_root = root;
                file_pipeline.execute(&mut file_ctx).await.unwrap();
                ctx = file_ctx.http;
            }
            pipeline
                .execute_inverse(&mut ctx, pass.executed_stages)
                .await
                .unwrap();
            let Some(HttpResponse::Custom(response)) = ctx.res.take() else {
                panic!("no custom response");
            };
            let (parts, body) = response.into_parts();
            Reply {
                headers: parts.headers,
                body: body.collect().await.unwrap().to_bytes().to_vec(),
                request_headers: ctx.req.unwrap().headers().clone(),
            }
        })
    }
}

fn empty_body() -> UnsyncBoxBody<Bytes, io::Error> {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// The `Available-Dictionary` value for `content` (RFC 9842 section 2.2).
fn available(content: &[u8]) -> String {
    use base64::Engine as _;
    let hash = DictionaryHash::of_content(content);
    format!(
        ":{}:",
        base64::engine::general_purpose::STANDARD.encode(hash.as_bytes())
    )
}

// Requirement: no coding that the client asks for keeps the text that
// `replace` hides. The static file server compresses by default; without
// `replace` it does so here, too.
#[test]
fn a_static_file_is_not_compressed_before_the_replacement() {
    let server = Server::new(&Source::File, &[]);
    let control = Server::with(&Source::File, &[], &[]);
    for coding in ENCODINGS {
        let accept = [("accept-encoding", coding)];
        assert!(control.get(&accept).header("content-encoding").is_some());
        let reply = server.get(&accept);
        assert_eq!(reply.header("content-encoding"), None, "{coding}");
        assert_eq!(reply.body, REPLACED.repeat(REPEAT).as_bytes(), "{coding}");
    }
}

// Requirement: the same for a precompressed file and for a delta against a
// dictionary that the client has.
#[test]
fn a_sidecar_file_is_not_sent_in_place_of_the_replacement() {
    let settings: [(&str, &[&str]); 2] = [
        ("precompressed", &["true"]),
        ("precompressed_dictionaries", &["true"]),
    ];
    let server = Server::new(&Source::File, &settings);
    let control = Server::with(&Source::File, &settings, &[]);
    let hash = DictionaryHash::of_content(DICTIONARY);
    for site in [&server, &control] {
        let sidecar = |name: &str, content: &[u8]| {
            std::fs::write(site.dir.path().join(name), content).unwrap();
        };
        sidecar("page.html.gz", b"gzip sidecar");
        // The header of RFC 9842 section 5: a skippable frame with the hash.
        sidecar(
            &sidecar_file_name("page.html", &hash, DictionaryCoding::Zstandard),
            &[&b"\x5e\x2a\x4d\x18\x20\x00\x00\x00"[..], hash.as_bytes()].concat(),
        );
    }
    let dictionary = available(DICTIONARY);
    let offer = [
        ("accept-encoding", "gzip, dcz"),
        ("available-dictionary", dictionary.as_str()),
    ];
    for (request, coding) in [
        (&[("accept-encoding", "gzip")][..], "gzip"),
        (&offer, "dcz"),
    ] {
        let sent = control.get(request);
        assert_eq!(sent.header("content-encoding"), Some(coding));
        let reply = server.get(request);
        assert_eq!(reply.header("content-encoding"), None, "{coding}");
        assert_eq!(reply.body, REPLACED.repeat(REPEAT).as_bytes(), "{coding}");
    }
}

// Requirement: a backend gets the same request for unencoded content from
// every client. `identity` says so; without `Accept-Encoding` it could choose
// any coding (RFC 9110 section 12.5.3).
#[test]
fn a_backend_is_asked_for_unencoded_content() {
    let server = Server::new(&Source::Backend, &[]);
    let dictionary = available(DICTIONARY);
    for headers in [
        &[][..],
        &[("accept-encoding", "gzip"), ("accept-encoding", "br")],
        &[
            ("accept-encoding", "dcb"),
            ("available-dictionary", &dictionary),
        ],
        &[("a-im", "gzip")],
    ] {
        let reply = server.get(headers);
        assert_eq!(reply.body, REPLACED.as_bytes(), "{headers:?}");
        let request = server.backend.requests.lock().pop().unwrap();
        let accepted: Vec<_> = request.get_all("accept-encoding").iter().collect();
        assert_eq!(accepted, ["identity"], "{headers:?}");
        assert!(!request.contains_key("available-dictionary"));
        assert!(!request.contains_key("a-im"));
        // `handle_error` starts again from this request.
        for name in ["accept-encoding", "available-dictionary", "a-im"] {
            let sent: Vec<_> = headers
                .iter()
                .filter(|(sent_name, _)| *sent_name == name)
                .map(|(_, value)| *value)
                .collect();
            let kept: Vec<_> = reply.request_headers.get_all(name).iter().collect();
            assert_eq!(kept, sent, "{headers:?} {name}");
        }
    }
}

// Requirement: one unencoded entry of the cache answers every client, whatever
// it accepts, also when the response has `Vary: Accept-Encoding`. Without
// `replace`, the coding is part of the key and the encoded entry is used.
#[test]
fn a_cached_entry_is_unencoded_and_shared() {
    let server = Server::new(&Source::Backend, &[("cache", &[])]);
    let control = Server::with(&Source::Backend, &[("cache", &[])], &[]);
    for coding in ENCODINGS.into_iter().chain(["identity", ""]) {
        let reply = server.get(&[("accept-encoding", coding)]);
        assert_eq!(reply.header("content-encoding"), None, "{coding}");
        assert_eq!(reply.body, REPLACED.as_bytes(), "{coding}");
        assert_eq!(reply.header("vary"), Some("Accept-Encoding"), "{coding}");
    }
    assert_eq!(server.backend.requests.lock().len(), 1);

    for _ in 0..2 {
        let reply = control.get(&[("accept-encoding", "gzip")]);
        assert_eq!(reply.header("content-encoding"), Some("x-test"));
    }
    assert_eq!(control.backend.requests.lock().len(), 1);
}

// Requirement: dynamic compression encodes the replaced content with what the
// client accepts, for files, backends and the cache, and the response names
// `Accept-Encoding` in `Vary`.
#[test]
fn the_replaced_content_can_be_compressed() {
    for (source, settings, expected) in [
        (
            Source::File,
            &[("dynamic_compressed", &["true"][..])][..],
            REPLACED.repeat(REPEAT),
        ),
        (
            Source::Backend,
            &[("dynamic_compressed", &["true"]), ("cache", &[])],
            REPLACED.to_owned(),
        ),
    ] {
        let server = Server::new(&source, settings);
        // The second backend response is from the cache.
        for _ in 0..2 {
            let reply = server.get(&[("accept-encoding", "gzip")]);
            assert_eq!(reply.header("content-encoding"), Some("gzip"));
            assert!(reply.header("vary").unwrap().contains("Accept-Encoding"));
            let mut decoded = String::new();
            flate2::read::GzDecoder::new(reply.body.as_slice())
                .read_to_string(&mut decoded)
                .unwrap();
            assert_eq!(decoded, expected);
        }
        // The dictionary offer, too, reaches the compression only.
        let dictionary = available(DICTIONARY);
        let reply = server.get(&[
            ("accept-encoding", "dcz"),
            ("available-dictionary", &dictionary),
        ]);
        assert_eq!(reply.header("content-encoding"), Some("dcz"));
        assert!(
            reply
                .header("vary")
                .unwrap()
                .contains("Available-Dictionary")
        );

        let reply = server.get(&[]);
        assert_eq!(reply.header("content-encoding"), None);
        assert_eq!(reply.body, expected.as_bytes());
        let requests = server.backend.requests.lock().len();
        assert_eq!(requests, usize::from(matches!(source, Source::Backend)));
    }
}
