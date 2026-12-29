//! Compression-related utilities for static file serving.

use async_compression::Level;
use async_compression::brotli::EncoderParams;
use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder, ZlibEncoder, ZstdEncoder};
use async_compression::zstd::CParameter;
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, StreamBody};

use super::file_stream::FileStream;

const COMPRESSED_STREAM_READER_BUFFER_SIZE: usize = 16384;

/// Declares the enum and its `ALL` list from one variant list, so a variant
/// cannot be missing from `ALL`.
macro_rules! content_codings {
    ($(#[$attr:meta])* $($variant:ident),+ $(,)?) => {
        $(#[$attr])*
        pub(crate) enum ContentCoding {
            $($variant,)+
        }

        impl ContentCoding {
            pub(crate) const ALL: &[Self] = &[$(Self::$variant,)+];
        }
    };
}

content_codings! {
    /// A content coding other than identity. The variants are in the server's
    /// preference order.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[expect(
        clippy::redundant_pub_crate,
        reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
    )]
    Zstd,
    Brotli,
    Gzip,
    Deflate,
}

impl ContentCoding {
    #[inline]
    pub(crate) const fn token(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Deflate => "deflate",
            Self::Zstd => "zstd",
        }
    }

    /// The extension a precompressed variant adds to the file name.
    #[inline]
    pub(crate) const fn precompressed_ext(self) -> &'static str {
        match self {
            Self::Gzip => "gz",
            Self::Brotli => "br",
            Self::Deflate => "deflate",
            Self::Zstd => "zst",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Compression {
    Coded(ContentCoding),
    Identity,
}

impl Compression {
    pub(crate) fn in_preference_order() -> impl Iterator<Item = Self> {
        ContentCoding::ALL
            .iter()
            .copied()
            .map(Self::Coded)
            .chain(std::iter::once(Self::Identity))
    }

    /// The coding applied to the body, or `None` for identity.
    #[inline]
    pub(crate) const fn coding(self) -> Option<ContentCoding> {
        match self {
            Self::Coded(coding) => Some(coding),
            Self::Identity => None,
        }
    }

    #[inline]
    pub(crate) const fn accept_token(self) -> &'static str {
        match self {
            Self::Coded(coding) => coding.token(),
            Self::Identity => "identity",
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) static NON_COMPRESSIBLE_FILE_EXTENSIONS: phf::Set<&'static str> = phf::phf_set! {
    "7z",
    "air",
    "amlx",
    "apk",
    "apng",
    "appinstaller",
    "appx",
    "appxbundle",
    "arj",
    "au",
    "avif",
    "bdoc",
    "boz",
    "br",
    "bz",
    "bz2",
    "caf",
    "class",
    "doc",
    "docx",
    "dot",
    "dvi",
    "ear",
    "epub",
    "flv",
    "gdoc",
    "gif",
    "gsheet",
    "gslides",
    "gz",
    "iges",
    "igs",
    "jar",
    "jnlp",
    "jp2",
    "jpe",
    "jpeg",
    "jpf",
    "jpg",
    "jpg2",
    "jpgm",
    "jpm",
    "jpx",
    "kmz",
    "latex",
    "m1v",
    "m2a",
    "m2v",
    "m3a",
    "m4a",
    "mesh",
    "mk3d",
    "mks",
    "mkv",
    "mov",
    "mp2",
    "mp2a",
    "mp3",
    "mp4",
    "mp4a",
    "mp4v",
    "mpe",
    "mpeg",
    "mpg",
    "mpg4",
    "mpga",
    "msg",
    "msh",
    "msix",
    "msixbundle",
    "odg",
    "odp",
    "ods",
    "odt",
    "oga",
    "ogg",
    "ogv",
    "ogx",
    "opus",
    "p12",
    "pdf",
    "pfx",
    "pgp",
    "pkpass",
    "png",
    "pot",
    "pps",
    "ppt",
    "pptx",
    "qt",
    "ser",
    "silo",
    "sit",
    "snd",
    "spx",
    "stpxz",
    "stpz",
    "swf",
    "tif",
    "tiff",
    "ubj",
    "usdz",
    "vbox-extpack",
    "vrml",
    "war",
    "wav",
    "weba",
    "webm",
    "wmv",
    "wrl",
    "x3dbz",
    "x3dvz",
    "xla",
    "xlc",
    "xlm",
    "xls",
    "xlsx",
    "xlt",
    "xlw",
    "xpi",
    "xps",
    "zip",
    "zst",
};

macro_rules! compress_streaming {
    ($fn_name:ident, $compression:expr) => {
        #[expect(clippy::redundant_pub_crate, reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`")]
        pub(crate) fn $fn_name(
            file: ferric_http::file_descriptor::ReusedFile,
            len: Option<u64>,
        ) -> UnsyncBoxBody<Bytes, std::io::Error> {
            use tokio_util::io::{ReaderStream, StreamReader};
            let reader = StreamReader::new(FileStream::new(file, 0, len));
            let encoder = ($compression)(reader);
            StreamBody::new(
                ReaderStream::with_capacity(encoder, COMPRESSED_STREAM_READER_BUFFER_SIZE)
                    .map_ok(Frame::data),
            )
            .boxed_unsync()
        }
    };
}

compress_streaming!(compress_streaming_gzip, |reader| {
    GzipEncoder::with_quality(reader, Level::Precise(4))
});
// RFC 9110 section 8.4.1.2: the `deflate` coding is the zlib format.
compress_streaming!(compress_streaming_deflate, |reader| {
    ZlibEncoder::with_quality(reader, Level::Precise(4))
});
compress_streaming!(compress_streaming_brotli, |reader| {
    BrotliEncoder::with_params(
        reader,
        EncoderParams::default()
            .quality(Level::Precise(4))
            .window_size(17)
            .block_size(18),
    )
});
compress_streaming!(compress_streaming_zstd, |reader| {
    ZstdEncoder::with_quality_and_params(
        reader,
        Level::Precise(4),
        &[CParameter::window_log(17), CParameter::hash_log(10)],
    )
});

#[cfg(test)]
mod tests {
    use std::io::Read;

    use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
    use http_body_util::BodyExt;

    use super::compress_streaming_deflate;

    // Requirement: the `deflate` coding is the zlib format (RFC 9110 section 8.4.1.2).
    #[test]
    fn deflate_is_the_zlib_format() {
        let content = "body { color: red }\n".repeat(64);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("style.css");
        std::fs::write(&path, &content).unwrap();
        let runtime = zincio::RuntimeBuilder::new().build().unwrap();
        let compressed = runtime.block_on(async move {
            let file = ReusedFile::open_with_symlink_mode(&path, dir.path(), SymlinkMode::Off)
                .await
                .unwrap();
            let body = compress_streaming_deflate(file, None);
            body.collect().await.unwrap().to_bytes()
        });
        let mut decoded = String::new();
        flate2::read::ZlibDecoder::new(compressed.as_ref())
            .read_to_string(&mut decoded)
            .unwrap();
        assert_eq!(decoded, content);
    }
}
