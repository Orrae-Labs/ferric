//! Directory listing generation stage

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Local};
use ferric_core::cast::u64_to_f64;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferric_http::span::HttpContextSpanExt;
use ferric_http::util::anti_xss::anti_xss;
use ferric_http::{HttpFileContext, format_page};
use ferric_observability::{LogLevel, TraceAttributeValue};
use http::{Method, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};

use super::reply::{
    FileProblem, Outcome, Reply, empty_body, method_reply, requested_metadata, respond,
};
use crate::util::file_stream::read_whole;

pub struct DirectoryListingStage;

/// What a directory has to list.
struct DirectoryEntries {
    entries: Vec<DirectoryListingEntry>,
    /// Why entries are missing, one error for each.
    errors: Vec<io::Error>,
}

struct DirectoryListingEntry {
    file_name: OsString,
    extension: Option<String>,
    metadata: Option<DirectoryListingMetadata>,
}

struct DirectoryListingMetadata {
    kind: EntryKind,
    modified: Option<SystemTime>,
}

enum EntryKind {
    Directory,
    File {
        size: u64,
    },
    /// A symlink that was not followed, a FIFO, a socket or a device.
    Other,
}

impl Default for DirectoryListingStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

#[async_trait(?Send)]
impl Stage<HttpFileContext> for DirectoryListingStage {
    #[inline]
    fn name(&self) -> &'static str {
        "directory_listing"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::Before("static_file".to_string())]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        if !requested_metadata(ctx)?.is_some_and(|metadata| metadata.is_dir()) {
            return Ok(StageOutcome::Continue);
        }

        let dir_path_str = ctx.file_path.to_string_lossy().to_string();
        ctx.get_span_attributes().insert(
            "ferric.static.dir_path",
            TraceAttributeValue::String(dir_path_str.clone()),
        );
        custom_access_log_fields(&mut ctx.http).insert(
            "ferric.static.dir_path".into(),
            CustomAccessLogField::String(dir_path_str),
        );

        let reply = listing_reply(ctx).await?;
        respond(ctx, reply);
        Ok(StageOutcome::Stop)
    }
}

/// Answers a request for a directory. The request and the directory stay in
/// the context, for the stages after a timeout or an error.
///
/// # Errors
///
/// Returns an error when the directory cannot be read.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn listing_reply(ctx: &HttpFileContext) -> Result<Reply, PipelineError> {
    let (Some(request), Some(directory)) = (&ctx.http.req, &ctx.file) else {
        return Err(PipelineError::custom("the request has no directory"));
    };
    if let Some(reply) = method_reply(request.method()) {
        return Ok(reply);
    }
    if !ctx.http.configuration.get_flag("directory_listing", false) {
        return Ok(Reply::builtin(403, None, Outcome::ListingDisabled));
    }

    let DirectoryEntries { entries, errors } = zincio::spawn_blocking({
        let dir_path = ctx.file_path.clone();
        move || read_directory_entries(dir_path)
    })
    .await
    .map_err(|e| PipelineError::custom(format!("failed to spawn blocking task: {e}")))
    .and_then(|r| r.map_err(|e| PipelineError::custom(e.to_string())))?;
    for error in &errors {
        FileProblem {
            level: LogLevel::Warn,
            summary: "A directory listing is incomplete",
            action: "The listing has not all entries of",
            path: &ctx.file_path,
            error,
        }
        .log_for(ctx);
    }

    let description = read_description(
        &ctx.file_path.join(".maindesc"),
        &ctx.file_root,
        directory.symlink_mode(),
    )
    .await;

    let request_path = ctx
        .http
        .original_uri
        .as_ref()
        .unwrap_or_else(|| request.uri())
        .path();

    let html = generate_directory_listing(entries, request_path, description);

    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::CONTENT_LENGTH, html.len());

    let body = if request.method() == Method::HEAD {
        empty_body()
    } else {
        Full::new(Bytes::from(html))
            .map_err(|never| match never {})
            .boxed_unsync()
    };

    Ok(Reply::custom(builder, body, Outcome::Listing))
}

/// Reads the directory's `.maindesc` description, or `None` when it does
/// not exist, cannot be read, or is not UTF-8.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn read_description(path: &Path, root: &Path, symlink_mode: SymlinkMode) -> Option<String> {
    let description = ReusedFile::open_with_symlink_mode(path, root, symlink_mode)
        .await
        .ok()?;
    String::from_utf8(read_whole(&description).await.ok()?).ok()
}

/// The name of an entry for the listing, with a link when it has one. A
/// request path is UTF-8, so no URL names a file whose name is not.
fn entry_link(path_without_slashes: &str, file_name: &OsString, suffix: &str) -> String {
    file_name.to_str().map_or_else(
        || anti_xss(&file_name.to_string_lossy()),
        |file_name| {
            let href = format!(
                "{path_without_slashes}/{}{suffix}",
                urlencoding::encode(file_name)
            );
            format!(
                "<a href=\"{}\">{}</a>",
                anti_xss(&href),
                anti_xss(file_name)
            )
        },
    )
}

fn file_icon(ext: Option<&str>) -> &'static str {
    match ext {
        // Images
        Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "ico" | "bmp" | "tiff" | "tif") => {
            "\u{1f5bc}\u{fe0f}"
        }
        // Audio
        Some("mp3" | "wav" | "ogg" | "flac" | "aac") => "🎵",
        // Video
        Some("mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm") => "🎥",
        // Documents
        Some("pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt") => "🧾",
        // Packages/archives
        Some(
            "zip" | "rar" | "tar" | "gz" | "xz" | "bz2" | "7z" | "iso" | "msi" | "deb" | "rpm",
        ) => "📦",
        // Binaries
        Some("exe" | "dll" | "jar" | "cgi" | "com") => "⚙️",
        // Scripts
        Some("js" | "ts" | "py" | "php" | "pl" | "sh" | "rb" | "bat" | "ps1") => "📜",
        // Fonts
        Some("ttf" | "otf" | "woff" | "woff2") => "🅰️",
        // CSS
        Some("css") => "🎨",
        // Default
        _ => "📄",
    }
}

fn generate_directory_listing(
    entries: Vec<DirectoryListingEntry>,
    request_path: &str,
    description: Option<String>,
) -> String {
    let path_without_slashes = request_path.trim_end_matches('/');
    let return_path = path_without_slashes
        .rsplit_once('/')
        .map_or_else(String::new, |(parent, _)| format!("{parent}/"));

    let mut rows = Vec::new();
    if !path_without_slashes.is_empty() {
        rows.push(format!(
            "<tr><td class=\"directory-filename\"><span class=\"directory-icon\">⬆️</span>\
            <a href=\"{}\" class=\"directory-parent\">Parent directory</a></td>\
             <td class=\"directory-size\">—</td><td class=\"directory-date\">—</td></tr>",
            anti_xss(&return_path)
        ));
    }
    let no_entries = entries.is_empty();

    for entry in entries {
        let Some(metadata) = entry.metadata else {
            let link = format!(
                "<span class=\"directory-icon\">⚠️</span>{}",
                entry_link(path_without_slashes, &entry.file_name, "")
            );
            rows.push(format!(
                "<tr><td class=\"directory-filename\">{link}</td>\
                 <td class=\"directory-size\">—</td><td class=\"directory-date\">—</td></tr>"
            ));
            continue;
        };

        let (icon, suffix) = match metadata.kind {
            EntryKind::Directory => ("📁", "/"),
            EntryKind::File { .. } | EntryKind::Other => {
                (file_icon(entry.extension.as_deref()), "")
            }
        };

        let link = format!(
            "<span class=\"directory-icon\">{icon}</span>{}",
            entry_link(path_without_slashes, &entry.file_name, suffix)
        );

        let size = match metadata.kind {
            EntryKind::File { size } => anti_xss(&sizify(size, false)),
            EntryKind::Directory | EntryKind::Other => "—".to_string(),
        };

        let date = metadata.modified.map_or_else(
            || "—".to_string(),
            |mtime| {
                let dt: DateTime<Local> = mtime.into();
                anti_xss(&dt.format("%a %b %d %Y").to_string())
            },
        );

        rows.push(format!(
            "<tr><td class=\"directory-filename\">{link}</td>\
             <td class=\"directory-size\">{size}</td><td class=\"directory-date\">{date}</td></tr>"
        ));
    }

    if no_entries {
        rows.push(
            "<tr><td class=\"directory-filename\">No files found</td>\
             <td class=\"directory-size\"></td><td class=\"directory-date\"></td></tr>"
                .to_string(),
        );
    }

    let body = format!(
        "<main>\n\
         <header class=\"directory-header\">\
         <h1>Directory: <span class=\"directory-path\">{}</span></h1></header>\n\
         <table class=\"directory-listing\">\n\
         <thead><tr><th class=\"directory-filename\">Name</th>\
         <th class=\"directory-size\">Size</th>\
         <th class=\"directory-date\">Modified</th></tr></thead>\n\
         <tbody>\n{}\n</tbody>\n</table>{}\n</main>",
        anti_xss(request_path),
        rows.join("\n"),
        description.map_or_default(|d| format!(
            "\n<pre class=\"directory-description\">{}</pre>",
            anti_xss(&d)
        ))
    );

    let css_common = ferric_http::util::CSS_COMMON;
    let css_directory = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/directory.css"));

    format_page!(
        body,
        &format!("Directory: {request_path}"),
        vec![css_common, css_directory]
    )
}

/// Reads what the directory has to list.
///
/// # Errors
///
/// Returns the error from opening the directory.
fn read_directory_entries(dir_path: PathBuf) -> io::Result<DirectoryEntries> {
    // Had to use std::fs, since zincio::fs doesn't have read_dir...
    Ok(listed_entries(std::fs::read_dir(dir_path)?))
}

/// The entries that a listing has, sorted by name, and what could not be read.
fn listed_entries(
    directory: impl Iterator<Item = io::Result<std::fs::DirEntry>>,
) -> DirectoryEntries {
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for entry in directory {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        let file_name = entry.file_name();
        if file_name.as_encoded_bytes().starts_with(b".") {
            continue;
        }

        let path = entry.path();
        let extension = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_owned);
        let metadata = entry
            .metadata()
            .ok()
            .map(|metadata| DirectoryListingMetadata {
                kind: if metadata.is_dir() {
                    EntryKind::Directory
                } else if metadata.is_file() {
                    EntryKind::File {
                        size: metadata.len(),
                    }
                } else {
                    EntryKind::Other
                },
                modified: metadata.modified().ok(),
            });

        entries.push(DirectoryListingEntry {
            file_name,
            extension,
            metadata,
        });
    }

    entries.sort_by(|left, right| left.file_name.cmp(&right.file_name));
    DirectoryEntries { entries, errors }
}

// Sizify function taken from SVR.JS and rewritten from JavaScript to Rust
// SVR.JS is licensed under MIT, so below is the copyright notice:
//
// Copyright (c) 2018-2025 SVR.JS
// Portions of this file are derived from SVR.JS (https://git.svrjs.org/svrjs/svrjs).
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//

/// Converts the file size into a human-readable one
fn sizify(bytes: u64, add_i: bool) -> String {
    if bytes == 0 {
        return "0".to_string();
    }

    // A `u64` is below 2^64, so exa (2^60) is the largest prefix it reaches.
    let (prefix, unit) = match bytes.ilog2() / 10 {
        0 => ("", 1_u64),
        1 => ("K", 1 << 10),
        2 => ("M", 1 << 20),
        3 => ("G", 1 << 30),
        4 => ("T", 1 << 40),
        5 => ("P", 1 << 50),
        _ => ("E", 1 << 60),
    };
    let decimal_points = match (bytes / unit).checked_ilog10() {
        None | Some(0) => 2,
        Some(1) => 1,
        Some(_) => 0,
    };

    let size = ((u64_to_f64(bytes) / u64_to_f64(unit)) * 10_f64.powi(decimal_points)).ceil()
        / 10_f64.powi(decimal_points);
    let binary_marker = if add_i && !prefix.is_empty() { "i" } else { "" };

    format!("{size}{prefix}{binary_marker}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sizify_zero_bytes() {
        assert_eq!(sizify(0, false), "0");
    }

    #[test]
    fn test_sizify_small_values() {
        assert_eq!(sizify(1000, false), "1000");
        assert_eq!(sizify(1024, false), "1K");
    }

    #[test]
    fn test_sizify_larger_values() {
        assert_eq!(sizify(1_048_576, false), "1M");
        assert_eq!(sizify(1_073_741_824, false), "1G");
        assert_eq!(sizify(1_099_511_627_776, false), "1T");
        assert_eq!(sizify(1_125_899_906_842_624, false), "1P");
        assert_eq!(sizify(1_152_921_504_606_846_976, false), "1E");
    }

    #[test]
    fn test_sizify_add_i_suffix() {
        assert_eq!(sizify(1024, true), "1Ki");
        assert_eq!(sizify(1_048_576, true), "1Mi");
        assert_eq!(sizify(1_073_741_824, true), "1Gi");
    }

    #[test]
    fn test_sizify_no_i_suffix() {
        assert_eq!(sizify(1024, false), "1K");
        assert_eq!(sizify(1_048_576, false), "1M");
        assert_eq!(sizify(1_073_741_824, false), "1G");
    }

    #[test]
    fn test_sizify_largest_value_uses_exa() {
        assert_eq!(sizify(u64::MAX, false), "16E");
    }

    // Requirement: the parent link drops the last path segment and keeps a
    // trailing slash; the root has no parent link.
    #[test]
    fn listing_links_to_the_parent_directory() {
        for (request_path, parent) in [
            ("/a/b/", Some("/a/")),
            ("/a/b", Some("/a/")),
            ("/a//", Some("/")),
            ("/", None),
            ("", None),
        ] {
            let html = generate_directory_listing(Vec::new(), request_path, None);
            let parent_link = parent.map(|parent| {
                format!("<a href=\"{parent}\" class=\"directory-parent\">Parent directory</a>")
            });
            match parent_link {
                Some(link) => assert!(html.contains(&link), "{request_path}"),
                None => assert!(!html.contains("Parent directory"), "{request_path}"),
            }
        }
    }

    // Requirement: a directory with no listed entries says so, also below
    // the root where the parent link is the only other row.
    #[test]
    fn empty_listing_says_no_files_found() {
        for request_path in ["/", "/a/"] {
            let html = generate_directory_listing(Vec::new(), request_path, None);
            assert!(html.contains("No files found"), "{request_path}");
        }
        let entries = vec![DirectoryListingEntry {
            file_name: "file.txt".into(),
            extension: Some("txt".to_owned()),
            metadata: None,
        }];
        let html = generate_directory_listing(entries, "/a/", None);
        assert!(!html.contains("No files found"));
        assert!(html.contains("<a href=\"/a/file.txt\">file.txt</a>"));
    }

    // Requirement: a directory links with a trailing slash and shows no
    // size, a regular file shows its size, and any other entry shows its
    // extension's icon and no size.
    #[test]
    fn listing_rows_follow_the_entry_kind() {
        let entry = |filename: &str, kind| DirectoryListingEntry {
            file_name: filename.into(),
            extension: filename.rsplit_once('.').map(|(_, ext)| ext.to_owned()),
            metadata: Some(DirectoryListingMetadata {
                kind,
                modified: None,
            }),
        };
        let html = generate_directory_listing(
            vec![
                entry("dir", EntryKind::Directory),
                entry("file.css", EntryKind::File { size: 2048 }),
                entry("pipe.css", EntryKind::Other),
            ],
            "/",
            None,
        );
        let size_cell = |size: &str| format!("<td class=\"directory-size\">{size}</td>");
        assert!(
            html.contains("<span class=\"directory-icon\">📁</span><a href=\"/dir/\">dir</a></td>")
        );
        assert!(html.contains(&format!(
            "<span class=\"directory-icon\">🎨</span><a href=\"/file.css\">file.css</a></td>\
             {}",
            size_cell("2K")
        )));
        assert!(html.contains(&format!(
            "<span class=\"directory-icon\">🎨</span><a href=\"/pipe.css\">pipe.css</a></td>\
             {}",
            size_cell("—")
        )));
        assert!(html.contains(&format!("<a href=\"/dir/\">dir</a></td>{}", size_cell("—"))));
    }

    // Requirement: an entry that cannot be read is reported and the others are
    // listed; dotfiles are left out.
    #[test]
    fn unreadable_entries_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b", "a", ".hidden"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let broken = std::iter::once(Err(io::ErrorKind::PermissionDenied.into()));
        let listed = listed_entries(broken.chain(std::fs::read_dir(dir.path()).unwrap()));
        let names: Vec<_> = listed
            .entries
            .iter()
            .map(|entry| &entry.file_name)
            .collect();
        assert_eq!(names, ["a", "b"]);
        let errors: Vec<_> = listed.errors.iter().map(io::Error::kind).collect();
        assert_eq!(errors, [io::ErrorKind::PermissionDenied]);
    }

    // Requirement: no link leads to an error. A request path is UTF-8, so a
    // file with another name has none.
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_has_no_link() {
        use std::os::unix::ffi::OsStringExt as _;

        let entry = |file_name: &[u8]| DirectoryListingEntry {
            file_name: OsString::from_vec(file_name.to_vec()),
            extension: None,
            metadata: None,
        };
        let html = generate_directory_listing(
            vec![entry(b"caf\xe9<"), entry("café".as_bytes())],
            "/",
            None,
        );
        assert!(html.contains("caf\u{fffd}&lt;"));
        assert!(!html.contains("%EF%BF%BD"));
        assert!(html.contains("<a href=\"/caf%C3%A9\">café</a>"));
    }

    #[test]
    fn test_sizify_decimal_points() {
        assert_eq!(sizify(1500, false), "1.47K");
        assert_eq!(sizify(1_500_000, false), "1.44M");
        assert_eq!(sizify(1_500_000_000, false), "1.4G");
    }

    #[test]
    fn test_sizify_edge_cases() {
        assert_eq!(sizify(1, false), "1");
        assert_eq!(sizify(1023, false), "1023");
        assert_eq!(sizify(1025, false), "1.01K");
    }
}
