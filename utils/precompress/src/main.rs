#![forbid(unsafe_code)]

pub mod atomic_file;
pub mod dictionary;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Arg, ArgAction, ArgMatches, Command, crate_name, crate_version};

use std::io::Write as _;

use crate::atomic_file::write_atomically;
use crate::dictionary::{
    DeltaOutcome, DeltaReport, DictionarySources, DirectoryIndexes, PathError, PlainSizes,
    PreviousBuild,
};

/// Default number of earlier versions to build deltas against.
const DEFAULT_MAX_DICTIONARIES: &str = "3";

const NON_COMPRESSIBLE_EXTENSIONS: &[&str] = &[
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
];

fn command() -> Command {
    Command::new(crate_name!())
        .version(crate_version!())
        .about("A utility that precompresses static files for Ferric")
        .arg(
            Arg::new("assets")
                .help("The path to the static assets (it can be a directory or a file)")
                .required(true)
                .action(ArgAction::Append)
                .value_parser(PathBuf::from_str),
        )
        .arg(
            Arg::new("threads")
                .long("threads")
                .short('t')
                .help("The number of threads to use for compression")
                .default_value("64")
                .action(ArgAction::Set)
                .value_parser(usize::from_str),
        )
        .arg(
            Arg::new("dictionaries")
                .long("dictionaries")
                .help("Also build RFC 9842 dictionary-compressed deltas (dcz, dcb) of versioned assets, such as app.3f9a1c2b.js, against their earlier versions in the same directory")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("previous")
                .long("previous")
                .help("A copy of the previous build. Earlier versions are also looked up at the same relative path in it. Implies --dictionaries")
                .action(ArgAction::Set)
                .value_parser(PathBuf::from_str),
        )
        .arg(
            Arg::new("max_dictionaries")
                .long("max-dictionaries")
                .help("How many earlier versions, newest first, to build deltas against")
                .default_value(DEFAULT_MAX_DICTIONARIES)
                .action(ArgAction::Set)
                .value_parser(usize::from_str),
        )
        .arg(
            Arg::new("check")
                .long("check")
                .help("Write nothing; report deltas that are stale or whose header does not match their name, and note versioned assets with no deltas. Exits with status 1 if a delta is stale or mismatched")
                .action(ArgAction::SetTrue),
        )
}

/// The assets at `path`, which is a file or a directory.
fn get_paths(path: &Path) -> Result<Vec<PathBuf>, PathError> {
    let metadata = std::fs::metadata(path).map_err(|error| PathError::new(path, error))?;
    if metadata.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    let mut paths = Vec::new();
    list_directory(path, &mut Vec::new(), &mut paths)?;
    Ok(paths)
}

/// Adds the assets under `directory` to `paths`. `ancestors` are the resolved
/// directories that the walk is in.
fn list_directory(
    directory: &Path,
    ancestors: &mut Vec<PathBuf>,
    paths: &mut Vec<PathBuf>,
) -> Result<(), PathError> {
    let on_directory = |error| PathError::new(directory, error);
    let resolved = directory.canonicalize().map_err(on_directory)?;
    // A link to a directory above it would never end.
    if ancestors.contains(&resolved) {
        return Ok(());
    }
    ancestors.push(resolved);
    for entry in std::fs::read_dir(directory).map_err(on_directory)? {
        let path = entry.map_err(on_directory)?.path();
        let is_skipped = is_skipped_name(&path);
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => list_directory(&path, ancestors, paths)?,
            Ok(metadata) if metadata.is_file() && !is_skipped => paths.push(path),
            Err(error) if !is_skipped => return Err(PathError::new(&path, error)),
            Ok(_) | Err(_) => {}
        }
    }
    ancestors.pop();
    Ok(())
}

/// Whether the name says that the file is a sidecar or already compressed.
fn is_skipped_name(path: &Path) -> bool {
    let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    // Compressed files, including dictionary deltas
    matches!(extension, "gz" | "deflate" | "br" | "zst" | "dcb" | "dcz")
        // A sidecar left half-written by an interrupted run
        || extension.starts_with("tmp-")
        || NON_COMPRESSIBLE_EXTENSIONS.contains(&extension)
}

/// The path of `asset` with `.<ext>` added, which is where the static file module
/// looks for a sidecar.
fn sidecar_path(asset: &Path, ext: &str) -> PathBuf {
    let mut sidecar = asset.as_os_str().to_owned();
    sidecar.push(".");
    sidecar.push(ext);
    PathBuf::from(sidecar)
}

/// Writes the sidecar of `asset` with the extension `ext`, which `encode` writes
/// from the open asset.
fn write_sidecar(
    asset: &Path,
    ext: &str,
    encode: impl FnOnce(&mut std::fs::File, &mut std::fs::File) -> std::io::Result<()>,
) -> Result<(), PathError> {
    let mut input = std::fs::File::open(asset).map_err(|error| PathError::new(asset, error))?;
    write_atomically(&sidecar_path(asset, ext), |output| {
        encode(&mut input, output)
    })
}

fn compress_asset_gzip(path: &Path) -> Result<(), PathError> {
    write_sidecar(path, "gz", |input, output| {
        let mut encoder = flate2::write::GzEncoder::new(output, flate2::Compression::default());
        std::io::copy(input, &mut encoder)?;
        encoder.finish().map(|_output| ())
    })
}

fn compress_asset_deflate(path: &Path) -> Result<(), PathError> {
    write_sidecar(path, "deflate", |input, output| {
        // RFC 9110 section 8.4.1.2: the `deflate` coding is the zlib format.
        let mut encoder = flate2::write::ZlibEncoder::new(output, flate2::Compression::default());
        std::io::copy(input, &mut encoder)?;
        encoder.finish().map(|_output| ())
    })
}

fn compress_asset_brotli(path: &Path) -> Result<(), PathError> {
    write_sidecar(path, "br", |input, output| {
        brotli::enc::BrotliCompress(input, output, &brotli::enc::BrotliEncoderParams::default())
            .map(|_output_len| ())
    })
}

fn compress_asset_zstd(path: &Path) -> Result<(), PathError> {
    write_sidecar(path, "zst", |input, output| {
        let mut encoder = zstd::Encoder::new(output, 0)?;
        encoder.window_log(17)?; // Limit the Zstandard window size to 128K (2^17 bytes) to support many HTTP clients
        std::io::copy(input, &mut encoder)?;
        encoder.finish().map(|_output| ())
    })
}

/// Why an asset could not be compressed.
#[derive(Debug)]
enum CompressError {
    /// Writing a `.gz`, `.deflate`, `.br` or `.zst` sidecar failed.
    Sidecar(PathError),
    /// Reading the size of a sidecar failed.
    SidecarSize(std::io::Error),
    /// A sidecar is larger than `usize` can count, so a delta's size
    /// cannot be compared with it.
    SidecarTooLarge { len: u64 },
    /// Building a dictionary delta failed.
    Delta(dictionary::DeltaError),
    /// Writing the delta report to standard output failed.
    Report(std::io::Error),
}

impl std::fmt::Display for CompressError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sidecar(error) => error.fmt(formatter),
            Self::SidecarSize(error) | Self::Report(error) => error.fmt(formatter),
            Self::SidecarTooLarge { len } => write!(
                formatter,
                "a sidecar of {len} bytes is too large to compare with a delta"
            ),
            Self::Delta(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for CompressError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sidecar(error) => std::error::Error::source(error),
            Self::SidecarSize(error) | Self::Report(error) => std::error::Error::source(error),
            Self::SidecarTooLarge { .. } => None,
            Self::Delta(error) => std::error::Error::source(error),
        }
    }
}

/// Compresses an asset using multiple compression algorithms, then builds
/// dictionary deltas when `dictionaries` is set.
fn compress_asset(
    path: &Path,
    dictionaries: Option<(&DictionarySources, &DirectoryIndexes)>,
) -> Result<(), CompressError> {
    compress_asset_gzip(path).map_err(CompressError::Sidecar)?;
    compress_asset_deflate(path).map_err(CompressError::Sidecar)?;
    compress_asset_brotli(path).map_err(CompressError::Sidecar)?;
    compress_asset_zstd(path).map_err(CompressError::Sidecar)?;
    if let Some((sources, indexes)) = dictionaries {
        let plain_sizes = PlainSizes {
            zstd: sidecar_len(path, "zst")?,
            brotli: sidecar_len(path, "br")?,
        };
        let reports = dictionary::build_deltas(path, sources, plain_sizes, indexes)
            .map_err(CompressError::Delta)?;
        match write_delta_reports(path, &reports) {
            // Standard output was closed, as by `| head`. The deltas are
            // already written; only their report stops.
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
            Err(error) => return Err(CompressError::Report(error)),
            Ok(()) => {}
        }
    }
    Ok(())
}

/// Writes one line per delta of `path` to standard output.
fn write_delta_reports(path: &Path, reports: &[DeltaReport]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    for report in reports {
        match report.outcome {
            DeltaOutcome::Written => writeln!(
                stdout,
                "Wrote {} delta of {} against {}",
                report.coding.token(),
                path.display(),
                report.dictionary.display()
            )?,
            DeltaOutcome::NotSmaller => writeln!(
                stdout,
                "Skipped {} delta of {} against {}: not smaller than without a dictionary",
                report.coding.token(),
                path.display(),
                report.dictionary.display()
            )?,
        }
    }
    Ok(())
}

fn sidecar_len(path: &Path, ext: &str) -> Result<usize, CompressError> {
    let len = std::fs::metadata(sidecar_path(path, ext))
        .map_err(CompressError::SidecarSize)?
        .len();
    usize::try_from(len).map_err(|_too_large| CompressError::SidecarTooLarge { len })
}

/// The directory an asset argument names: itself, or the directory that
/// holds a file.
fn asset_root(assets_pathbuf: &Path) -> PathBuf {
    if assets_pathbuf.is_dir() {
        assets_pathbuf.to_path_buf()
    } else {
        dictionary::asset_directory(assets_pathbuf).to_path_buf()
    }
}

/// Where an asset's sidecars are written: the asset's own path with its
/// directory resolved. Two inputs with the same key would write the same
/// `.gz`, `.deflate`, `.br`, `.zst` and delta files.
///
/// Only the directory is canonicalized. Sidecars go next to the name the
/// asset was listed under, so a symbolic link to a file gets sidecars of its
/// own and is a different asset from its target. A symbolic link to a
/// directory, `.` and `..` all resolve to the same directory, and a bare file
/// name is in the current directory.
///
/// A directory that cannot be resolved is an error, not a key: keying the
/// path as spelled would let two spellings of one file through as two jobs.
fn sidecar_key(path: &Path) -> std::io::Result<PathBuf> {
    let Some(name) = path.file_name() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the path does not name a file",
        ));
    };
    Ok(dictionary::asset_directory(path).canonicalize()?.join(name))
}

/// Drops every asset already listed, keeping the first entry for each
/// sidecar location ([`sidecar_key`]), so overlapping arguments such as
/// `dist dist/app.js` never schedule two jobs that write the same sidecars
/// at once.
///
/// The two entries can disagree on where earlier versions are found: with
/// `--previous`, `dist` maps `dist/js/app.js` to `<previous>/js/app.js`, but
/// `dist/js/app.js` alone maps it to `<previous>/app.js`. The first argument
/// wins, and each disagreement is returned for the caller to report.
fn without_duplicates<T: PartialEq>(
    paths: Vec<(PathBuf, T)>,
) -> Result<Deduplicated<T>, (PathBuf, std::io::Error)> {
    // The first entry for each key, with its position in `paths` so the
    // kept entries can be put back in argument order.
    let mut first_by_key: std::collections::HashMap<PathBuf, (usize, PathBuf, T)> =
        std::collections::HashMap::with_capacity(paths.len());
    let mut conflicts = Vec::new();
    for (position, (path, sources)) in paths.into_iter().enumerate() {
        let key = match sidecar_key(&path) {
            Ok(key) => key,
            Err(err) => return Err((path, err)),
        };
        match first_by_key.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                let (_position, first, first_sources) = entry.get();
                if *first_sources != sources {
                    conflicts.push(SourceConflict {
                        dropped: path,
                        kept: first.clone(),
                    });
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((position, path, sources));
            }
        }
    }
    let mut kept: Vec<(usize, PathBuf, T)> = first_by_key.into_values().collect();
    kept.sort_unstable_by_key(|(position, _path, _sources)| *position);
    let kept = kept
        .into_iter()
        .map(|(_position, path, sources)| (path, sources))
        .collect();
    Ok(Deduplicated { kept, conflicts })
}

/// The assets [`without_duplicates`] keeps, in argument order, and the
/// listings it dropped whose sources disagreed with the kept one.
#[derive(Debug)]
struct Deduplicated<T> {
    kept: Vec<(PathBuf, T)>,
    conflicts: Vec<SourceConflict>,
}

/// One asset listed under two arguments that look up its earlier versions
/// in different places. The first listing is kept.
#[derive(Debug, PartialEq, Eq)]
struct SourceConflict {
    /// The later listing, which is dropped.
    dropped: PathBuf,
    /// The first listing, which is used.
    kept: PathBuf,
}

/// Why `--check` could not finish.
#[derive(Debug)]
enum CheckError {
    /// Reading an asset or its deltas failed.
    Delta(dictionary::DeltaError),
    /// Writing the report to standard output failed.
    Report(std::io::Error),
}

/// `--check`: prints what is wrong with the existing deltas of `paths`, and
/// returns how many of the findings are problems.
fn run_check(paths: &[(PathBuf, std::sync::Arc<DictionarySources>)]) -> Result<usize, CheckError> {
    let indexes = DirectoryIndexes::of_assets(
        paths
            .iter()
            .map(|(path, sources)| (path.as_path(), sources.as_ref())),
    )
    .map_err(|error| CheckError::Delta(error.into()))?;
    let mut problem_count = 0_usize;
    let mut stdout = std::io::stdout().lock();
    // Once standard output is closed, as by `| head`, the check goes on
    // without printing, so the exit status still counts every problem.
    let mut stdout_open = true;
    for (path, sources) in paths {
        for finding in
            dictionary::check_deltas(path, sources, &indexes).map_err(CheckError::Delta)?
        {
            if stdout_open {
                match writeln!(stdout, "{finding}") {
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                        stdout_open = false;
                    }
                    Err(error) => return Err(CheckError::Report(error)),
                    Ok(()) => {}
                }
            }
            if finding.is_problem() {
                problem_count += 1;
            }
        }
    }
    Ok(problem_count)
}

struct Options {
    assets: Vec<PathBuf>,
    previous: Option<PathBuf>,
    max_dictionaries: usize,
    mode: Mode,
}

enum Mode {
    Check,
    Compress {
        num_threads: usize,
        build_dictionaries: bool,
    },
}

/// An argument that clap requires or gives a default, but did not return.
#[derive(Debug)]
enum MissingArgument {
    Assets,
    Threads,
    MaxDictionaries,
}

impl std::fmt::Display for MissingArgument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Assets => "Cannot obtain the assets paths",
            Self::Threads => "Cannot obtain the number of threads",
            Self::MaxDictionaries => "Cannot obtain the maximum number of dictionaries",
        })
    }
}

impl std::error::Error for MissingArgument {}

fn read_options(args: &ArgMatches) -> Result<Options, MissingArgument> {
    let assets = args
        .get_many::<PathBuf>("assets")
        .ok_or(MissingArgument::Assets)?
        .cloned()
        .collect();
    let num_threads = *args
        .get_one::<usize>("threads")
        .ok_or(MissingArgument::Threads)?;
    let previous = args.get_one::<PathBuf>("previous").cloned();
    let max_dictionaries = *args
        .get_one::<usize>("max_dictionaries")
        .ok_or(MissingArgument::MaxDictionaries)?;
    let mode = if args.get_flag("check") {
        Mode::Check
    } else {
        Mode::Compress {
            num_threads,
            build_dictionaries: args.get_flag("dictionaries") || previous.is_some(),
        }
    };
    Ok(Options {
        assets,
        previous,
        max_dictionaries,
        mode,
    })
}

#[derive(Debug)]
enum CollectError {
    /// The directory of `--previous` cannot be used.
    Previous(PathError),
    List(PathError),
    ResolveDirectory {
        asset: PathBuf,
        error: std::io::Error,
    },
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Previous(error) => write!(formatter, "Error reading --previous {error}"),
            Self::List(error) => write!(formatter, "Error obtaining paths at {error}"),
            Self::ResolveDirectory { asset, error } => write!(
                formatter,
                "Error resolving the directory of {}: {error}",
                asset.display()
            ),
        }
    }
}

impl std::error::Error for CollectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Previous(error) | Self::List(error) => std::error::Error::source(error),
            Self::ResolveDirectory { error, .. } => std::error::Error::source(error),
        }
    }
}

/// Every asset under the arguments, each listed once, with the places its
/// dictionaries come from.
fn collect_paths(
    options: &Options,
) -> Result<Vec<(PathBuf, std::sync::Arc<DictionarySources>)>, CollectError> {
    // A directory below it can be missing, as for a new part of the site.
    if let Some(previous) = &options.previous {
        std::fs::read_dir(previous)
            .map_err(|error| CollectError::Previous(PathError::new(previous, error)))?;
    }

    let mut paths = Vec::new();

    for assets_pathbuf in &options.assets {
        let root = asset_root(assets_pathbuf);
        // One copy per argument, shared by every asset it lists.
        let sources = std::sync::Arc::new(DictionarySources {
            previous_build: options.previous.clone().map(|previous_root| PreviousBuild {
                current_root: root.clone(),
                previous_root,
            }),
            max_dictionaries: options.max_dictionaries,
        });
        let found = get_paths(assets_pathbuf).map_err(CollectError::List)?;
        paths.extend(
            found
                .into_iter()
                .map(|path| (path, std::sync::Arc::clone(&sources))),
        );
    }

    // Overlapping arguments list an asset more than once. Two jobs for one
    // asset would truncate and write the same sidecars at the same time.
    let Deduplicated { kept, conflicts } = without_duplicates(paths)
        .map_err(|(asset, error)| CollectError::ResolveDirectory { asset, error })?;
    for conflict in conflicts {
        eprintln!(
            "Warning: {} is listed under two asset arguments that look up earlier versions in different places; using the first, {}",
            conflict.dropped.display(),
            conflict.kept.display()
        );
    }
    Ok(kept)
}

fn main() -> ExitCode {
    let args = command().get_matches();

    let options = match read_options(&args) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let paths = match collect_paths(&options) {
        Ok(paths) => paths,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let (num_threads, build_dictionaries) = match options.mode {
        Mode::Check => {
            match run_check(&paths) {
                Ok(0) => return ExitCode::SUCCESS,
                Ok(problem_count) => {
                    eprintln!("{problem_count} dictionary delta problem(s) found");
                }
                Err(CheckError::Delta(err)) => eprintln!("Error checking deltas: {err}"),
                Err(CheckError::Report(err)) => eprintln!("Error writing the check report: {err}"),
            }
            return ExitCode::FAILURE;
        }
        Mode::Compress {
            num_threads,
            build_dictionaries,
        } => (num_threads, build_dictionaries),
    };

    let thread_pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(num_threads)
        .build()
    {
        Ok(pool) => pool,
        Err(err) => {
            eprintln!("Error initializing thread pool: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Each directory that assets look in is listed once, before any
    // delta is built.
    let indexes = if build_dictionaries {
        let assets = paths
            .iter()
            .map(|(path, sources)| (path.as_path(), sources.as_ref()));
        match DirectoryIndexes::of_assets(assets) {
            Ok(indexes) => Some(indexes),
            Err(err) => {
                eprintln!("Error listing directories: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let indexes = indexes.as_ref();

    let has_failed = AtomicBool::new(false);
    let has_failed_ref = &has_failed;
    thread_pool.scope(move |scope| {
        let mut progress = Some(std::io::stdout().lock());
        for (path, sources) in paths {
            if let Some(stdout) = progress.as_mut()
                && let Err(err) = writeln!(stdout, "Compressing asset at {}...", path.display())
            {
                // The progress lines are informational. With standard
                // output gone (as after `| head`), the assets are still
                // compressed; only the lines stop.
                if err.kind() != std::io::ErrorKind::BrokenPipe {
                    eprintln!("Cannot print progress to standard output: {err}");
                }
                progress = None;
            }
            scope.spawn(move |_| {
                let dictionaries = indexes.map(|indexes| (sources.as_ref(), indexes));
                if let Err(err) = compress_asset(&path, dictionaries) {
                    eprintln!("Error compressing asset at {}: {}", path.display(), err);
                    has_failed_ref.store(true, Ordering::Relaxed);
                }
            });
        }
    });
    if has_failed.into_inner() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: an option that is given twice is refused, rather than used with
    // the value that comes first.
    #[test]
    fn threads_is_given_at_most_once() {
        let parse = |arguments: &[&str]| {
            let all = ["ferric-precompress", "dist"].iter().chain(arguments);
            command().try_get_matches_from(all)
        };
        let error = parse(&["-t", "64", "-t", "1"]).expect_err("refused");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
        for (arguments, expected) in [(&["-t", "1"][..], 1), (&[], 64)] {
            let matches = parse(arguments).expect("accepted");
            assert_eq!(matches.get_one::<usize>("threads"), Some(&expected));
        }
    }

    #[test]
    fn sidecar_names_append_to_the_asset_name() {
        for (asset, sidecar) in [
            ("dist/app.js", "dist/app.js.br"),
            ("dist/app.3f9a1c2b.js", "dist/app.3f9a1c2b.js.br"),
            ("dist/LICENSE", "dist/LICENSE.br"),
        ] {
            assert_eq!(sidecar_path(Path::new(asset), "br"), Path::new(sidecar));
        }
    }

    // Requirement: two assets never share a sidecar, whatever bytes are in their names.
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_extended_too() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        for (asset, sidecar) in [
            (&b"dist/app.\xff"[..], &b"dist/app.\xff.br"[..]),
            (b"dist/\xff.js", b"dist/\xff.js.br"),
        ] {
            assert_eq!(
                sidecar_path(Path::new(OsStr::from_bytes(asset)), "br"),
                Path::new(OsStr::from_bytes(sidecar))
            );
        }
    }

    // Requirement: the `deflate` coding is the zlib format (RFC 9110 section 8.4.1.2).
    #[test]
    fn deflate_sidecar_is_the_zlib_format() {
        let directory = tempfile::tempdir().expect("tempdir");
        let app = directory.path().join("app.js");
        let content = "console.log('hello');\n".repeat(64);
        std::fs::write(&app, &content).expect("write");
        compress_asset_deflate(&app).expect("compressed");
        let sidecar = std::fs::File::open(sidecar_path(&app, "deflate")).expect("sidecar");
        let decoded = std::io::read_to_string(flate2::read::ZlibDecoder::new(sidecar));
        assert_eq!(decoded.expect("zlib data"), content);
    }

    #[test]
    fn overlapping_inputs_give_one_job_per_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let app = directory.path().join("app.3f9a1c2b.js");
        let other = directory.path().join("other.js");
        std::fs::write(&app, b"x").expect("write");
        std::fs::write(&other, b"x").expect("write");
        let mut paths: Vec<_> = get_paths(directory.path())
            .expect("listed")
            .into_iter()
            .map(|path| (path, 1))
            .collect();
        paths.sort();
        paths.push((app.clone(), 1));
        paths.push((directory.path().join(".").join("app.3f9a1c2b.js"), 1));
        let other_with_other_sources = directory
            .path()
            .join("..")
            .join(directory.path().file_name().expect("name"))
            .join("other.js");
        // Different sources: still dropped, and reported as a conflict.
        paths.push((other_with_other_sources.clone(), 2));
        let Deduplicated { kept, conflicts } = without_duplicates(paths).expect("resolved");
        assert_eq!(kept, [(app, 1), (other.clone(), 1)]);
        assert_eq!(
            conflicts,
            [SourceConflict {
                dropped: other_with_other_sources,
                kept: other,
            }]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_a_file_is_its_own_asset_but_a_linked_directory_is_not() {
        let directory = tempfile::tempdir().expect("tempdir");
        let dist = directory.path().join("dist");
        std::fs::create_dir(&dist).expect("mkdir");
        let app = dist.join("app.js");
        std::fs::write(&app, b"x").expect("write");
        // Sidecars of `latest.js` are `latest.js.br` and so on, not those
        // of `app.js`.
        let latest = dist.join("latest.js");
        std::os::unix::fs::symlink("app.js", &latest).expect("symlink");
        // `public/app.js` and `dist/app.js` share their sidecars.
        let public = directory.path().join("public");
        std::os::unix::fs::symlink(&dist, &public).expect("symlink");
        let paths = vec![
            (app.clone(), ()),
            (latest.clone(), ()),
            (public.join("app.js"), ()),
            (public.join("latest.js"), ()),
        ];
        let Deduplicated { kept, conflicts } = without_duplicates(paths).expect("resolved");
        assert_eq!(kept, [(app, ()), (latest, ())]);
        // Control: duplicates with the same sources are not conflicts.
        assert_eq!(conflicts, []);
    }

    #[test]
    fn a_bare_file_name_is_keyed_by_the_current_directory() {
        // A relative name resolves against the current directory, whatever
        // it is. Compare spellings with each other and with `.` resolved the
        // same way, not with `current_dir`, which is spelled differently on
        // Windows (no `\\?\` prefix).
        let key = |path: &str| sidecar_key(Path::new(path)).expect("resolved");
        let current = Path::new(".").canonicalize().expect("cwd");
        assert_eq!(key("app.js"), current.join("app.js"));
        assert_eq!(key("./app.js"), current.join("app.js"));
    }

    #[test]
    fn a_directory_that_cannot_be_resolved_is_an_error() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing").join("app.js");
        assert_eq!(
            sidecar_key(&missing).map_err(|err| err.kind()),
            Err(std::io::ErrorKind::NotFound)
        );
        let error = without_duplicates(vec![(missing.clone(), ())]).expect_err("refused");
        assert_eq!(error.0, missing);
        // Control: the same name in a directory that exists has a key.
        let present = directory.path().join("app.js");
        assert_eq!(
            sidecar_key(&present).expect("resolved"),
            directory
                .path()
                .canonicalize()
                .expect("canonical")
                .join("app.js")
        );
    }

    #[test]
    fn collect_errors_name_the_path_and_the_cause_once() {
        use std::error::Error as _;

        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing");
        let list = collect_paths(&Options {
            assets: vec![missing.clone()],
            previous: None,
            max_dictionaries: 3,
            mode: Mode::Check,
        })
        .expect_err("refused");
        let not_found = std::fs::metadata(&missing).expect_err("missing");
        assert_eq!(
            list.to_string(),
            format!(
                "Error obtaining paths at {}: {not_found}",
                missing.display()
            )
        );
        assert!(list.source().is_none());

        let resolve = CollectError::ResolveDirectory {
            asset: PathBuf::from("dist/app.js"),
            error: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        };
        assert_eq!(
            resolve.to_string(),
            "Error resolving the directory of dist/app.js: gone"
        );
    }

    // Requirement: an asset that cannot be read stops the run with its name, rather
    // than being left without sidecars in silence. A link that leads up is no error.
    #[cfg(unix)]
    #[test]
    fn get_paths_reports_what_it_cannot_read() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("tempdir");
        let nested = directory.path().join("nested");
        std::fs::create_dir(&nested).expect("mkdir");
        // The extensions are those of files.
        let v1 = nested.join("v1.doc");
        std::fs::create_dir(&v1).expect("mkdir");
        let app = v1.join("app.js");
        std::fs::write(&app, b"x").expect("write");
        symlink("..", nested.join("up")).expect("symlink");
        // Not an asset, so its target doesn't matter.
        symlink("missing.png", nested.join("logo.png")).expect("symlink");
        assert_eq!(get_paths(directory.path()).expect("listed"), [app]);

        let dangling = nested.join("dangling.js");
        symlink("missing.js", &dangling).expect("symlink");
        let error = get_paths(directory.path()).expect_err("refused");
        assert_eq!(error.path, dangling);
        assert_eq!(error.source.kind(), std::io::ErrorKind::NotFound);
    }

    // Requirement: a mistyped `--previous` is an error, not a build without deltas.
    #[test]
    fn a_previous_build_that_is_no_directory_is_refused() {
        let directory = tempfile::tempdir().expect("tempdir");
        let dist = directory.path().join("dist");
        std::fs::create_dir_all(dist.join("new")).expect("mkdir");
        let app = dist.join("new").join("app.js");
        std::fs::write(&app, b"x").expect("write");
        let collect = |previous: PathBuf| {
            collect_paths(&Options {
                assets: vec![dist.clone()],
                previous: Some(previous),
                max_dictionaries: 3,
                mode: Mode::Check,
            })
        };
        for unusable in [directory.path().join("distt"), app] {
            let error = collect(unusable.clone()).expect_err("refused").to_string();
            let expected = format!("Error reading --previous {}: ", unusable.display());
            assert!(error.starts_with(&expected), "{error}");
        }
        // Control: the previous build has no `new` directory.
        let previous = directory.path().join("previous");
        std::fs::create_dir(&previous).expect("mkdir");
        assert_eq!(collect(previous).expect("collected").len(), 1);
    }

    #[test]
    fn get_paths_skips_sidecars_and_interrupted_deltas() {
        let directory = tempfile::tempdir().expect("tempdir");
        for name in [
            "app.3f9a1c2b.js",
            "app.3f9a1c2b.js.br",
            "app.3f9a1c2b.js.aa.dcz",
            "app.3f9a1c2b.js.aa.dcz.tmp-4242",
        ] {
            std::fs::write(directory.path().join(name), b"x").expect("write");
        }
        let paths = get_paths(directory.path()).expect("listed");
        assert_eq!(paths, [directory.path().join("app.3f9a1c2b.js")]);
    }
}
