//! `ferric-precompress` run on assets of which one cannot be compressed.

use std::io::Read as _;
use std::process::Command;

// Requirement: a failure leaves no other asset without its sidecars, and no part of
// a sidecar under the name that the server reads.
#[test]
fn one_failure_does_not_stop_the_other_assets() {
    let directory = tempfile::tempdir().expect("tempdir");
    let page = "<p>another asset</p>".repeat(20_000);
    std::fs::write(directory.path().join("a-failing.js"), &page).expect("write");
    // The sidecar cannot replace a directory.
    std::fs::create_dir(directory.path().join("a-failing.js.gz")).expect("mkdir");
    let others: Vec<_> = (0..16)
        .map(|number| directory.path().join(format!("other{number}.js")))
        .collect();
    for asset in &others {
        std::fs::write(asset, &page).expect("write");
    }

    let output = Command::new(env!("CARGO_BIN_EXE_ferric-precompress"))
        .arg(directory.path())
        .output()
        .expect("run ferric-precompress");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 output");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("a-failing.js.gz: "), "{stderr}");

    for asset in &others {
        let sidecar = std::fs::File::open(asset.with_extension("js.gz")).expect("sidecar");
        let mut decoded = String::new();
        flate2::read::GzDecoder::new(sidecar)
            .read_to_string(&mut decoded)
            .expect("complete");
        assert_eq!(decoded, page);
        for ext in ["js.deflate", "js.br", "js.zst"] {
            assert!(asset.with_extension(ext).is_file(), "{ext}");
        }
    }
    let temporary = std::fs::read_dir(directory.path())
        .expect("listed")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp-"))
        .count();
    assert_eq!(temporary, 0);
}
