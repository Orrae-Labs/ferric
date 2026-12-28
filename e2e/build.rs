use std::env;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let proto_path = manifest_dir.join("images/backend-grpc/hello.proto");

    prost_build::compile_protos(&[&proto_path], &[&manifest_dir])?;

    println!("cargo:rerun-if-changed=images/backend-grpc/hello.proto");

    Ok(())
}
