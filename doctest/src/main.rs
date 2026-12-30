use std::fs;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let docs_files = glob::glob("./docs/**/*.md")?;

    for file in docs_files {
        let file = file?;
        let contents = std::fs::read_to_string(&file)?;
        let parsed = markdown::to_mdast(&contents, &markdown::ParseOptions::gfm())
            .map_err(|e| anyhow::anyhow!(e))?;

        let ferric_code_blocks = find_ferric_code_blocks(&parsed);
        for (block, pos) in ferric_code_blocks {
            if let Some(first_line) = block.lines().next() {
                let first_line_lower = first_line.trim().to_ascii_lowercase();
                if first_line_lower.starts_with("# invalid:") || first_line_lower == "# invalid" {
                    continue;
                }
            }

            let temp_file = tempfile::NamedTempFile::new()?;
            // The examples leave the salt and the hash of a password out.
            let block = block.replace(
                "$...\"",
                concat!("$", "MDEyMzQ1Njc4OWFiY2RlZg", "$MDEyMzQ1Njc4OWFiY2RlZg\""),
            );
            std::fs::write(&temp_file, block)?;

            let output = std::process::Command::new(get_ferric_bin_path())
                .arg("validate")
                .arg("-c")
                .arg(temp_file.path())
                .arg("--config-adapter")
                .arg("ferricconf")
                // An example compares a header with it, which needs a value.
                .env("API_KEY", "example")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .stdin(std::process::Stdio::null())
                .spawn()?
                .wait_with_output()?;
            if !output.status.success() || !output.stderr.is_empty() {
                Err(anyhow::anyhow!(
                    "Configuration validation (in {}{}) failed with status: {}\n\n--- STDOUT ---\n{}\n--- STDERR ---\n{}",
                    file.display(),
                    pos.map_or(String::new(), |p| format!(
                        " beginning at line {}, column {}",
                        p.start.line, p.start.column
                    )),
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ))?;
            }
        }
    }

    println!("All documentation tests passed.");

    Ok(())
}

fn find_ferric_code_blocks(
    parsed: &markdown::mdast::Node,
) -> Vec<(String, Option<markdown::unist::Position>)> {
    let mut result = Vec::new();

    if let markdown::mdast::Node::Code(code_block) = &parsed
        && code_block.lang.as_deref() == Some("ferric")
    {
        result.push((code_block.value.clone(), code_block.position.clone()));
    }

    for child in parsed.children().into_iter().flatten() {
        result.extend(find_ferric_code_blocks(child));
    }

    result
}

fn get_ferric_bin_path() -> &'static str {
    if fs::exists("target/debug/ferric").unwrap_or(false) {
        "target/debug/ferric"
    } else {
        "target/release/ferric"
    }
}
