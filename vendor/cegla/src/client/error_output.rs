use tokio::io::{AsyncRead, AsyncReadExt};

/// How much of the error output is kept.
const MAX_ERROR_OUTPUT: u64 = 64 * 1024;

/// Reads the error output of an application to its end, and returns up to 64 KiB of its start.
///
/// The rest is read as well, because an application would otherwise wait for its reader.
pub async fn read_error_output<R: AsyncRead + Unpin>(mut output: R) -> String {
    let mut start = Vec::new();
    // What arrived before a failure is still worth a message.
    let _length = (&mut output)
        .take(MAX_ERROR_OUTPUT)
        .read_to_end(&mut start)
        .await;
    let _length = tokio::io::copy(&mut output, &mut tokio::io::sink()).await;
    String::from_utf8_lossy(&start).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Requirement: an application can write any number of any bytes without filling the memory,
    // blocking, or hiding its message.
    #[tokio::test]
    async fn long_and_invalid_error_output_is_readable() {
        let mut output = b"error \xff\n".to_vec();
        assert_eq!(read_error_output(&*output).await, "error \u{fffd}\n");

        output.resize(200_000, b'x');
        let mut rest = &*output;
        let text = read_error_output(&mut rest).await;
        assert_eq!(rest, b"");
        assert!(text.starts_with("error"));
        assert!(text.len() < 70_000, "{}", text.len());
    }
}
