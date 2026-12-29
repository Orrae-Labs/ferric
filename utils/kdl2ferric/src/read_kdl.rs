use std::fmt;
use std::path::Path;

fn kdlite_error_near(pos: usize, file_contents: &str) -> String {
    let part = file_contents
        .split_at_checked(pos)
        .map(|split| {
            split
                .1
                .split_at_checked(50)
                .map_or(split.1, |split2| split2.0)
        })
        .filter(|&part| !part.is_empty());
    part.map_or_else(
        || "<end or out of bounds>".to_string(),
        |p| format!("\"{}\"", p.escape_default()),
    )
}

fn display_kdlite_error(err: &kdlite::stream::Error, file_contents: &str) -> String {
    match err {
        kdlite::stream::Error::ExpectedSpace(index) => {
            format!(
                "Expected space near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::ExpectedCloseParen(index) => {
            format!(
                "Expected `)` near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::ExpectedComment(index) => format!(
            "Expected single-line comment near {}",
            kdlite_error_near(*index, file_contents)
        ),
        kdlite::stream::Error::ExpectedNewline(index) => {
            format!(
                "Expected newline near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::ExpectedString(index) => {
            format!(
                "Expected string near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::ExpectedValue(index) => {
            format!(
                "Expected value near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::UnexpectedCloseBracket(index) => {
            format!(
                "Unexpected `}}` near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::UnexpectedNewline(index) => {
            format!(
                "Unexpected newline near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::InvalidNumber(index) => {
            format!(
                "Invalid number near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::BadKeyword(index) => {
            format!(
                "Invalid keyword name near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::BadIdentifier(index) => format!(
            "Invalid identifier name near {}",
            kdlite_error_near(*index, file_contents)
        ),
        kdlite::stream::Error::BadEscape(index) => format!(
            "Invalid escape sequence near {}",
            kdlite_error_near(*index, file_contents)
        ),
        kdlite::stream::Error::BadIndent(index) => {
            format!(
                "Invalid indentation near {}",
                kdlite_error_near(*index, file_contents)
            )
        }
        kdlite::stream::Error::MultipleChildren(index) => format!(
            "Multiple children for one KDL node near {}",
            kdlite_error_near(*index, file_contents)
        ),
        kdlite::stream::Error::UnexpectedEof => "Unexpected end of file".to_string(),
        kdlite::stream::Error::BannedChar(ch, index) => format!(
            "Invalid character `{}` near {}",
            ch.escape_default(),
            kdlite_error_near(*index, file_contents)
        ),
        _ => "Unknown error".to_string(),
    }
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ReadKdlError {
    Io(std::io::Error),
    Syntax {
        error: kdlite::stream::Error,
        file_contents: String,
    },
}

impl fmt::Display for ReadKdlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Syntax {
                error,
                file_contents,
            } => f.write_str(&display_kdlite_error(error, file_contents)),
        }
    }
}

impl std::error::Error for ReadKdlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => error.source(),
            Self::Syntax { .. } => None,
        }
    }
}

fn parse_kdl(file_contents: String) -> Result<kdlite::dom::Document<'static>, ReadKdlError> {
    match kdlite::dom::Document::parse(&file_contents).map(kdlite::dom::Document::into_owned) {
        Ok(document) => Ok(document),
        Err(error) => Err(ReadKdlError::Syntax {
            error,
            file_contents,
        }),
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn read_kdl_file(path: &Path) -> Result<kdlite::dom::Document<'static>, ReadKdlError> {
    parse_kdl(std::fs::read_to_string(path).map_err(ReadKdlError::Io)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_file_is_an_io_error_with_the_io_message() {
        let error = read_kdl_file(Path::new("")).unwrap_err();
        let expected = std::fs::read_to_string("").unwrap_err().to_string();

        assert_eq!(error.to_string(), expected);
        std::assert_matches!(error, ReadKdlError::Io(_));
    }

    #[test]
    fn malformed_kdl_is_a_syntax_error_that_quotes_the_input() {
        let error = parse_kdl("}rest".to_string()).unwrap_err();

        assert_eq!(error.to_string(), "Unexpected `}` near \"}rest\"");
        std::assert_matches!(
            error,
            ReadKdlError::Syntax {
                error: kdlite::stream::Error::UnexpectedCloseBracket(0),
                ..
            }
        );
    }

    #[test]
    fn well_formed_kdl_parses() {
        let document = parse_kdl("globals {}".to_string()).unwrap();

        assert_eq!(document.nodes.len(), 1);
    }
}
