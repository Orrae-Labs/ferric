//! The part of the Valkey protocol (RESP2) that rate limiting needs.
//!
//! See <https://valkey.io/topics/protocol/>.

use std::fmt;

/// Most bytes of one reply. The replies to our commands have less than 100.
pub(super) const MAX_REPLY_LEN: usize = 64 * 1024;

/// Most levels of arrays in arrays.
const MAX_DEPTH: usize = 4;

/// An answer of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Reply {
    /// Short text such as `OK`.
    Status(String),
    /// The server refused the command, with this message.
    Error(String),
    Integer(i64),
    Bulk(Vec<u8>),
    Array(Vec<Self>),
    Nil,
}

/// The server sent something that is not a RESP2 reply, or too long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MalformedReply;

impl fmt::Display for MalformedReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server sent an answer that is not valid in the Valkey protocol")
    }
}

impl std::error::Error for MalformedReply {}

/// A command with its arguments, ready to be sent.
pub(super) fn encode(args: &[&[u8]]) -> Vec<u8> {
    let mut command = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        command.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        command.extend_from_slice(arg);
        command.extend_from_slice(b"\r\n");
    }
    command
}

/// The first reply in `input` and its length, or `None` if its end is missing.
///
/// # Errors
///
/// Returns an error if `input` doesn't begin with a reply.
pub(super) fn parse(input: &[u8]) -> Result<Option<(Reply, usize)>, MalformedReply> {
    let parsed = parse_at_depth(input, 0)?;
    if parsed.is_none() && input.len() > MAX_REPLY_LEN {
        return Err(MalformedReply);
    }
    Ok(parsed.map(|(reply, rest)| (reply, input.len() - rest.len())))
}

/// The first reply in `input`, and what comes after it.
fn parse_at_depth(input: &[u8], depth: usize) -> Result<Option<(Reply, &[u8])>, MalformedReply> {
    let Some((line, rest)) = split_line(input) else {
        return Ok(None);
    };
    let (kind, value) = line.split_first().ok_or(MalformedReply)?;
    let reply = match kind {
        b'+' => Reply::Status(String::from_utf8_lossy(value).into_owned()),
        b'-' => Reply::Error(String::from_utf8_lossy(value).into_owned()),
        b':' => Reply::Integer(parse_number(value)?),
        b'$' => return parse_bulk(value, rest),
        b'*' => return parse_array(value, rest, depth),
        _ => return Err(MalformedReply),
    };
    Ok(Some((reply, rest)))
}

fn parse_bulk<'a>(
    length: &[u8],
    rest: &'a [u8],
) -> Result<Option<(Reply, &'a [u8])>, MalformedReply> {
    let Some(length) = parse_length(length)? else {
        return Ok(Some((Reply::Nil, rest)));
    };
    let Some((value, rest)) = rest.split_at_checked(length) else {
        return Ok(None);
    };
    match rest.split_at_checked(2) {
        None => Ok(None),
        Some((b"\r\n", rest)) => Ok(Some((Reply::Bulk(value.to_vec()), rest))),
        Some(_) => Err(MalformedReply),
    }
}

fn parse_array<'a>(
    length: &[u8],
    mut rest: &'a [u8],
    depth: usize,
) -> Result<Option<(Reply, &'a [u8])>, MalformedReply> {
    if depth == MAX_DEPTH {
        return Err(MalformedReply);
    }
    let Some(length) = parse_length(length)? else {
        return Ok(Some((Reply::Nil, rest)));
    };
    // The length alone reserves no memory, because it can be wrong.
    let mut items = Vec::new();
    for _ in 0..length {
        let Some((item, after)) = parse_at_depth(rest, depth + 1)? else {
            return Ok(None);
        };
        items.push(item);
        rest = after;
    }
    Ok(Some((Reply::Array(items), rest)))
}

fn split_line(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = input.windows(2).position(|pair| pair == b"\r\n")?;
    let (line, rest) = input.split_at_checked(end)?;
    Some((line, rest.get(2..)?))
}

/// The length of a string or an array, `None` for the length -1 of a missing one.
fn parse_length(value: &[u8]) -> Result<Option<usize>, MalformedReply> {
    if value == b"-1" {
        return Ok(None);
    }
    usize::try_from(parse_number(value)?)
        .ok()
        .filter(|length| *length <= MAX_REPLY_LEN)
        .map(Some)
        .ok_or(MalformedReply)
}

fn parse_number(value: &[u8]) -> Result<i64, MalformedReply> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(MalformedReply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_is_an_array_of_bulk_strings() {
        assert_eq!(
            encode(&[b"SET", b"", b"a\r\nb"]),
            b"*3\r\n$3\r\nSET\r\n$0\r\n\r\n$4\r\na\r\nb\r\n"
        );
    }

    // Requirement: a reply that arrives in parts is complete with its last byte.
    #[test]
    fn replies_are_parsed_once_they_are_complete() {
        for (input, expected) in [
            (&b"+OK\r\n"[..], Reply::Status("OK".to_string())),
            (b"-ERR no\r\n", Reply::Error("ERR no".to_string())),
            (b":-7\r\n", Reply::Integer(-7)),
            (b"$4\r\na\r\nb\r\n", Reply::Bulk(b"a\r\nb".to_vec())),
            (b"$0\r\n\r\n", Reply::Bulk(Vec::new())),
            (b"$-1\r\n", Reply::Nil),
            (b"*-1\r\n", Reply::Nil),
            (b"*0\r\n", Reply::Array(Vec::new())),
            (
                b"*2\r\n:1\r\n*1\r\n$1\r\nx\r\n",
                Reply::Array(vec![
                    Reply::Integer(1),
                    Reply::Array(vec![Reply::Bulk(b"x".to_vec())]),
                ]),
            ),
        ] {
            for end in 0..input.len() {
                assert_eq!(parse(&input[..end]), Ok(None), "{end}");
            }
            let mut followed = input.to_vec();
            followed.extend_from_slice(b"+NEXT\r\n");
            assert_eq!(parse(&followed), Ok(Some((expected, input.len()))));
        }
    }

    #[test]
    fn malformed_replies_are_refused() {
        let nested = b"*1\r\n".repeat(MAX_DEPTH + 1);
        let endless = vec![b'+'; MAX_REPLY_LEN + 1];
        for input in [
            &b"\r\n"[..],
            b"HTTP/1.1 400 Bad Request\r\n",
            b":x\r\n",
            b":\r\n",
            b"$-2\r\n",
            b"$99999999999\r\n",
            b"*99999999999\r\n",
            b"$1\r\nabc\r\n",
            &nested,
            &endless,
        ] {
            assert_eq!(parse(input), Err(MalformedReply));
        }
    }
}
