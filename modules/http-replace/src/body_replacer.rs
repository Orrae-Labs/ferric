//! Streaming body replacement utility.
//!
//! Provides `ReplaceBody`, which wraps an HTTP body stream and performs
//! byte-level string replacement without buffering the entire body.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use ferric_http::digest::remove_digests;
use http_body::{Body, Frame};
use memchr::memmem::Finder;
use pin_project_lite::pin_project;

use crate::config::ReplaceRule;

/// What happens to further data.
enum Mode {
    Replacing,
    /// The rule cannot match again, so data passes as it is.
    Passing,
}

/// What the inner body has given.
enum Progress {
    Open,
    /// The inner body gave this frame, which is sent after the held-back data.
    Held(Frame<Bytes>),
    /// The inner body has ended or failed, and must not be polled again.
    Ended,
}

pin_project! {
    pub struct ReplaceBody<B> {
        finder: Finder<'static>,
        replacement: Vec<u8>,
        once: bool,
        mode: Mode,
        // The end of the data so far, which can be the start of a match.
        held_back: Vec<u8>,
        progress: Progress,
        #[pin]
        inner: B,
    }
}

impl<B> ReplaceBody<B> {
    pub(crate) fn new(inner: B, rule: ReplaceRule) -> Self {
        let ReplaceRule {
            searched,
            replacement,
            once,
        } = rule;
        Self {
            mode: if searched.is_empty() {
                Mode::Passing
            } else {
                Mode::Replacing
            },
            finder: Finder::new(&searched).into_owned(),
            replacement,
            once,
            held_back: Vec::new(),
            progress: Progress::Open,
            inner,
        }
    }
}

impl<B> Body for ReplaceBody<B>
where
    B: Body,
{
    type Data = Bytes;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        match std::mem::replace(this.progress, Progress::Open) {
            Progress::Open => {}
            Progress::Held(frame) => return Poll::Ready(Some(Ok(frame))),
            Progress::Ended => {
                *this.progress = Progress::Ended;
                return Poll::Ready(None);
            }
        }
        loop {
            let frame = match ready!(this.inner.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                Some(Err(error)) => {
                    *this.progress = Progress::Ended;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    *this.progress = Progress::Ended;
                    let data = Bytes::from(std::mem::take(this.held_back));
                    return Poll::Ready((!data.is_empty()).then(|| Ok(Frame::data(data))));
                }
            };

            match frame.into_data() {
                Ok(mut data) => {
                    let data = data.copy_to_bytes(data.remaining());
                    let output = match this.mode {
                        Mode::Passing => data,
                        Mode::Replacing => {
                            let mut input = std::mem::take(this.held_back);
                            input.extend_from_slice(&data);
                            let replaced =
                                replace(&input, this.finder, this.replacement, *this.once);
                            *this.held_back = replaced.held_back;
                            *this.mode = replaced.mode;
                            Bytes::from(replaced.output)
                        }
                    };
                    if !output.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(output))));
                    }
                }
                Err(frame) => {
                    let mut frame = frame.map_data(|mut data| data.copy_to_bytes(data.remaining()));
                    if let Some(trailers) = frame.trailers_mut() {
                        remove_digests(trailers);
                    }
                    if this.held_back.is_empty() {
                        return Poll::Ready(Some(Ok(frame)));
                    }
                    *this.progress = Progress::Held(frame);
                    let data = Bytes::from(std::mem::take(this.held_back));
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
            }
        }
    }
}

struct Replaced {
    output: Vec<u8>,
    held_back: Vec<u8>,
    mode: Mode,
}

/// Replaces the matches in `input`, or only the first one with `once`.
fn replace(input: &[u8], finder: &Finder<'_>, replacement: &[u8], once: bool) -> Replaced {
    let needle_len = finder.needle().len();
    let mut output = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((before, match_and_after)) = finder
        .find(rest)
        .and_then(|index| rest.split_at_checked(index))
    {
        output.extend_from_slice(before);
        output.extend_from_slice(replacement);
        rest = match_and_after.get(needle_len..).unwrap_or_default();
        if once {
            output.extend_from_slice(rest);
            return Replaced {
                output,
                held_back: Vec::new(),
                mode: Mode::Passing,
            };
        }
    }
    // A match that continues in the next frame has at most all but one of its bytes here.
    let longest_start = needle_len.saturating_sub(1);
    let (sent, held_back) = rest.split_at(rest.len().saturating_sub(longest_start));
    output.extend_from_slice(sent);
    Replaced {
        output,
        held_back: held_back.to_vec(),
        mode: Mode::Replacing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(searched: &[u8], replacement: &[u8], once: bool) -> ReplaceRule {
        ReplaceRule {
            searched: searched.to_vec(),
            replacement: replacement.to_vec(),
            once,
        }
    }

    async fn collect_body_bytes<B>(body: B) -> Result<Vec<u8>, B::Error>
    where
        B: Body + Unpin,
        B::Data: AsRef<[u8]>,
    {
        let mut result = Vec::new();
        let mut body = std::pin::pin!(body);
        while let Some(frame) =
            futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await
        {
            let frame = frame?;
            if let Ok(data) = frame.into_data() {
                result.extend_from_slice(data.as_ref());
            }
        }
        Ok(result)
    }

    struct TestBody {
        chunks: Vec<Bytes>,
        current: usize,
    }

    impl TestBody {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                chunks: chunks.into_iter().map(Bytes::from).collect(),
                current: 0,
            }
        }
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.current < self.chunks.len() {
                let chunk = self.chunks[self.current].clone();
                self.current += 1;
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    #[tokio::test]
    async fn test_multiple_replacements() {
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"foo", b"bar", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test bar end bar");
    }

    #[tokio::test]
    async fn test_single_replacement_with_once() {
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"foo", b"bar", true));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test foo end foo");
    }

    #[tokio::test]
    async fn test_no_matches() {
        let body = TestBody::new(vec![b"Hello world".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"xyz", b"abc", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello world");
    }

    #[tokio::test]
    async fn test_empty_body() {
        let body = TestBody::new(vec![]);
        let replaced_body = ReplaceBody::new(body, rule(b"test", b"replaced", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"");
    }

    #[tokio::test]
    async fn test_pattern_spanning_chunks() {
        let body = TestBody::new(vec![b"Hello wo".to_vec(), b"rld test".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"world", b"Rust", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello Rust test");
    }

    #[tokio::test]
    async fn test_multiple_chunks_with_multiple_replacements() {
        let body = TestBody::new(vec![
            b"test one ".to_vec(),
            b"test two ".to_vec(),
            b"test three".to_vec(),
        ]);
        let replaced_body = ReplaceBody::new(body, rule(b"test", b"demo", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"demo one demo two demo three");
    }

    #[tokio::test]
    async fn test_empty_replacement() {
        let body = TestBody::new(vec![b"keep remove this remove text".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"remove", b"", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"keep  this  text");
    }

    #[tokio::test]
    async fn test_empty_search_pattern() {
        let body = TestBody::new(vec![b"test".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"", b"X", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        // Empty search pattern should not match anything
        assert_eq!(result, b"test");
    }

    #[tokio::test]
    async fn once_mode_keeps_bytes_in_order_across_frames() {
        let body = TestBody::new(vec![b"xabcd".to_vec(), b"ef".to_vec(), b"gh".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"ab", b"Z", true));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"xZcdefgh");
    }

    #[tokio::test]
    async fn buffered_bytes_are_sent_before_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-check", http::HeaderValue::from_static("1"));
        let frames = vec![
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"xyz"))),
            Ok(Frame::trailers(trailers)),
        ];
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
        let mut body = std::pin::pin!(ReplaceBody::new(body, rule(b"ab", b"Z", false)));

        let mut order = Vec::new();
        while let Some(frame) =
            futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await
        {
            match frame.unwrap().into_data() {
                Ok(data) => order.push(String::from_utf8(data.to_vec()).unwrap()),
                Err(frame) => {
                    assert!(frame.is_trailers());
                    order.push("<trailers>".to_owned());
                }
            }
        }
        let data_before_trailers: String = order
            .iter()
            .take_while(|item| *item != "<trailers>")
            .map(String::as_str)
            .collect();
        assert_eq!(data_before_trailers, "xyz", "{order:?}");
        assert_eq!(order.last().map(String::as_str), Some("<trailers>"));
    }

    // Requirement: a body that has ended or failed is not polled again, as its behaviour is
    // then undefined (`http_body::Body::poll_frame`), and no frame is empty.
    #[tokio::test]
    async fn an_ended_body_is_not_polled_again() {
        /// Panics when it is polled after its last item.
        struct Strict(std::vec::IntoIter<Option<Result<Frame<Bytes>, &'static str>>>);

        impl Body for Strict {
            type Data = Bytes;
            type Error = &'static str;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, &'static str>>> {
                Poll::Ready(self.0.next().expect("polled after the end"))
            }
        }

        let data = |text: &'static str| Some(Ok(Frame::data(Bytes::from_static(text.as_bytes()))));
        for (items, expected) in [
            (
                vec![data("a"), data("b"), data("xa"), None],
                vec!["Z", "x", "a"],
            ),
            (vec![data("a"), None], vec!["a"]),
            (vec![data("xx"), Some(Err("lost"))], vec!["x", "lost"]),
        ] {
            let inner = Strict(items.into_iter());
            let mut body = std::pin::pin!(ReplaceBody::new(inner, rule(b"ab", b"Z", false)));
            let mut received = Vec::new();
            for _ in 0..5 {
                match futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
                    Some(Ok(frame)) => {
                        let data = frame.into_data().unwrap();
                        received.push(String::from_utf8(data.to_vec()).unwrap());
                    }
                    Some(Err(error)) => received.push(error.to_string()),
                    None => {}
                }
            }
            assert_eq!(received, expected);
        }
    }

    // Requirement: how the body is cut into frames does not change the result.
    #[tokio::test]
    async fn the_result_does_not_depend_on_the_frames() {
        let text = b"aabaabaaab-aab";
        for once in [false, true] {
            let expected: &[u8] = if once { b"Zaabaaab-aab" } else { b"ZZaZ-Z" };
            for first in 0..=text.len() {
                for second in first..=text.len() {
                    let body = TestBody::new(vec![
                        text[..first].to_vec(),
                        text[first..second].to_vec(),
                        text[second..].to_vec(),
                    ]);
                    let replaced = ReplaceBody::new(body, rule(b"aab", b"Z", once));
                    let result = collect_body_bytes(replaced).await.unwrap();
                    assert_eq!(result, expected, "{first} {second}");
                }
            }
        }
    }
}
