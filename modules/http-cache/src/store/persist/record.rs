//! Binary record format for the persistent HTTP cache.
//!
//! Both the snapshot and the journal are sequences of framed records:
//!
//! ```text
//! u32 total_len      length in bytes of everything after this field
//! u32 crc32          CRC32 of `kind` + `payload`
//! u8  kind           0x0A = Put (full entry), 0x02 = Delete (key)
//! payload            record-specific body
//! ```
//!
//! The `Put` kind also stands for the cache policy that admitted the entry
//! and for the format of the entry key. The older kinds decode as
//! [`DecodedRecord::LegacyPut`] and restore drops them:
//!
//! - `0x09`: written when the key had the lines of a repeated `Vary` header
//!   sorted, so an entry could answer a request with another order. Its policy
//!   also stored `428`, `429`, `431` and `511` responses, and those with
//!   `must-understand` and an unknown status.
//! - `0x08`: also written when the key did not hold the client certificate, so the
//!   response for one client could answer another.
//! - `0x07`: also written when the key held neither the listener, the matched
//!   configuration nor an absolute target, so an entry could answer a request
//!   that has other rules.
//! - `0x06`: also written when nothing separated the host and the path in the
//!   key.
//! - `0x05`: also written when the key had only the last value of a repeated
//!   cookie, although the application may have answered for the first one.
//! - `0x04`: also written before an absent, an empty and a non-ASCII `Vary` value
//!   had different keys, so its key can match a request that the entry
//!   doesn't answer. Its policy also stored `206`, `304`, `412` and `416`
//!   responses.
//! - `0x03`: the same, without the byte that says whether the entry may
//!   answer a request with `Authorization` (RFC 9111 section 3.5).
//! - `0x01`: also from a policy that let `proxy-revalidate` authorize storing
//!   a response to a request with `Authorization`, which section 3.5 does not
//!   list.
//!
//! When a later change admits less than before, or changes the entry key,
//! give `Put` a new kind and treat the previous one as legacy in the same
//! way.
//!
//! A `Put` payload carries every `StoredEntry` field except `lsc_cookies`. `created_at: Instant`
//! is stored as a Unix epoch millisecond timestamp and re-derived on decode.
//! All integers are big-endian. All strings/byte blobs are length-prefixed.
//! Field values are stored as raw bytes (`http::HeaderValue` is not
//! necessarily UTF-8).
//!
//! Decoding is deliberately tolerant of a truncated final record (an
//! incomplete frame is reported as [`DecodeError::Eof`] and callers stop
//! there), but a checksum mismatch or implausible length field inside the
//! file is reported as corruption.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::StatusCode;
use http::header::{HeaderMap, HeaderName, HeaderValue};

use crate::lscache::ScopedTag;
use crate::policy::CacheScope;
use crate::store::types::{StoredEntry, VaryRule};

/// `Put` with the current entry key format and cache policy.
const RECORD_PUT: u8 = 0x0A;
/// `Put` with the lines of a repeated `Vary` header sorted in the entry key.
/// Decoded, never written.
const RECORD_PUT_SORTED_LINES: u8 = 0x09;
/// `Put` without the client certificate in the entry key. Decoded, never
/// written.
const RECORD_PUT_WITHOUT_CERTIFICATE: u8 = 0x08;
/// `Put` with neither the listener, the configuration nor an absolute target in
/// the entry key. Decoded, never written.
const RECORD_PUT_WITHOUT_LISTENER: u8 = 0x07;
/// `Put` with nothing between the host and the path in the entry key. Decoded,
/// never written.
const RECORD_PUT_JOINED_HOST: u8 = 0x06;
/// `Put` with only the last value of a repeated cookie in the entry key.
/// Decoded, never written.
const RECORD_PUT_LAST_COOKIE: u8 = 0x05;
/// `Put` with the entry key format that merged absent, empty and non-ASCII
/// values. Decoded, never written.
const RECORD_PUT_MERGED_KEYS: u8 = 0x04;
/// Like [`RECORD_PUT_MERGED_KEYS`], without the byte that says whether the
/// entry may answer a request with `Authorization`. Decoded, never written.
const RECORD_PUT_WITHOUT_AUTHORIZED: u8 = 0x03;
/// `Put` admitted under the policy before the RFC 9111 section 3.5 fix.
/// Decoded, never written.
pub(in crate::store) const RECORD_PUT_LEGACY: u8 = 0x01;
const RECORD_DELETE: u8 = 0x02;

/// Fills an eight-byte field that carries no information. Dropping it from
/// the payload would need a new `Put` kind.
const RESERVED: u64 = 0;

/// Hard sanity cap for a single record's total length. Legitimate records
/// are bounded by the configured `max_response_size` (default 2 MiB); this
/// cap only guards against corrupted length fields.
const MAX_RECORD_LEN: u32 = 512 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DecodeError {
    /// An incomplete frame at the end of the data (truncated tail).
    Eof,
    /// The length field claims more bytes than the file contains or exceeds
    /// the `MAX_RECORD_LEN` sanity cap.
    BadLength,
    /// The recorded CRC32 does not match the payload.
    Crc,
    /// The payload structure is invalid (unknown kind, bad prefix, ...).
    Payload,
}

/// A field longer than its length prefix can describe. The record is not
/// written: a truncated prefix would make every later record undecodable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FieldTooLong;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::store) enum DecodedRecord {
    Put {
        key: String,
        entry: Box<StoredEntry>,
    },
    Delete {
        key: String,
    },
    /// A well-formed `Put` from an older cache policy or entry key format. The
    /// entry must not be served: restore treats it as removing `key`.
    LegacyPut {
        key: String,
    },
}

/// Serialize a `Put` record for `entry` under cache key `key`.
///
/// # Errors
///
/// Returns [`FieldTooLong`] when a string, header, list or the body is
/// longer than the format's length prefix for it.
pub(in crate::store) fn encode_put(
    key: &str,
    entry: &StoredEntry,
) -> Result<Vec<u8>, FieldTooLong> {
    let mut payload = Vec::with_capacity(128 + estimate_entry_bytes(entry));
    encode_entry_payload(&mut payload, key, entry)?;
    payload.push(u8::from(entry.answers_authorized));
    frame(RECORD_PUT, &payload)
}

/// Serialize a `Delete` record for cache key `key`.
///
/// # Errors
///
/// Returns [`FieldTooLong`] when the key is longer than 65535 bytes; such
/// a key can never have been written by [`encode_put`] either.
pub(super) fn encode_delete(key: &str) -> Result<Vec<u8>, FieldTooLong> {
    let mut payload = Vec::with_capacity(2 + key.len());
    put_str(&mut payload, key)?;
    frame(RECORD_DELETE, &payload)
}

fn estimate_entry_bytes(entry: &StoredEntry) -> usize {
    let mut size = 2 + entry.base_key.len() + 256;
    for (name, value) in &*entry.headers {
        size += 1 + name.as_str().len() + 2 + value.len();
    }
    if let Some(body) = &entry.body {
        size += body.len();
    }
    for cookie in &*entry.lsc_cookies {
        size += cookie.len();
    }
    for tag in &entry.tags {
        size += tag.name.len();
    }
    size += entry.purge_url.len() + entry.purge_host.len();
    if let Some(private_key) = &entry.private_key {
        size += private_key.len();
    }
    if let Some(etag) = &entry.etag {
        size += etag.len();
    }
    if let Some(last_modified) = &entry.last_modified {
        size += last_modified.len();
    }
    for name in &entry.vary.header_names {
        size += name.as_str().len();
    }
    for cookie in &entry.vary.cookie_names {
        size += cookie.len();
    }
    if let Some(value) = &entry.vary.value {
        size += value.len();
    }
    size += 1;
    size
}

/// Decode the next record from `data` starting at `pos`.
///
/// Returns `Ok(None)` at a clean end of stream, `Ok(Some((record, next_pos)))`
/// after a full record, or an error that describes why decoding must stop.
///
/// # Errors
///
/// [`DecodeError::Eof`] for an incomplete frame at the end of `data` (or a
/// `pos` past its end), [`DecodeError::BadLength`] for an implausible
/// length field, [`DecodeError::Crc`] for a checksum mismatch, and
/// [`DecodeError::Payload`] for a payload that does not match its kind.
pub(in crate::store) fn decode_next(
    data: &[u8],
    pos: usize,
) -> Result<Option<(DecodedRecord, usize)>, DecodeError> {
    let rest = data.get(pos..).ok_or(DecodeError::Eof)?;
    // Shortest valid frame: 4 (len) + 4 (crc) + 1 (kind) + 2 (empty key).
    if rest.len() < 11 {
        return if rest.is_empty() {
            Ok(None)
        } else {
            Err(DecodeError::Eof)
        };
    }

    let (len_field, after_len) = rest.split_first_chunk::<4>().ok_or(DecodeError::Eof)?;
    let total_len = u32::from_be_bytes(*len_field);
    // Field must cover at least crc(4) + kind(1) + key prefix(2).
    if !(7..=MAX_RECORD_LEN).contains(&total_len) {
        return Err(DecodeError::BadLength);
    }
    let total_len = usize::try_from(total_len).map_err(|_| DecodeError::BadLength)?;
    // `crc + kind + payload`.
    let framed = after_len.get(..total_len).ok_or(DecodeError::Eof)?;
    let end = pos.checked_add(4 + total_len).ok_or(DecodeError::Eof)?;

    let (crc_field, checked) = framed.split_first_chunk::<4>().ok_or(DecodeError::Eof)?;
    let expected_crc = u32::from_be_bytes(*crc_field);
    let (&kind, payload) = checked.split_first().ok_or(DecodeError::Eof)?;
    if crc32fast::hash(checked) != expected_crc {
        return Err(DecodeError::Crc);
    }

    let record = match kind {
        RECORD_PUT => {
            let mut dec = Decoder::new(payload);
            let key = dec.str()?;
            let mut entry = decode_entry(&mut dec)?;
            entry.answers_authorized = dec.flag()?;
            if !dec.is_done() {
                return Err(DecodeError::Payload);
            }
            DecodedRecord::Put {
                key,
                entry: Box::new(entry),
            }
        }
        RECORD_PUT_SORTED_LINES
        | RECORD_PUT_WITHOUT_CERTIFICATE
        | RECORD_PUT_WITHOUT_LISTENER
        | RECORD_PUT_JOINED_HOST
        | RECORD_PUT_LAST_COOKIE
        | RECORD_PUT_MERGED_KEYS
        | RECORD_PUT_WITHOUT_AUTHORIZED
        | RECORD_PUT_LEGACY => {
            // Decode the whole entry so a damaged record is still reported
            // as corruption rather than silently skipped.
            let mut dec = Decoder::new(payload);
            let key = dec.str()?;
            decode_entry(&mut dec)?;
            if matches!(
                kind,
                RECORD_PUT_SORTED_LINES
                    | RECORD_PUT_WITHOUT_CERTIFICATE
                    | RECORD_PUT_WITHOUT_LISTENER
                    | RECORD_PUT_JOINED_HOST
                    | RECORD_PUT_LAST_COOKIE
                    | RECORD_PUT_MERGED_KEYS
            ) {
                dec.flag()?;
            }
            if !dec.is_done() {
                return Err(DecodeError::Payload);
            }
            DecodedRecord::LegacyPut { key }
        }
        RECORD_DELETE => {
            let mut dec = Decoder::new(payload);
            let key = dec.str()?;
            if !dec.is_done() {
                return Err(DecodeError::Payload);
            }
            DecodedRecord::Delete { key }
        }
        _ => return Err(DecodeError::Payload),
    };
    Ok(Some((record, end)))
}

/// Wrap `payload` in a framed record.
fn frame(kind: u8, payload: &[u8]) -> Result<Vec<u8>, FieldTooLong> {
    let total_len = u32::try_from(4 + 1 + payload.len()).map_err(|_| FieldTooLong)?;
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&total_len.to_be_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(&[kind]);
    crc.update(payload);
    buf.extend_from_slice(&crc.finalize().to_be_bytes());
    buf.push(kind);
    buf.extend_from_slice(payload);
    Ok(buf)
}

fn encode_entry_payload(
    out: &mut Vec<u8>,
    key: &str,
    entry: &StoredEntry,
) -> Result<(), FieldTooLong> {
    put_str(out, key)?;
    put_str(out, &entry.base_key)?;
    put_scope(out, entry.scope);
    put_u16(out, entry.status.as_u16());
    put_u16(out, len_u16(entry.headers.len())?);
    for (name, value) in &*entry.headers {
        put_name(out, name)?;
        put_bytes(out, value.as_bytes())?;
    }
    match &entry.body {
        Some(body) => {
            put_u32(out, u32::try_from(body.len()).map_err(|_| FieldTooLong)?);
            out.extend_from_slice(body);
        }
        None => put_u32(out, 0),
    }
    put_i64(out, created_at_epoch_ms(entry.created_at));
    put_u64(out, millis(entry.ttl));
    put_opt_duration(out, entry.stale_while_revalidate);
    put_opt_duration(out, entry.stale_if_error);
    out.push(u8::from(entry.must_revalidate));
    put_u64(out, RESERVED);
    put_opt_str(out, entry.private_key.as_deref())?;
    put_u16(out, len_u16(entry.tags.len())?);
    for tag in &entry.tags {
        put_scope(out, tag.scope);
        put_str(out, &tag.name)?;
    }
    put_str(out, &entry.purge_url)?;
    put_str(out, &entry.purge_host)?;
    put_opt_bytes(out, entry.etag.as_ref().map(HeaderValue::as_bytes))?;
    put_opt_bytes(out, entry.last_modified.as_ref().map(HeaderValue::as_bytes))?;
    encode_vary(out, &entry.vary)
}

fn decode_entry(dec: &mut Decoder<'_>) -> Result<StoredEntry, DecodeError> {
    let base_key = dec.str()?;
    let scope = dec.scope()?;
    let status = StatusCode::from_u16(dec.u16()?).map_err(|_| DecodeError::Payload)?;

    let mut headers = HeaderMap::new();
    let header_count = dec.u16()?;
    for _ in 0..header_count {
        let name = HeaderName::from_bytes(dec.bytes8()?).map_err(|_| DecodeError::Payload)?;
        let value = HeaderValue::from_bytes(dec.bytes16()?).map_err(|_| DecodeError::Payload)?;
        headers.append(name, value);
    }

    let body_len = dec.u32()? as usize;
    let body = if body_len == 0 {
        None
    } else {
        Some(Bytes::copy_from_slice(dec.take(body_len)?))
    };

    let created_at = instant_from_epoch_ms(dec.i64()?);
    let ttl = Duration::from_millis(dec.u64()?);
    let stale_while_revalidate = take_opt_duration(dec)?;
    let stale_if_error = take_opt_duration(dec)?;
    // An entry created before the earliest `Instant` this platform can
    // represent is long expired: restore it with no lifetime left.
    let (created_at, ttl, stale_while_revalidate, stale_if_error) = created_at.map_or_else(
        || (Instant::now(), Duration::ZERO, None, None),
        |created_at| (created_at, ttl, stale_while_revalidate, stale_if_error),
    );
    let must_revalidate = dec.u8()? != 0;
    let _reserved = dec.u64()?;
    let private_key = take_opt_str(dec)?;

    let tag_count = dec.u16()?;
    let mut tags = Vec::with_capacity(tag_count as usize);
    for _ in 0..tag_count {
        tags.push(ScopedTag {
            scope: dec.scope()?,
            name: dec.str()?,
        });
    }

    let purge_url = dec.str()?;
    let purge_host = dec.str()?;
    let etag = take_opt_bytes(dec)?.and_then(|b| HeaderValue::from_bytes(b).ok());
    let last_modified = take_opt_bytes(dec)?.and_then(|b| HeaderValue::from_bytes(b).ok());
    let vary = decode_vary(dec)?;

    Ok(StoredEntry {
        scope,
        base_key,
        vary,
        status,
        headers: Arc::new(headers),
        body,
        // Never written to disk: session-scoped `Set-Cookie` rehydration
        // metadata means nothing after a restart.
        lsc_cookies: Arc::new(Vec::new()),
        created_at,
        ttl,
        private_key,
        tags,
        purge_url,
        purge_host,
        etag,
        last_modified,
        stale_while_revalidate,
        stale_if_error,
        must_revalidate,
        answers_authorized: false,
    })
}

fn encode_vary(out: &mut Vec<u8>, vary: &VaryRule) -> Result<(), FieldTooLong> {
    put_u8(
        out,
        u8::try_from(vary.header_names.len()).map_err(|_| FieldTooLong)?,
    );
    for name in &vary.header_names {
        put_name(out, name)?;
    }
    put_u16(out, len_u16(vary.cookie_names.len())?);
    for cookie in &vary.cookie_names {
        put_str(out, cookie)?;
    }
    put_opt_str(out, vary.value.as_deref())?;
    out.push(u8::from(vary.no_vary));
    Ok(())
}

fn decode_vary(dec: &mut Decoder<'_>) -> Result<VaryRule, DecodeError> {
    let mut header_names = Vec::new();
    let header_count = dec.u8()?;
    for _ in 0..header_count {
        header_names.push(HeaderName::from_bytes(dec.bytes8()?).map_err(|_| DecodeError::Payload)?);
    }
    let mut cookie_names = Vec::new();
    let cookie_count = dec.u16()?;
    for _ in 0..cookie_count {
        cookie_names.push(dec.str()?);
    }
    let value = take_opt_str(dec)?;
    // Records written before the `no-vary` flag existed end here. They used
    // the current default behavior (automatic vary cookies apply), so a
    // missing flag decodes as `false`.
    let no_vary = if dec.is_done() { false } else { dec.u8()? != 0 };
    Ok(VaryRule {
        header_names,
        cookie_names,
        value,
        no_vary,
    })
}

/// Milliseconds since the Unix epoch, as a signed count.
fn epoch_ms_now() -> i64 {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(since_epoch).unwrap_or(i64::MAX)
}

fn created_at_epoch_ms(created_at: Instant) -> i64 {
    let age_ms = i64::try_from(created_at.elapsed().as_millis()).unwrap_or(i64::MAX);
    epoch_ms_now().saturating_sub(age_ms)
}

/// The `Instant` for an epoch timestamp, or `None` when it lies before the
/// earliest `Instant` the platform can represent. A timestamp in the
/// future maps to now.
fn instant_from_epoch_ms(epoch_ms: i64) -> Option<Instant> {
    let elapsed = u64::try_from(epoch_ms_now().saturating_sub(epoch_ms)).unwrap_or(0);
    Instant::now().checked_sub(Duration::from_millis(elapsed))
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn put_opt_duration(out: &mut Vec<u8>, duration: Option<Duration>) {
    match duration {
        Some(duration) => {
            out.push(1);
            put_u64(out, millis(duration));
        }
        None => out.push(0),
    }
}

fn take_opt_duration(dec: &mut Decoder<'_>) -> Result<Option<Duration>, DecodeError> {
    match dec.u8()? {
        0 => Ok(None),
        _ => Ok(Some(Duration::from_millis(dec.u64()?))),
    }
}

fn put_opt_str(out: &mut Vec<u8>, value: Option<&str>) -> Result<(), FieldTooLong> {
    out.push(u8::from(value.is_some()));
    value.map_or(Ok(()), |value| put_str(out, value))
}

fn take_opt_str(dec: &mut Decoder<'_>) -> Result<Option<String>, DecodeError> {
    match dec.u8()? {
        0 => Ok(None),
        _ => Ok(Some(dec.str()?)),
    }
}

fn put_opt_bytes(out: &mut Vec<u8>, value: Option<&[u8]>) -> Result<(), FieldTooLong> {
    out.push(u8::from(value.is_some()));
    value.map_or(Ok(()), |value| put_bytes(out, value))
}

fn take_opt_bytes<'a>(dec: &mut Decoder<'a>) -> Result<Option<&'a [u8]>, DecodeError> {
    match dec.u8()? {
        0 => Ok(None),
        _ => Ok(Some(dec.bytes16()?)),
    }
}

fn put_scope(out: &mut Vec<u8>, scope: CacheScope) {
    out.push(match scope {
        CacheScope::Public => 0,
        CacheScope::Private => 1,
    });
}

fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// A length for a 16-bit prefix.
fn len_u16(len: usize) -> Result<u16, FieldTooLong> {
    u16::try_from(len).map_err(|_| FieldTooLong)
}

fn put_str(out: &mut Vec<u8>, value: &str) -> Result<(), FieldTooLong> {
    put_bytes(out, value.as_bytes())
}

fn put_name(out: &mut Vec<u8>, name: &HeaderName) -> Result<(), FieldTooLong> {
    let name = name.as_str().as_bytes();
    out.push(u8::try_from(name.len()).map_err(|_| FieldTooLong)?);
    out.extend_from_slice(name);
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), FieldTooLong> {
    put_u16(out, len_u16(value.len())?);
    out.extend_from_slice(value);
    Ok(())
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn is_done(&self) -> bool {
        self.pos == self.data.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or(DecodeError::Payload)?;
        let slice = self.data.get(self.pos..end).ok_or(DecodeError::Payload)?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        self.take(1)?.first().copied().ok_or(DecodeError::Payload)
    }

    /// A byte that must be 0 or 1.
    fn flag(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Payload),
        }
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| DecodeError::Eof)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| DecodeError::Eof)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| DecodeError::Eof)?,
        ))
    }

    fn i64(&mut self) -> Result<i64, DecodeError> {
        Ok(i64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| DecodeError::Eof)?,
        ))
    }

    fn scope(&mut self) -> Result<CacheScope, DecodeError> {
        match self.u8()? {
            0 => Ok(CacheScope::Public),
            1 => Ok(CacheScope::Private),
            _ => Err(DecodeError::Payload),
        }
    }

    /// Bytes behind an 8-bit length prefix.
    fn bytes8(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    /// Bytes behind a 16-bit length prefix.
    fn bytes16(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    fn str(&mut self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.bytes16()?)
            .map(str::to_string)
            .map_err(|_| DecodeError::Payload)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use http::HeaderMap;
    use http::header::{ACCEPT_ENCODING, CACHE_CONTROL, HeaderName, HeaderValue};

    use crate::lscache::ScopedTag;
    use crate::policy::CacheScope;
    use crate::store::types::{StoredEntry, VaryRule};

    use super::{
        DecodeError, DecodedRecord, RECORD_DELETE, RECORD_PUT, RECORD_PUT_JOINED_HOST,
        RECORD_PUT_LAST_COOKIE, RECORD_PUT_LEGACY, RECORD_PUT_MERGED_KEYS, RECORD_PUT_SORTED_LINES,
        RECORD_PUT_WITHOUT_AUTHORIZED, RECORD_PUT_WITHOUT_CERTIFICATE, RECORD_PUT_WITHOUT_LISTENER,
        decode_next, encode_delete, encode_entry_payload, encode_put, frame,
    };

    fn test_entry() -> StoredEntry {
        let mut headers = HeaderMap::new();
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        headers.append(CACHE_CONTROL, HeaderValue::from_static("must-revalidate"));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
        // Non-UTF-8 header value: header values are opaque bytes.
        headers.append(
            HeaderName::from_static("x-binary"),
            HeaderValue::from_bytes(&[0xff, 0x80, b'a']).unwrap(),
        );

        let vary = VaryRule {
            header_names: vec![HeaderName::from_static("accept-language")],
            cookie_names: vec!["lang".to_string(), "bucket".to_string()],
            value: Some("rewritten".to_string()),
            no_vary: false,
        };

        StoredEntry {
            scope: CacheScope::Private,
            base_key: "https://example.com/page?q=1".to_string(),
            vary,
            status: http::StatusCode::OK,
            headers: std::sync::Arc::new(headers),
            body: Some(Bytes::from_static(b"response body bytes")),
            lsc_cookies: std::sync::Arc::new(vec![
                HeaderValue::from_static("lsc-cookie=1"),
                HeaderValue::from_static("lsc-cookie=2"),
            ]),
            created_at: std::time::Instant::now()
                .checked_sub(Duration::from_secs(42))
                .unwrap(),
            ttl: Duration::from_secs(3600),
            private_key: Some("user=alice".to_string()),
            tags: vec![
                ScopedTag {
                    scope: CacheScope::Public,
                    name: "blog".to_string(),
                },
                ScopedTag {
                    scope: CacheScope::Private,
                    name: "user=alice".to_string(),
                },
            ],
            purge_url: "/page?q=1".to_string(),
            purge_host: "example.com".to_string(),
            etag: Some(HeaderValue::from_static("\"abc\"")),
            last_modified: Some(HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT")),
            stale_while_revalidate: Some(Duration::from_secs(300)),
            stale_if_error: Some(Duration::from_secs(600)),
            must_revalidate: true,
            answers_authorized: true,
        }
    }

    // Requirement: a field longer than its length prefix is refused, not
    // written with a wrapped prefix that would corrupt every later record.
    #[test]
    fn oversized_fields_are_refused() {
        let long = "k".repeat(usize::from(u16::MAX) + 1);
        assert_eq!(encode_put(&long, &test_entry()), Err(super::FieldTooLong));
        assert_eq!(encode_delete(&long), Err(super::FieldTooLong));

        let mut entry = test_entry();
        entry.purge_url = long;
        assert_eq!(encode_put("k", &entry), Err(super::FieldTooLong));

        // Control: the largest length that fits is written and read back.
        let mut entry = test_entry();
        entry.purge_url = "u".repeat(usize::from(u16::MAX));
        let bytes = encode_put("k", &entry).unwrap();
        match decode_next(&bytes, 0).unwrap().unwrap().0 {
            DecodedRecord::Put { entry: decoded, .. } => {
                assert_eq!(decoded.purge_url.len(), usize::from(u16::MAX));
            }
            DecodedRecord::Delete { .. } | DecodedRecord::LegacyPut { .. } => {
                panic!("expected Put")
            }
        }
    }

    #[test]
    fn put_roundtrip_preserves_all_fields() {
        let entry = test_entry();
        let bytes = encode_put("the-key", &entry).unwrap();

        let mut pos = 0;
        let (record, next) = decode_next(&bytes, pos).unwrap().unwrap();
        pos = next;
        assert_eq!(pos, bytes.len());

        let DecodedRecord::Put {
            key,
            entry: decoded,
        } = record
        else {
            panic!("expected Put record");
        };
        assert_eq!(key, "the-key");
        assert_eq!(decoded.scope, entry.scope);
        assert_eq!(decoded.base_key, entry.base_key);
        assert_eq!(decoded.vary, entry.vary);
        assert_eq!(decoded.status, entry.status);
        assert_eq!(decoded.headers, entry.headers);
        assert_eq!(decoded.body, entry.body);
        // lsc_cookies are session-scoped and never serialized.
        assert!(decoded.lsc_cookies.is_empty());
        assert_eq!(decoded.ttl, entry.ttl);
        assert_eq!(decoded.private_key, entry.private_key);
        assert_eq!(decoded.tags, entry.tags);
        assert_eq!(decoded.purge_url, entry.purge_url);
        assert_eq!(decoded.purge_host, entry.purge_host);
        assert_eq!(decoded.etag, entry.etag);
        assert_eq!(decoded.last_modified, entry.last_modified);
        assert_eq!(decoded.stale_while_revalidate, entry.stale_while_revalidate);
        assert_eq!(decoded.stale_if_error, entry.stale_if_error);
        assert_eq!(decoded.must_revalidate, entry.must_revalidate);

        // created_at survives as a wall-clock age, not an exact Instant.
        let a = entry.created_at.elapsed();
        let b = decoded.created_at.elapsed();
        assert!(
            a.abs_diff(b) < Duration::from_secs(1),
            "age drifted: {a:?} vs {b:?}"
        );
    }

    #[test]
    fn put_roundtrip_with_absent_optionals() {
        let mut entry = test_entry();
        entry.body = None;
        entry.tags = Vec::new();
        entry.private_key = None;
        entry.stale_while_revalidate = None;
        entry.stale_if_error = None;
        entry.etag = None;
        entry.last_modified = None;
        entry.must_revalidate = false;
        entry.vary = VaryRule::default();

        let bytes = encode_put("k", &entry).unwrap();
        let (record, _) = decode_next(&bytes, 0).unwrap().unwrap();
        let DecodedRecord::Put { entry: decoded, .. } = record else {
            panic!("expected Put record");
        };
        assert_eq!(decoded.body, None);
        assert_eq!(decoded.tags, [] as [ScopedTag; 0]);
        assert_eq!(decoded.private_key, None);
        assert_eq!(decoded.stale_while_revalidate, None);
        assert_eq!(decoded.stale_if_error, None);
        assert_eq!(decoded.etag, None);
        assert_eq!(decoded.last_modified, None);
        assert!(!decoded.must_revalidate);
        assert_eq!(decoded.vary, VaryRule::default());
    }

    #[test]
    fn put_roundtrip_preserves_no_vary() {
        let mut entry = test_entry();
        entry.vary.no_vary = true;
        let bytes = encode_put("k", &entry).unwrap();
        let (record, _) = decode_next(&bytes, 0).unwrap().unwrap();
        let DecodedRecord::Put { entry: decoded, .. } = record else {
            panic!("expected Put record");
        };
        assert!(decoded.vary.no_vary);
        assert_eq!(decoded.vary, entry.vary);
    }

    #[test]
    fn put_without_no_vary_flag_is_not_corruption() {
        // Records written before the `no-vary` flag existed end right after
        // the vary value. They must decode as legacy rather than stop the
        // replay. Such records predate the `Authorization` byte, so they
        // have the `0x03` kind.
        let entry = test_entry();
        let mut payload = Vec::new();
        encode_entry_payload(&mut payload, "k", &entry).unwrap();
        payload.truncate(payload.len() - 1);
        let bytes = frame(RECORD_PUT_WITHOUT_AUTHORIZED, &payload).unwrap();

        let (record, _) = decode_next(&bytes, 0).unwrap().unwrap();
        assert_eq!(
            record,
            DecodedRecord::LegacyPut {
                key: "k".to_string()
            }
        );
    }

    #[test]
    fn delete_roundtrip() {
        let bytes = encode_delete("the-key").unwrap();
        let (record, pos) = decode_next(&bytes, 0).unwrap().unwrap();
        assert_eq!(pos, bytes.len());
        assert_eq!(
            record,
            DecodedRecord::Delete {
                key: "the-key".into()
            }
        );
    }

    #[test]
    fn back_to_back_records_decode_in_order() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&encode_put("k1", &test_entry()).unwrap());
        blob.extend_from_slice(&encode_delete("k2").unwrap());
        blob.extend_from_slice(&encode_put("k3", &test_entry()).unwrap());

        let mut pos = 0;
        let mut kinds = Vec::new();
        let mut keys = Vec::new();
        while let Some((record, next)) = decode_next(&blob, pos).unwrap() {
            match record {
                DecodedRecord::Put { key, .. } => {
                    kinds.push(RECORD_PUT);
                    keys.push(key);
                }
                DecodedRecord::Delete { key } => {
                    kinds.push(RECORD_DELETE);
                    keys.push(key);
                }
                DecodedRecord::LegacyPut { key } => {
                    kinds.push(RECORD_PUT_LEGACY);
                    keys.push(key);
                }
            }
            pos = next;
        }
        assert_eq!(kinds, vec![RECORD_PUT, RECORD_DELETE, RECORD_PUT]);
        assert_eq!(keys, vec!["k1", "k2", "k3"]);
        assert_eq!(pos, blob.len());
    }

    #[test]
    fn truncated_tail_is_reported_not_fatal() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        blob.extend_from_slice(&encode_put("k2", &test_entry()).unwrap());
        // Cut into the middle of the second record.
        blob.truncate(blob.len() - 5);

        let mut pos = 0;
        let (record, next) = decode_next(&blob, pos).unwrap().unwrap();
        let DecodedRecord::Put { key, .. } = record else {
            panic!("expected Put");
        };
        assert_eq!(key, "k1");
        pos = next;
        assert_eq!(decode_next(&blob, pos), Err(DecodeError::Eof));
    }

    #[test]
    fn truncated_header_is_eof() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        blob.extend_from_slice(&[0u8; 7]); // length field only
        let (_, next) = decode_next(&blob, 0).unwrap().unwrap();
        assert_eq!(decode_next(&blob, next), Err(DecodeError::Eof));
    }

    #[test]
    fn crc_corruption_is_detected() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        assert_eq!(decode_next(&blob, 0), Err(DecodeError::Crc));
    }

    #[test]
    fn bad_kind_is_payload_error() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        // Corrupt the kind byte and fix the CRC so the failure is structural.
        blob[8] ^= 0xff;
        let crc = crc32fast::hash(&blob[8..]);
        blob[4..8].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(decode_next(&blob, 0), Err(DecodeError::Payload));
    }

    #[test]
    fn implausible_length_is_bad_length() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        blob[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_next(&blob, 0), Err(DecodeError::BadLength));
    }

    #[test]
    fn trailing_garbage_after_records_is_reported() {
        let mut blob = encode_put("k1", &test_entry()).unwrap();
        blob.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]); // >= minimal header
        let (_, pos) = decode_next(&blob, 0).unwrap().unwrap();
        std::assert_matches!(
            decode_next(&blob, pos),
            Err(DecodeError::Eof | DecodeError::Crc | DecodeError::BadLength)
        );
    }

    /// A `Put` framed with the legacy kind byte, as an older release wrote it.
    fn legacy_put(key: &str, entry: &StoredEntry) -> Vec<u8> {
        let mut payload = Vec::new();
        encode_entry_payload(&mut payload, key, entry).unwrap();
        frame(RECORD_PUT_LEGACY, &payload).unwrap()
    }

    #[test]
    fn put_is_written_with_the_current_policy_kind() {
        let blob = encode_put("k1", &test_entry()).unwrap();
        assert_eq!(blob[8], RECORD_PUT);
        assert_ne!(RECORD_PUT, RECORD_PUT_LEGACY);
    }

    #[test]
    fn legacy_put_decodes_as_legacy_without_its_entry() {
        let mut blob = legacy_put("old", &test_entry());
        blob.extend_from_slice(&encode_put("new", &test_entry()).unwrap());
        let (first, pos) = decode_next(&blob, 0).unwrap().unwrap();
        assert_eq!(first, DecodedRecord::LegacyPut { key: "old".into() });
        let (second, end) = decode_next(&blob, pos).unwrap().unwrap();
        std::assert_matches!(second, DecodedRecord::Put { key, .. } if key == "new");
        assert_eq!(end, blob.len());
    }

    #[test]
    fn damaged_legacy_put_is_still_corruption() {
        let mut payload = Vec::new();
        encode_entry_payload(&mut payload, "old", &test_entry()).unwrap();
        payload.truncate(payload.len() - 3);
        let blob = frame(RECORD_PUT_LEGACY, &payload).unwrap();
        assert_eq!(decode_next(&blob, 0), Err(DecodeError::Payload));
    }

    #[test]
    fn put_roundtrip_preserves_the_authorized_permission() {
        for answers_authorized in [false, true] {
            let mut entry = test_entry();
            entry.answers_authorized = answers_authorized;
            let bytes = encode_put("k", &entry).unwrap();
            let (record, _) = decode_next(&bytes, 0).unwrap().unwrap();
            let DecodedRecord::Put { entry: decoded, .. } = record else {
                panic!("expected Put record");
            };
            assert_eq!(decoded.answers_authorized, answers_authorized);
        }
    }

    #[test]
    fn puts_with_an_older_key_format_are_legacy() {
        let mut payload = Vec::new();
        encode_entry_payload(&mut payload, "k", &test_entry()).unwrap();
        let without_authorized = frame(RECORD_PUT_WITHOUT_AUTHORIZED, &payload).unwrap();
        payload.push(1);
        let merged_keys = frame(RECORD_PUT_MERGED_KEYS, &payload).unwrap();
        let last_cookie = frame(RECORD_PUT_LAST_COOKIE, &payload).unwrap();
        let joined_host = frame(RECORD_PUT_JOINED_HOST, &payload).unwrap();
        let without_listener = frame(RECORD_PUT_WITHOUT_LISTENER, &payload).unwrap();
        let without_certificate = frame(RECORD_PUT_WITHOUT_CERTIFICATE, &payload).unwrap();
        let sorted_lines = frame(RECORD_PUT_SORTED_LINES, &payload).unwrap();
        for blob in [
            sorted_lines,
            without_authorized,
            merged_keys,
            last_cookie,
            joined_host,
            without_listener,
            without_certificate,
        ] {
            let (record, end) = decode_next(&blob, 0).unwrap().unwrap();
            assert_eq!(
                record,
                DecodedRecord::LegacyPut {
                    key: "k".to_string()
                }
            );
            assert_eq!(end, blob.len());
        }
        *payload.last_mut().unwrap() = 2;
        for kind in [
            RECORD_PUT_MERGED_KEYS,
            RECORD_PUT_LAST_COOKIE,
            RECORD_PUT_JOINED_HOST,
            RECORD_PUT_WITHOUT_LISTENER,
            RECORD_PUT_WITHOUT_CERTIFICATE,
            RECORD_PUT_SORTED_LINES,
        ] {
            let damaged = frame(kind, &payload).unwrap();
            assert_eq!(decode_next(&damaged, 0), Err(DecodeError::Payload));
        }
    }

    #[test]
    fn an_invalid_authorized_byte_is_corruption() {
        let mut blob = encode_put("k", &test_entry()).unwrap();
        let last = blob.len() - 1;
        blob[last] = 2;
        let crc = crc32fast::hash(&blob[8..]);
        blob[4..8].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(decode_next(&blob, 0), Err(DecodeError::Payload));
    }

    #[test]
    fn empty_input_is_clean_end() {
        assert_eq!(decode_next(&[], 0), Ok(None));
    }
}
