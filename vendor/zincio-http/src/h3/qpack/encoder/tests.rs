use super::*;
use crate::h3::qpack::Decoder;

#[inline]
fn hdr(name: &str, value: &str) -> Header {
    Header::new(
        Bytes::copy_from_slice(name.as_bytes()),
        Bytes::copy_from_slice(value.as_bytes()),
    )
}

#[inline]
fn hex(bytes: &[u8]) -> String {
    format!("{bytes:02x?}").replace(['[', ']', ',', ' '], "")
}

#[test]
fn decoder_stream_section_ack_classifies_high_stream_id() {
    // A Section Acknowledgment for stream ID 64 encodes to `0xC0`
    // (top bit set, 0x40 bit also set by the 7-bit Stream ID). The
    // instruction is identified by the high bit alone; misclassifying
    // it as an Insert Count Increment (which rejects a zero value)
    // was a latent bug that only surfaced for stream IDs at or above
    // 64 (RFC 9204 Section 4.4.1).
    let mut enc = Encoder::new(256, false);
    enc.encode_section(64, &[hdr("a", "b")]);
    assert!(enc.pending_refs.iter().any(|(id, _, _)| *id == 64));
    // 0xC0: Section Acknowledgment, Stream ID 64.
    assert!(enc.feed_decoder_stream(&[0xC0]).is_ok());
    assert!(!enc.pending_refs.iter().any(|(id, _, _)| *id == 64));

    // Stream Cancellation for a low stream ID (0x44 = Stream ID 4)
    // frees its pending reference.
    enc.encode_section(4, &[hdr("c", "d")]);
    assert!(enc.pending_refs.iter().any(|(id, _, _)| *id == 4));
    assert!(enc.feed_decoder_stream(&[0x44]).is_ok());
    assert!(!enc.pending_refs.iter().any(|(id, _, _)| *id == 4));

    // Insert Count Increment (0x01 = increment 1): the acknowledged section
    // covered the first entry, the increment covers the second, and there is
    // no third one.
    assert_eq!((enc.known_received, enc.dynamic.inserted()), (1, 2));
    assert!(enc.feed_decoder_stream(&[0x01]).is_ok());
    assert_eq!(enc.known_received, 2);
    assert!(enc.feed_decoder_stream(&[0x01]).is_err());
}

// Requirement: a Section Acknowledgment for a stream whose sections with dynamic
// references are all acknowledged is an error (RFC 9204 Section 4.4.1). This
// test expected the opposite before, as if the RFC defined no error for it.
#[test]
fn a_section_acknowledgment_needs_an_outstanding_section() {
    let stray = Err(QpackError::DecoderStream);
    let referring = [hdr("a", "b")];
    // No section, or one without dynamic references.
    let mut encoder = Encoder::new(256, false);
    assert_eq!(encoder.feed_decoder_stream(&[0x84]), stray);
    let mut encoder = Encoder::new(256, false);
    encoder.encode_section(4, &[hdr(":method", "GET")]);
    assert_eq!(encoder.feed_decoder_stream(&[0x84]), stray);
    // One for each of two sections, and not for those of another stream.
    let mut encoder = Encoder::new(256, false);
    encoder.encode_section(4, &referring);
    encoder.encode_section(4, &referring);
    encoder.encode_section(8, &referring);
    assert_eq!(encoder.feed_decoder_stream(&[0x84, 0x84]), Ok(()));
    assert_eq!(encoder.feed_decoder_stream(&[0x84]), stray);
}

// Requirement: a decoder sends a Stream Cancellation for each stream that it
// stops reading, whatever the encoder waits for (RFC 9204 Section 2.2.2.2).
#[test]
fn a_stream_cancellation_needs_no_outstanding_section() {
    let mut encoder = Encoder::new(256, false);
    assert_eq!(encoder.feed_decoder_stream(&[0x44]), Ok(()));
    encoder.encode_section(4, &[hdr("a", "b")]);
    assert_eq!(encoder.feed_decoder_stream(&[0x84, 0x44, 0x44]), Ok(()));
}

#[test]
fn vector_b1_static_name_ref() {
    // RFC 9204 B.1: literal field line with a static name reference. The
    // decoder advertises capacity 0, so the dynamic table is unused.
    let mut enc = Encoder::new(0, false);
    let out = enc.encode_section(0, &[hdr(":path", "/index.html")]);
    assert_eq!(hex(&out.block), "0000510b2f696e6465782e68746d6c");
    assert!(out.encoder_stream.is_empty());
}

#[test]
fn vector_b2_dynamic_post_base() {
    // RFC 9204 B.2: Set Capacity 220, two inserts with static name
    // references, then a field section referencing them post-Base
    // (Required Insert Count = 2, Sign = 1, Delta Base = 1).
    let mut enc = Encoder::new(220, false);
    assert_eq!(hex(&enc.set_capacity(220).unwrap()), "3fbd01");
    let authority = enc
        .insert_with_name_ref(b":authority", b"www.example.com")
        .unwrap();
    assert_eq!(hex(&authority), "c00f7777772e6578616d706c652e636f6d");
    let path = enc.insert_with_name_ref(b":path", b"/sample/path").unwrap();
    assert_eq!(hex(&path), "c10c2f73616d706c652f70617468");

    // Vector path: Base fixed at 0 (the acknowledged count), so the two
    // entries are referenced post-Base.
    let block = enc.encode_section_with_base(
        0,
        &[
            hdr(":authority", "www.example.com"),
            hdr(":path", "/sample/path"),
        ],
        0,
    );
    assert_eq!(hex(&block.block), "03811011");
}

#[test]
fn vector_b3_insert_literal_name() {
    // RFC 9204 B.3: Insert with Literal Name (custom-key/custom-value).
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    let ins = enc.insert_literal(b"custom-key", b"custom-value").unwrap();
    assert_eq!(
        hex(&ins),
        "4a637573746f6d2d6b65790c637573746f6d2d76616c7565"
    );
    assert_eq!(enc.dynamic.len(), 1);
    assert_eq!(
        enc.dynamic.get_absolute(0),
        Some((b"custom-key".as_slice(), b"custom-value".as_slice()))
    );
}

#[test]
fn vector_b4_duplicate_and_relative() {
    // RFC 9204 B.4: duplicate entry 2, then an indexed field line
    // relative to Base 4 (Required Insert Count = 4, Sign = 0, Delta
    // Base = 0).
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    enc.insert_with_name_ref(b":path", b"/sample/path");
    enc.insert_literal(b"custom-key", b"custom-value");
    assert_eq!(hex(&enc.duplicate(2).unwrap()), "02");
    assert_eq!(enc.dynamic.len(), 4);

    let block = enc.encode_section_with_base(0, &[hdr(":authority", "www.example.com")], 4);
    assert_eq!(hex(&block.block), "050080");
}

#[test]
fn fresh_name_inserted_then_referenced() {
    // A name that matches nothing is inserted with a literal name
    // instruction, then the section references it post-Base.
    let mut enc = Encoder::new(220, false);
    let out = enc.encode_section(0, &[hdr("custom-key", "custom-value")]);
    assert_eq!(
        hex(&out.encoder_stream),
        "3fbd014a637573746f6d2d6b65790c637573746f6d2d76616c7565"
    );
    // Required Insert Count = 1 -> (1 mod 12) + 1 = 2; Base = 0 < Ric ->
    // Sign = 1, Delta = Ric - Base - 1 = 0; post-Base index 0.
    assert_eq!(hex(&out.block), "028010");
    assert_eq!(enc.dynamic.len(), 1);
}

#[test]
fn indexed_static_full_match() {
    let mut enc = Encoder::new(0, false);
    let out = enc.encode_section(0, &[hdr(":method", "GET")]);
    let idx = static_table::find(b":method", b"GET").unwrap();
    assert_eq!(hex(&out.block), format!("0000{:02x}", 0xc0 | idx));
}

#[test]
fn relative_ref_from_fixed_base() {
    // Entries inserted beforehand are referenced relative to Base = the
    // insert count; nothing new is inserted, so Sign = 0, Delta = 0.
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    enc.insert_with_name_ref(b":path", b"/sample/path");
    let out = enc.encode_section(0, &[hdr(":path", "/sample/path")]);
    // Required Insert Count = 2 -> (2 mod 12) + 1 = 3; relative index of
    // absolute 1 from Base 2 is 0.
    assert_eq!(hex(&out.block), "030080");
    assert!(out.encoder_stream.is_empty());
}

/// The production encoder must reference dynamic entries against the
/// decoder's *acknowledged* insert count, not its own (which runs ahead
/// while a client is busy consuming a large response). An unacknowledged
/// entry must be referenced with a Post-Base index (RFC 9204 2.1.2); a
/// relative index above the peer's Largest Reference is a decompression
/// failure that a strict client (Neqo/Firefox) turns into a connection
/// close, which is the reported "concurrent requests ignored while a big
/// download streams" hang.
#[test]
fn ack_base_uses_post_base_for_unacknowledged_entry() {
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    // Insert two entries but never feed the client's decoder stream, so the
    // encoder's known_received stays 0 (nothing acknowledged yet).
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    enc.insert_with_name_ref(b":path", b"/sample/path");

    // A novel header forces a fresh insert (abs 3) that, with base =
    // known_received = 0, can only be referenced post-Base.
    let section = enc.encode_section_with_ack_base(0, &[hdr("x-novel", "value")]);
    // The single dynamic field line is the only instruction after the
    // 2-byte prefix; a Post-Base Indexed Field Line occupies 0x10..=0x1F.
    let body = &section.block[2..];
    assert_eq!(body.len(), 1, "exactly one field line");
    assert_eq!(
        body[0] & 0xF0,
        0x10,
        "unacknowledged entry must be referenced post-Base, not with a relative index"
    );
    assert!(
        !section.encoder_stream.is_empty(),
        "the newly inserted entry must travel on the encoder stream"
    );
}

#[test]
fn ack_base_uses_relative_for_acknowledged_entry() {
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    enc.insert_with_name_ref(b":path", b"/sample/path");
    enc.insert_with_name_ref(b"x-foo", b"bar");
    // Client acknowledges the first two inserts (Insert Count Increment 2),
    // raising known_received to 2. Entry `:authority` (abs 1) is now below
    // the Base, so it may be referenced with a relative index.
    enc.feed_decoder_stream(&[0x02]).unwrap();

    let section = enc.encode_section_with_ack_base(0, &[hdr(":authority", "www.example.com")]);
    let body = &section.block[2..];
    assert_eq!(body.len(), 1, "exactly one field line");
    // A relative Indexed Field Line for the dynamic table occupies 0x80..=0xBF.
    assert_eq!(
        body[0] & 0xC0,
        0x80,
        "acknowledged entry must be referenced with a relative index"
    );
    assert!(
        section.encoder_stream.is_empty(),
        "no new insert needed for an already-present entry"
    );
}

#[test]
fn huffman_used_when_shorter() {
    let mut enc = Encoder::new(0, true);
    let out = enc.encode_section(
        0,
        &[hdr(":path", "www.example.com/aaaaaaaaaaaaaaaaaaaaaaaaa")],
    );
    let block = out.block.as_ref();
    assert_eq!(&block[..2], &[0x00, 0x00]);
    // Literal with Name Reference, static :path (0x51).
    assert_eq!(block[2], 0x51);
    // The value length octet has the H bit set and encodes fewer bytes.
    assert_ne!(block[3] & 0x80, 0);
    assert!(block[3] & 0x7f < 42);
    // The block must decode back to the original value.
    let mut dec = Vec::new();
    huffman::decode(&block[4..], &mut dec).unwrap();
    assert_eq!(dec, b"www.example.com/aaaaaaaaaaaaaaaaaaaaaaaaa");
}

// Requirement: a field that must not enter a table on later hops has the N bit:
// 0x20 with a name reference (RFC 9204 Section 4.5.4) and 0x10 with a literal
// name (Section 4.5.6). No other field has it.
#[test]
fn sensitive_never_indexed() {
    let mut enc = Encoder::new(220, false);
    for (name, representation) in [
        // Names 84 and 5 of the static table, and one that it does not have.
        ("authorization", &[0x7f, 0x45][..]),
        ("cookie", &[0x75]),
        ("proxy-authorization", b"\x37\x0cproxy-authorization"),
        ("user-agent", &[0x5f, 0x50]),
    ] {
        let out = enc.encode_section(0, &[hdr(name, "secret")]);
        // No encoder stream instruction: the field is never stored.
        assert!(out.encoder_stream.is_empty());
        let expected = [&[0, 0], representation, b"\x06secret"].concat();
        assert_eq!(hex(&out.block), hex(&expected), "{name}");
    }
    assert_eq!(enc.dynamic.len(), 0);
}

#[test]
fn insert_skipped_when_it_would_evict_referenced_entry() {
    // A 100-byte table holds exactly one 43-byte entry. The section
    // references it, and the second field (71 bytes) does not fit
    // without evicting it, so the insert is skipped and the field is
    // sent as a literal name.
    let mut enc = Encoder::new(100, false);
    enc.set_capacity(100);
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    let out = enc.encode_section(
        0,
        &[
            hdr(":authority", "www.example.com"),
            hdr("x-custom", "0123456789012345678901234567890123456789"),
        ],
    );
    let block = out.block.as_ref();
    // First field line: Indexed, dynamic, relative index 0 (0x80).
    assert_eq!(block[2], 0x80);
    // Second field line: literal with literal name (starts `001`).
    assert_eq!(block[3] & 0xe0, 0x20);
    // No Insert with Literal Name instruction was queued.
    assert!(out.encoder_stream.is_empty());
    assert_eq!(enc.dynamic.len(), 1);
}

#[test]
fn no_duplicate_set_capacity_instruction() {
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    let out = enc.encode_section(0, &[hdr(":path", "/sample/path")]);
    assert!(out.encoder_stream.is_empty());
}

#[test]
fn empty_section() {
    let mut enc = Encoder::new(220, false);
    let out = enc.encode_section(0, &[]);
    // Prefix only: Required Insert Count 0, Sign 0, Delta Base 0.
    assert_eq!(hex(&out.block), "0000");
    assert!(out.encoder_stream.is_empty());
}

#[test]
fn static_only_section_announces_zero_ric() {
    // A section that references only static entries must announce a
    // Required Insert Count of 0 even when the dynamic table is
    // non-empty (RFC 9204 Section 2.1.2: it is one larger than the
    // largest referenced absolute index, so 0 when none are referenced).
    let mut enc = Encoder::new(220, false);
    enc.set_capacity(220);
    enc.insert_with_name_ref(b":authority", b"www.example.com");
    let out = enc.encode_section(0, &[hdr(":method", "GET")]);
    // Prefix: RIC 0, Base = insert count 1 (Sign 0, Delta 1); then the
    // static index of ":method GET" (17) as an Indexed Field Line.
    assert_eq!(hex(&out.block), "0001d1");
    assert!(out.encoder_stream.is_empty());
}

/// Strict, independent decoder for a single QPACK "Insert With Literal
/// Name" instruction (RFC 9204 Section 4.3.3). Deliberately does NOT use
/// the project's `push_string`/`read_string`, so it reproduces exactly
/// what a third-party decoder (e.g. Chromium) does: the name length uses
/// a 5-bit prefix with the Huffman flag at bit 5.
fn strict_decode_insert_literal_name(buf: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut off = 0usize;
    let first = *buf.get(off)?;
    // `01` + H + 5-bit name length.
    if first & 0xC0 != 0x40 {
        return None;
    }
    let name_huffman = first & 0x20 != 0;
    let mut name_len = (first & 0x1F) as usize;
    off += 1;
    if name_len == 0x1F {
        let mut shift = 0u32;
        loop {
            let b = *buf.get(off)?;
            off += 1;
            name_len += ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
    }
    let name_raw = buf.get(off..off + name_len)?;
    off += name_len;
    let name = if name_huffman {
        let mut out = Vec::new();
        crate::hpack::huffman::decode(name_raw, &mut out).ok()?;
        out
    } else {
        name_raw.to_vec()
    };

    let first = *buf.get(off)?;
    // 7-bit value length with the Huffman flag at bit 7.
    let value_huffman = first & 0x80 != 0;
    let mut value_len = (first & 0x7f) as usize;
    off += 1;
    if value_len == 0x7f {
        let mut shift = 0u32;
        loop {
            let b = *buf.get(off)?;
            off += 1;
            value_len += ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
    }
    let value_raw = buf.get(off..off + value_len)?;
    let value = if value_huffman {
        let mut out = Vec::new();
        crate::hpack::huffman::decode(value_raw, &mut out).ok()?;
        out
    } else {
        value_raw.to_vec()
    };
    Some((name, value))
}

#[test]
fn insert_with_literal_name_survives_strict_decode() {
    // Reproduces the hang Chromium reports: the encoder stream carries an
    // "Insert With Literal Name" instruction whose name length must be a
    // 5-bit prefix with the Huffman flag at bit 5. With Huffman enabled
    // (the production setting), a 4-bit prefix misplaces the flag and
    // corrupts the stream, so a strict decoder cannot recover the name.
    let mut enc = Encoder::new(220, true);
    enc.set_capacity(220);
    let ins = enc
        .insert_literal(b"x-custom-header", b"hello-world")
        .unwrap();

    let (name, value) = strict_decode_insert_literal_name(&ins)
        .expect("strict QPACK decoder must parse the insert");
    assert_eq!(name, b"x-custom-header");
    assert_eq!(value, b"hello-world");
}

#[test]
fn neqo_ici_roundtrip_repro() {
    use crate::h3::qpack::decoder::Decoder;
    let mut enc = Encoder::new(4096, false);
    let mut dec = Decoder::new(4096, 16);
    for i in 0..64u64 {
        let name = Bytes::from(format!("x-header-{i}"));
        let value = Bytes::from(format!("value-{i}"));
        let section = enc.encode_section_with_ack_base(2, &[Header::new(name, value)]);
        let _ = dec
            .feed_encoder_stream(&section.encoder_stream)
            .expect("client decoder ingests inserts");
        let _ = dec
            .decode_block(&section.block, 2)
            .expect("client decoder decodes section")
            .expect("section not blocked");
        let client_dec = dec.take_decoder_stream();
        enc.feed_decoder_stream(&client_dec)
            .unwrap_or_else(|e| panic!("feed_decoder_stream failed on iter {i}: {e:?}"));
    }
}

#[test]
fn split_decoder_stream_chunk_repro() {
    // A Section Acknowledgment for stream ID 128 needs two bytes
    // (0xFF + 0x01): the 7-bit Stream ID prefix overflows into a
    // continuation byte. QUIC `poll_recv` can deliver these bytes in
    // separate chunks. Feeding the first byte alone must NOT error.
    let mut enc = Encoder::new(256, false);
    enc.encode_section(128, &[hdr("a", "b")]);
    // First byte only: must be tolerated (buffered), not a connection error.
    assert!(
        enc.feed_decoder_stream(&[0xFF]).is_ok(),
        "partial instruction must not raise QPACK_DECODER_STREAM_ERROR"
    );
    // Second byte completes the instruction.
    assert!(enc.feed_decoder_stream(&[0x01]).is_ok());
}

#[test]
fn decoder_stream_batch_larger_than_one_instruction_is_accepted() {
    // One QUIC chunk can carry many complete decoder-stream instructions:
    // under load a peer acknowledges every field section it decodes and the
    // transport may deliver all of those acknowledgments in a single chunk.
    // The buffer bound applies to one instruction (10 octets), not to the
    // chunk, so a valid batch must not raise QPACK_DECODER_STREAM_ERROR.
    let mut enc = Encoder::new(256, false);
    let mut batch = Vec::new();
    for stream_id in (0..=316u64).step_by(4) {
        enc.encode_section(stream_id, &[hdr("a", "b")]);
        integer::encode(&mut batch, stream_id, 7, 0x80);
    }
    assert!(batch.len() > 64, "batch is {} bytes", batch.len());
    assert!(enc.feed_decoder_stream(&batch).is_ok());
}

#[test]
fn endless_decoder_stream_continuation_is_rejected() {
    // A prefixed integer is at most 10 octets (RFC 9204 Section 4.1.1).
    // An instruction whose continuation bytes never terminate must be
    // rejected instead of buffered forever.
    let mut enc = Encoder::new(256, false);
    let mut runaway = vec![0x3f]; // `00` + 6-bit increment prefix, all ones
    runaway.extend_from_slice(&[0x80; 10]);
    assert_eq!(
        enc.feed_decoder_stream(&runaway),
        Err(QpackError::DecoderStream)
    );
}

#[test]
fn insert_with_literal_name_huffman_flag_at_bit_five() {
    // Byte-level check: with Huffman on, the H flag of an Insert With
    // Literal Name must sit at bit 5 (0x20), not bit 4 (0x10).
    let mut enc = Encoder::new(220, true);
    enc.set_capacity(220);
    let ins = enc.insert_literal(b"x-custom-header", b"hello").unwrap();
    let pos = ins
        .iter()
        .position(|&b| b & 0xC0 == 0x40)
        .expect("insert instruction present");
    assert_eq!(
        ins[pos] & 0x20,
        0x20,
        "Huffman flag must be at bit 5 for an Insert With Literal Name"
    );
}

/// Decoder-stream integers past their prefix (RFC 9204 Section 4.1.1): an
/// Insert Count Increment of 70 and a Section Acknowledgment for stream 200
/// take two octets each. Reading the first octet twice made the increment
/// 126, more than was inserted, and the instruction a decoder stream error.
#[test]
fn decoder_stream_integers_past_the_prefix_are_read_whole() {
    let mut enc = Encoder::new(4096, false);
    let _ = enc.set_capacity(4096);
    let fields: Vec<_> = (0..70).map(|i| hdr(&format!("x-field-{i}"), "v")).collect();
    let _ = enc.encode_section(200, &fields);
    assert!(enc.dynamic.inserted() >= 70, "{}", enc.dynamic.inserted());
    let had_refs = enc.pending_refs.iter().any(|(id, _, _)| *id == 200);
    let mut instructions = Vec::new();
    integer::encode(&mut instructions, 70, 6, 0x00);
    integer::encode(&mut instructions, 200, 7, 0x80);
    assert_eq!(hex(&instructions), "3f07ff49");
    enc.feed_decoder_stream(&instructions).unwrap();
    assert_eq!(enc.known_received, 70);
    if had_refs {
        assert!(
            enc.pending_refs.iter().all(|(id, _, _)| *id != 200),
            "the acknowledgment freed nothing"
        );
    }
}

#[test]
fn encoder_should_not_block_too_much() {
    // The encoder must not block a section that could be encoded with
    // the current dynamic table state. A blocked section is a bug in
    // the encoder's logic, not a network condition.
    let mut enc = Encoder::with_max_blocked(2048, 8, false);
    enc.set_capacity(2048);

    for i in 0..8 {
        let fields: Vec<_> = vec![hdr(&format!("x-field-{i}"), "v")];
        let out = enc.encode_section(i, &fields);
        assert!(
            !out.encoder_stream.is_empty(),
            "nothing in the encoder stream, but there should be insert instructions \
             (dynamic table)"
        );
    }

    // These would overflow the stream block limit, so it should be literals
    for i in 8..16 {
        let fields: Vec<_> = vec![hdr(&format!("x-field-{i}"), "v")];
        let out = enc.encode_section(i, &fields);
        assert!(
            out.encoder_stream.is_empty(),
            "unexpected insert instructions for dynamic table in the encoder stream"
        );
    }
}

/// A header section of one field that is not in the static table.
fn field(name: String, value: &str) -> [Header; 1] {
    [Header::new(name, Bytes::copy_from_slice(value.as_bytes()))]
}

// Requirement: a marked field is sent as a literal with the N bit, also when a
// table has it (RFC 9204 Section 7.1.3), and is not stored.
#[test]
fn a_marked_field_is_never_indexed() {
    let mut encoder = Encoder::with_max_blocked(4096, 100, false);
    let stored = hdr("x-token", "a");
    let first = encoder.encode_section(0, std::slice::from_ref(&stored));
    assert!(!first.encoder_stream.is_empty());
    for (field, expected) in [
        (stored, &b"\x37\x00x-token\x01a"[..]),
        (hdr(":path", "/"), b"\x71\x01/"),
        (hdr("x-new", "a"), b"\x35x-new\x01a"),
    ] {
        let out = encoder.encode_section(4, &[field.with_never_indexed(true)]);
        // After the Required Insert Count and the Base.
        assert_eq!(hex(&out.block[2..]), hex(expected));
        assert!(out.encoder_stream.is_empty());
    }
}

// Requirement: the dynamic table stays small, whatever the decoder allows,
// and the decoder still understands the sections (RFC 9204 Section 4.5.1.1:
// the Required Insert Count is encoded with the maximum it announced).
#[test]
fn the_dynamic_table_is_limited() {
    const ALLOWED: u64 = 1 << 20;
    let mut encoder = Encoder::with_max_blocked(ALLOWED, 100, true);
    let mut decoder = Decoder::new(ALLOWED, 100);
    let value = "v".repeat(100);
    for i in 0..1000 {
        let headers = field(format!("x-{i}"), &value);
        let section = encoder.encode_section_with_ack_base(i * 4, &headers);
        decoder
            .feed_encoder_stream(&section.encoder_stream)
            .unwrap();
        let fields = decoder.decode_block(&section.block, i * 4).unwrap();
        assert_eq!(fields.as_deref(), Some(&headers[..]));
        encoder
            .feed_decoder_stream(&decoder.take_decoder_stream())
            .unwrap();
        assert!(encoder.dynamic.size() <= MAX_TABLE_CAPACITY);
    }
    assert!(encoder.dynamic.inserted() > 100, "the table is in use");
}

// Requirement: a decoder that acknowledges nothing cannot make the encoder
// remember every section.
#[test]
fn unacknowledged_sections_are_limited() {
    let mut encoder = Encoder::with_max_blocked(4096, u64::MAX, true);
    for i in 0..3000 {
        let headers = field("x-name".into(), "value");
        encoder.encode_section_with_ack_base(i * 4, &headers);
    }
    assert_eq!(encoder.pending_refs.len(), MAX_UNACKNOWLEDGED_SECTIONS);
}

// Requirement: no more streams than the decoder allows can be blocked, also
// by a reference to an entry that another stream inserted. An acknowledged
// section makes its entries safe to use (RFC 9204 Sections 2.1.2 and 2.1.4).
#[test]
fn the_blocked_stream_limit_covers_references() {
    let mut encoder = Encoder::with_max_blocked(4096, 1, true);
    let mut decoder = Decoder::new(4096, 1);
    let headers = field("x-name".into(), "value");
    let first = encoder.encode_section_with_ack_base(0, &headers);
    let second = encoder.encode_section_with_ack_base(4, &headers);
    // The encoder stream is late: only the first stream waits for it.
    assert_eq!(decoder.decode_block(&first.block, 0), Ok(None));
    assert_eq!(
        decoder.decode_block(&second.block, 4),
        Ok(Some(headers.to_vec()))
    );
    // A Section Acknowledgment for stream 0.
    encoder.feed_decoder_stream(&[0x80]).unwrap();
    let third = encoder.encode_section_with_ack_base(8, &headers);
    assert!(third.encoder_stream.is_empty() && third.block.len() < second.block.len());
    decoder.feed_encoder_stream(&first.encoder_stream).unwrap();
    assert_eq!(
        decoder.decode_block(&third.block, 8),
        Ok(Some(headers.to_vec()))
    );
}

// Requirement: a stream counts toward the limit while one of its sections can
// refer to entries that the decoder may not have, and only then (RFC 9204
// Section 2.1.2).
#[test]
fn a_stream_with_only_acknowledged_references_does_not_count_as_blocked() {
    let mut encoder = Encoder::with_max_blocked(4096, 1, false);
    let inserts = |encoder: &mut Encoder, stream_id, name: &str| {
        let headers = field(name.into(), "value");
        let section = encoder.encode_section_with_ack_base(stream_id, &headers);
        !section.encoder_stream.is_empty()
    };
    assert!(inserts(&mut encoder, 0, "x-first"));
    assert!(!inserts(&mut encoder, 4, "x-other"), "stream 0 can block");
    // An Insert Count Increment of 1. The section of stream 0 is still
    // unacknowledged, but cannot block.
    encoder.feed_decoder_stream(&[0x01]).unwrap();
    // Stream 8 refers to the acknowledged entry only.
    assert!(!inserts(&mut encoder, 8, "x-first"));
    assert!(inserts(&mut encoder, 4, "x-second"));
    for stream_id in [0, 8] {
        assert!(!inserts(&mut encoder, stream_id, "x-third"), "{stream_id}");
    }
    // Stream 4 is counted already.
    assert!(inserts(&mut encoder, 4, "x-third"));
    // Its first section is acknowledged, its second one can still block.
    encoder.feed_decoder_stream(&[0x84]).unwrap();
    assert!(!inserts(&mut encoder, 8, "x-fourth"));
    encoder.feed_decoder_stream(&[0x84]).unwrap();
    assert!(inserts(&mut encoder, 8, "x-fourth"));
}
