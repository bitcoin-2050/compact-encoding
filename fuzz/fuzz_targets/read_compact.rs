// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, read as each thing this crate writes: reading never panics, and what is
//! accepted, written again, gives the same bytes. Read as a script or as streams, arbitrary bytes
//! come back exactly.

#![no_main]
#![expect(
    clippy::expect_used,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_compact_encoding::{
    NodeScriptForm, append_node_script, append_output_script, classify_output_script,
    compress_amount, decompress_amount, encode_var_int, leb128_size_bytes, node_script_form_of,
    open_container, read_leb128, read_output_script, read_signed_leb128, read_var_int,
    write_container, write_leb128, write_node_script, write_output_script, write_signed_leb128,
};
use bitcoin2050_primitives::ByteReader;
use libfuzzer_sys::fuzz_target;

const STREAM_COUNT: usize = 3;

fuzz_target!(|bytes: &[u8]| {
    check_number(bytes);
    check_signed_number(bytes);
    check_var_int(bytes);
    check_script(bytes);
    check_written_script(bytes);
    check_node_script(bytes);
    check_node_script_form(bytes);
    check_streams(bytes);
});

fn check_number(bytes: &[u8]) {
    let mut reader = ByteReader::new(bytes);
    let Ok(value) = read_leb128(&mut reader) else {
        return;
    };
    let mut written = Vec::new();
    write_leb128(&mut written, value);
    assert_eq!(
        bytes.get(..reader.consumed_bytes()),
        Some(written.as_slice())
    );
    assert_eq!(written.len(), leb128_size_bytes(value));

    if let Ok(amount_sats) = decompress_amount(value) {
        assert_eq!(compress_amount(amount_sats), Ok(value));
    }
}

fn check_signed_number(bytes: &[u8]) {
    let mut reader = ByteReader::new(bytes);
    let Ok(value) = read_signed_leb128(&mut reader) else {
        return;
    };
    let mut written = Vec::new();
    write_signed_leb128(&mut written, value);
    assert_eq!(
        bytes.get(..reader.consumed_bytes()),
        Some(written.as_slice())
    );
}

fn check_var_int(bytes: &[u8]) {
    for largest in [u64::from(u32::MAX), u64::MAX] {
        let mut reader = ByteReader::new(bytes);
        let Ok(value) = read_var_int(&mut reader, largest) else {
            continue;
        };
        assert!(value <= largest);
        assert_eq!(
            bytes.get(..reader.consumed_bytes()),
            Some(encode_var_int(value).as_bytes())
        );
    }
}

fn check_script(script: &[u8]) {
    let classified = classify_output_script(script);
    let mut rebuilt = Vec::new();
    let appended = append_output_script(classified.kind, classified.stored_bytes, &mut rebuilt);
    assert_eq!(appended, Ok(()));
    assert_eq!(rebuilt, script);

    let mut written = Vec::new();
    write_output_script(script, &mut written);
    let mut read = Vec::new();
    let mut reader = ByteReader::new(&written);
    assert_eq!(read_output_script(&mut reader, &mut read), Ok(()));
    assert_eq!(read, script);
    assert_eq!(reader.unread_byte_count(), 0);
}

/// The bytes read as a written script: refused, nothing is appended; read, it is written again to
/// the same bytes.
fn check_written_script(bytes: &[u8]) {
    let mut script = Vec::new();
    let mut reader = ByteReader::new(bytes);
    if read_output_script(&mut reader, &mut script).is_err() {
        assert!(script.is_empty(), "a refused script appends nothing");
        return;
    }
    let mut written = Vec::new();
    write_output_script(&script, &mut written);
    assert_eq!(bytes.get(..reader.consumed_bytes()), Some(&written[..]));
}

/// A script a node keeps in a short form comes back from it; any other is kept whole.
fn check_node_script(script: &[u8]) {
    let mut stored = Vec::new();
    write_node_script(script, &mut stored);
    let Some((form, payload)) = node_script_form_of(script) else {
        assert!(stored.ends_with(script));
        return;
    };
    assert_eq!(stored, [&[form.code()], payload].concat());
    let mut rebuilt = Vec::new();
    append_node_script(form, payload, &mut rebuilt).expect("a payload just made from a script");
    assert_eq!(rebuilt, script);
}

/// The bytes read as a short form: a code, then its payload.
fn check_node_script_form(bytes: &[u8]) {
    let Some((&code, after_code)) = bytes.split_first() else {
        return;
    };
    let Some(form) = NodeScriptForm::from_size_code(u64::from(code)) else {
        return;
    };
    let Some(payload) = after_code.get(..form.payload_size_bytes()) else {
        return;
    };
    let mut script = Vec::new();
    if append_node_script(form, payload, &mut script).is_ok() {
        assert_eq!(node_script_form_of(&script), Some((form, payload)));
    } else {
        assert!(script.is_empty(), "a refused script appends nothing");
    }
}

fn check_streams(bytes: &[u8]) {
    let Some((&format_version, _)) = bytes.split_first() else {
        return;
    };
    if let Ok(streams) = open_container::<STREAM_COUNT>(bytes, format_version) {
        assert_eq!(write_container(format_version, &streams), bytes);
    }
    let joined = write_container(format_version, &[bytes; STREAM_COUNT]);
    let split = open_container::<STREAM_COUNT>(&joined, format_version);
    assert_eq!(split.expect("streams just joined"), [bytes; STREAM_COUNT]);
}
