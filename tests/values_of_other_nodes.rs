// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The values that nodes check their own compact forms against: numbers, amounts, scripts and whole coins. Where they come from is in
//! `tests/data/README.md`.

use bitcoin2050_compact_encoding::{
    ByteReader, NODE_SCRIPT_FORM_COUNT, NodeScriptError, NodeScriptForm, VarIntError,
    append_node_script, compress_amount, decompress_amount, encode_var_int, node_script_form_of,
    read_var_int,
};
use bitcoin2050_primitives::constants::COIN_SATS;

const VARIABLE_INTEGERS: &str = include_str!("data/variable_integers.json");
const VARIABLE_INTEGER_COUNT: usize = 16;
const COMPRESSED_AMOUNTS: &str = include_str!("data/compressed_amounts.json");
const COMPRESSED_AMOUNT_COUNT: usize = 6;
/// The amounts that must come back whole: how many multiples of each unit are tried, in satoshis.
const TRIED_MULTIPLES: [(u64, u64); 4] = [
    (1, 100_000),
    (1_000_000, 10_000),
    (COIN_SATS.cast_unsigned(), 10_000),
    (50 * COIN_SATS.cast_unsigned(), 420_000),
];
const TRIED_COMPRESSED_COUNT: u64 = 100_000;

/// The rows of a table of pairs, one on each line.
fn pairs(table: &str, expected_count: usize) -> Vec<(u64, String)> {
    let mut pairs = Vec::new();
    for line in table.lines() {
        let line = line.trim_end_matches(',').replace('"', "");
        let row = line.strip_prefix('[').and_then(|row| row.strip_suffix(']'));
        if let Some((number, other)) = row.and_then(|row| row.split_once(", ")) {
            pairs.push((number.parse().unwrap(), other.to_owned()));
        }
    }
    assert_eq!(pairs.len(), expected_count);
    pairs
}

fn bytes_of(digits: &str) -> Vec<u8> {
    let pairs = digits.as_bytes().chunks(2);
    pairs
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn inverse_every_known_number_has_its_bytes_and_is_read_back() {
    for (number, digits) in pairs(VARIABLE_INTEGERS, VARIABLE_INTEGER_COUNT) {
        let bytes = bytes_of(&digits);
        assert_eq!(encode_var_int(number).as_bytes(), bytes, "{number}");
        let mut reader = ByteReader::new(&bytes);
        assert_eq!(read_var_int(&mut reader, u64::MAX), Ok(number));
        assert_eq!(reader.unread_byte_count(), 0);
    }
}

#[test]
fn inverse_every_known_amount_has_its_number_and_comes_back() {
    for (amount_sats, compressed) in pairs(COMPRESSED_AMOUNTS, COMPRESSED_AMOUNT_COUNT) {
        let compressed = compressed.parse().unwrap();
        assert_eq!(compress_amount(amount_sats), Ok(compressed));
        assert_eq!(decompress_amount(compressed), Ok(amount_sats));
    }
    for (unit_sats, multiple_count) in TRIED_MULTIPLES {
        for multiple in 1..=multiple_count {
            let amount_sats = multiple * unit_sats;
            let compressed = compress_amount(amount_sats).unwrap();
            assert_eq!(decompress_amount(compressed), Ok(amount_sats));
        }
    }
    for compressed in 0..TRIED_COMPRESSED_COUNT {
        let amount_sats = decompress_amount(compressed).unwrap();
        assert_eq!(compress_amount(amount_sats), Ok(compressed));
    }
}

/// A coin as nodes keep it.
#[derive(Debug, PartialEq, Eq)]
struct Coin {
    height: u64,
    is_coinbase: bool,
    amount_sats: u64,
    script: Vec<u8>,
}

/// Reads a coin: its height with whether a coinbase made it, its amount, its script.
fn read_coin(bytes: &[u8]) -> Result<Coin, VarIntError> {
    let mut reader = ByteReader::new(bytes);
    let height_code = read_var_int(&mut reader, u64::from(u32::MAX))?;
    let compressed_amount = read_var_int(&mut reader, u64::MAX)?;
    let size_code = read_var_int(&mut reader, u64::MAX)?;
    let form = NodeScriptForm::from_size_code(size_code);
    let size_bytes = match form {
        Some(form) => form.payload_size_bytes(),
        None => usize::try_from(size_code - NODE_SCRIPT_FORM_COUNT).unwrap(),
    };
    let Ok(payload) = reader.read_bytes(size_bytes) else {
        return Err(VarIntError::Truncated);
    };
    let mut script = Vec::new();
    match form {
        Some(form) => append_node_script(form, payload, &mut script).unwrap(),
        None => script.extend_from_slice(payload),
    }
    Ok(Coin {
        height: height_code >> 1,
        is_coinbase: height_code & 1 == 1,
        amount_sats: decompress_amount(compressed_amount).unwrap(),
        script,
    })
}

fn to_key_hash(digits: &str) -> Vec<u8> {
    [
        &[0x76, 0xa9, 0x14],
        bytes_of(digits).as_slice(),
        &[0x88, 0xac],
    ]
    .concat()
}

#[test]
fn passing_every_known_coin_is_read_from_its_bytes() {
    let known = [
        (
            "97f23c835800816115944e077fe7c803cfa57f29b36bf87c1d35",
            Coin {
                height: 203_998,
                is_coinbase: false,
                amount_sats: 60_000_000_000,
                script: to_key_hash("816115944e077fe7c803cfa57f29b36bf87c1d35"),
            },
        ),
        (
            "8ddf77bbd123008c988f1a4a4de2161e0f50aac7f17e7f9555caa4",
            Coin {
                height: 120_891,
                is_coinbase: true,
                amount_sats: 110_397,
                script: to_key_hash("8c988f1a4a4de2161e0f50aac7f17e7f9555caa4"),
            },
        ),
        (
            "000006",
            Coin {
                height: 0,
                is_coinbase: false,
                amount_sats: 0,
                script: Vec::new(),
            },
        ),
    ];
    for (digits, coin) in known {
        assert_eq!(read_coin(&bytes_of(digits)), Ok(coin));
    }
}

/// One byte missing, then three billion of them.
#[test]
fn breaking_a_coin_whose_script_ends_too_soon_is_refused() {
    assert_eq!(
        encode_var_int(3_000_000_000).as_bytes(),
        bytes_of("8a95c0bb00")
    );
    for digits in ["000007", "00008a95c0bb00"] {
        assert_eq!(read_coin(&bytes_of(digits)), Err(VarIntError::Truncated));
    }
}

/// The generator of the curve, and the x coordinate of no point.
const GENERATOR: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
const NOT_ON_THE_CURVE: [u8; 32] = [0x05; 32];

#[test]
fn neutral_a_script_is_kept_in_its_form_and_a_key_that_is_none_is_kept_whole() {
    let hash = [0x42; 20];
    let key = bytes_of(GENERATOR);
    let to_script_hash = [&[0xa9, 0x14], hash.as_slice(), &[0x87]].concat();
    let to_compressed_key = [&[0x21, 0x02], &key[..32], &[0xac]].concat();
    let to_whole_key = [&[0x41, 0x04], key.as_slice(), &[0xac]].concat();
    let kept: [(&[u8], usize, NodeScriptForm, &[u8]); 4] = [
        (
            &to_key_hash(&"42".repeat(20)),
            25,
            NodeScriptForm::KeyHash,
            &hash,
        ),
        (&to_script_hash, 23, NodeScriptForm::ScriptHash, &hash),
        (
            &to_compressed_key,
            35,
            NodeScriptForm::EvenCompressedKey,
            &key[..32],
        ),
        (
            &to_whole_key,
            67,
            NodeScriptForm::EvenUncompressedKey,
            &key[..32],
        ),
    ];
    for (script, size_bytes, form, payload) in kept {
        assert_eq!(script.len(), size_bytes);
        assert_eq!(node_script_form_of(script), Some((form, payload)));
        let mut read = Vec::new();
        append_node_script(form, payload, &mut read).unwrap();
        assert_eq!(read, script);
    }

    let to_no_key = [
        &[0x41, 0x04],
        NOT_ON_THE_CURVE.as_slice(),
        &[0; 32],
        &[0xac],
    ]
    .concat();
    assert_eq!(node_script_form_of(&to_no_key), None);
    for form in [
        NodeScriptForm::EvenUncompressedKey,
        NodeScriptForm::OddUncompressedKey,
    ] {
        let refused = append_node_script(form, &NOT_ON_THE_CURVE, &mut Vec::new());
        assert_eq!(refused, Err(NodeScriptError::KeyNotOnCurve));
    }
}
