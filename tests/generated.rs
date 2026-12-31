// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What is written reads back, for any number, amount, script and streams.

use bitcoin2050_compact_encoding::{
    AmountError, ContainerError, OutputScriptKind, append_output_script, classify_output_script,
    compress_amount, decompress_amount, leb128_size_bytes, open_container, read_leb128,
    read_output_script, read_signed_leb128, write_container, write_leb128, write_output_script,
    write_signed_leb128,
};
use bitcoin2050_primitives::ByteReader;
use proptest::collection::vec;
use proptest::prelude::{Strategy, any, proptest};
use proptest::sample::{Index, select};
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use proptest::{prop_assert, prop_assert_eq, prop_oneof};

const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;
/// The digits of the largest number that stands for an amount: 21 million coins less one satoshi.
const MOST_DIGITS_OF_AN_AMOUNT: u32 = 17;

/// A number that may stand for an amount, or any other. The first are few among all: they are drawn by their count of digits.
fn compressed_amount() -> impl Strategy<Value = u64> {
    let of_few_digits =
        (1..=MOST_DIGITS_OF_AN_AMOUNT).prop_flat_map(|digits| 0..10_u64.pow(digits));
    prop_oneof![4 => of_few_digits, 1 => any::<u64>()]
}

proptest! {
    #[test]
    fn inverse_any_number_reads_back(value in any::<u64>()) {
        let mut bytes = Vec::new();
        write_leb128(&mut bytes, value);
        prop_assert_eq!(bytes.len(), leb128_size_bytes(value));
        prop_assert_eq!(read_leb128(&mut ByteReader::new(&bytes)), Ok(value));
    }

    #[test]
    fn inverse_any_amount_comes_back(amount_sats in 0..=MAX_MONEY_SATS) {
        let compressed = compress_amount(amount_sats).unwrap();
        prop_assert_eq!(decompress_amount(compressed), Ok(amount_sats));
    }

    #[test]
    fn breaking_any_amount_above_21_million_coins_is_refused(
        amount_sats in MAX_MONEY_SATS + 1..=u64::MAX,
    ) {
        prop_assert_eq!(
            compress_amount(amount_sats),
            Err(AmountError::AboveMaxMoney { amount_sats })
        );
    }

    /// Two numbers never stand for the same amount: an amount is written in one way only.
    #[test]
    fn derived_an_accepted_number_is_the_one_its_amount_gives(compressed in compressed_amount()) {
        match decompress_amount(compressed) {
            Ok(amount_sats) => prop_assert_eq!(compress_amount(amount_sats), Ok(compressed)),
            Err(error) => prop_assert_eq!(
                error,
                AmountError::CompressedAboveMaxMoney { compressed }
            ),
        }
    }

    #[test]
    fn inverse_any_script_comes_back(script in vec(any::<u8>(), 0..120)) {
        let classified = classify_output_script(&script);
        let mut rebuilt = Vec::new();
        append_output_script(classified.kind, classified.stored_bytes, &mut rebuilt).unwrap();
        prop_assert_eq!(rebuilt, script);
    }

    /// One byte changed in a script of a template: it is this template still, another one, or none, and comes back exactly.
    #[test]
    fn inverse_any_script_near_a_template_comes_back(
        kind in select(OutputScriptKind::TEMPLATED.to_vec()),
        payload in vec(any::<u8>(), 64),
        changed_place in any::<Index>(),
        new_byte in any::<u8>(),
    ) {
        let fixed = kind.fixed_bytes().unwrap();
        let payload = &payload[..fixed.payload_size_bytes];
        let mut script = [fixed.prefix, payload, fixed.suffix].concat();
        let place = changed_place.index(script.len());
        script[place] = new_byte;

        let mut written = Vec::new();
        write_output_script(&script, &mut written);
        prop_assert_eq!(written[0], classify_output_script(&script).kind.code());
        let mut read = Vec::new();
        read_output_script(&mut ByteReader::new(&written), &mut read).unwrap();
        prop_assert_eq!(read, script);
    }

    /// Bytes that no writer chose: what is read is what the format says, and has no shorter writing.
    #[test]
    fn passing_any_bytes_are_the_signed_number_that_the_format_says(
        bytes in vec(prop_oneof![any::<u8>(), 0x80_u8..=0xff], 0..12),
    ) {
        let expected = signed_value_of(&bytes);
        let mut reader = ByteReader::new(&bytes);
        let read = read_signed_leb128(&mut reader).ok();
        let size_bytes = reader.consumed_bytes();
        let shortest = expected.map(|(value, _)| {
            let mut written = Vec::new();
            write_signed_leb128(&mut written, value);
            written
        });
        let is_the_shortest = shortest.is_some_and(|written| bytes.starts_with(&written));
        if is_the_shortest {
            prop_assert_eq!(read.map(|value| (value, size_bytes)), expected);
        } else {
            prop_assert_eq!(read, None, "{:02x?}", bytes);
        }
    }

    #[test]
    fn inverse_any_streams_come_back(
        first in vec(any::<u8>(), 0..300),
        second in vec(any::<u8>(), 0..300),
        version in any::<u8>(),
    ) {
        let joined = write_container(version, &[&first, &second]);
        prop_assert_eq!(
            open_container::<2>(&joined, version),
            Ok([first.as_slice(), second.as_slice()])
        );
    }

    #[test]
    fn breaking_streams_cut_short_are_refused(
        stream in vec(any::<u8>(), 1..300),
        cut in any::<Index>(),
    ) {
        let joined = write_container(1, &[&stream]);
        let kept_bytes = cut.index(joined.len());
        let refusal = open_container::<1>(&joined[..kept_bytes], 1);
        let is_cut_short = matches!(
            refusal,
            Err(ContainerError::Empty
                | ContainerError::StreamLength { .. }
                | ContainerError::StreamsExceedContainer { .. })
        );
        prop_assert!(is_cut_short, "{:?}", refusal);
    }
}

/// The signed number that `bytes` start with, and its size: seven bits after seven bits, the sign last (DWARF 5, section 7.6),
/// on 128 bits. `None` when it is cut, or does not fit in 64.
fn signed_value_of(bytes: &[u8]) -> Option<(i64, usize)> {
    const MOST_BYTES: usize = 10;
    const CONTINUATION_BIT: u8 = 0x80;
    const SIGN_BIT: u8 = 0x40;
    let last_place = bytes.iter().position(|byte| byte & CONTINUATION_BIT == 0)?;
    let size_bytes = last_place + 1;
    if size_bytes > MOST_BYTES {
        return None;
    }
    let mut value = 0_i128;
    for (place, byte) in bytes[..size_bytes].iter().enumerate() {
        value |= i128::from(byte & !CONTINUATION_BIT) << (7 * place);
    }
    if bytes[last_place] & SIGN_BIT != 0 {
        value -= 1 << (7 * size_bytes);
    }
    Some((i64::try_from(value).ok()?, size_bytes))
}

/// What `derived_an_accepted_number_is_the_one_its_amount_gives` says of accepted numbers and of refused ones is said of many
/// of each.
#[test]
fn derived_the_numbers_drawn_for_the_amounts_are_accepted_and_refused_often() {
    const DRAWS: usize = 1_000;
    let mut runner = TestRunner::deterministic();
    let mut accepted = 0;
    for _ in 0..DRAWS {
        let drawn = compressed_amount().new_tree(&mut runner).unwrap().current();
        accepted += usize::from(decompress_amount(drawn).is_ok());
    }
    let share = DRAWS / 4..=DRAWS * 3 / 4;
    assert!(share.contains(&accepted), "{accepted} accepted of {DRAWS}");
}
