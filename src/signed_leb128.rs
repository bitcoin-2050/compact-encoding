// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Signed LEB128: the numbers with a sign of WebAssembly and DWARF.
//!
//! Seven bits per byte as in LEB128, of the number in two's complement. The last byte stops as soon as its highest bit
//! of value tells the sign: the bits above are all the same. -1 is `7f`, 63 is `3f`, and 64 takes two bytes, `c0 00`.

use bitcoin2050_primitives::ByteReader;

use crate::leb128::{CONTINUATION_BIT, Leb128Error, VALUE_BITS_PER_BYTE, VALUE_MASK};

/// The highest bit of value of a byte: in the last one, the sign.
const SIGN_BIT: u8 = 0x40;
/// Where the tenth byte starts: only one bit of 64 is left for it.
const LAST_SHIFT_BITS: u32 = 63;

/// Appends `value` on as few bytes as it needs, one to ten.
pub fn write_signed_leb128(output: &mut Vec<u8>, value: i64) {
    let mut remaining_value = value;
    loop {
        let group = remaining_value.to_le_bytes()[0] & VALUE_MASK;
        remaining_value >>= VALUE_BITS_PER_BYTE;
        let sign_of_the_group = if group & SIGN_BIT == 0 { 0 } else { -1 };
        if remaining_value == sign_of_the_group {
            output.push(group);
            return;
        }
        output.push(group | CONTINUATION_BIT);
    }
}

/// Reads one number written by [`write_signed_leb128`]. What follows it stays unread, and after an error `reader` is
/// where it was.
///
/// A number longer than its shortest form is refused, though some compilers write them so: see
/// [`read_padded_signed_leb128`].
///
/// # Errors
///
/// [`Leb128Error::Truncated`], [`Leb128Error::Overlong`] or [`Leb128Error::Overflow`].
pub fn read_signed_leb128(reader: &mut ByteReader<'_>) -> Result<i64, Leb128Error> {
    let mut ahead = reader.clone();
    let number = read_number(&mut ahead)?;
    if number.is_longer_than_needed {
        return Err(Leb128Error::Overlong);
    }
    *reader = ahead;
    Ok(number.value)
}

/// [`read_signed_leb128`], for numbers that another program may have written longer than they need: WebAssembly allows
/// it, and its compilers do it. Ten bytes at most.
///
/// # Errors
///
/// [`Leb128Error::Truncated`] or [`Leb128Error::Overflow`]; `reader` is then where it was.
pub fn read_padded_signed_leb128(reader: &mut ByteReader<'_>) -> Result<i64, Leb128Error> {
    let mut ahead = reader.clone();
    let number = read_number(&mut ahead)?;
    *reader = ahead;
    Ok(number.value)
}

struct SignedNumber {
    value: i64,
    /// Whether its last byte says nothing that the one before did not.
    is_longer_than_needed: bool,
}

fn read_number(reader: &mut ByteReader<'_>) -> Result<SignedNumber, Leb128Error> {
    let mut value = 0_u64;
    let mut sign_before = None;
    for shift_bits in (0..=LAST_SHIFT_BITS).step_by(VALUE_BITS_PER_BYTE as usize) {
        // `read_u8` fails only when the input is exhausted.
        let byte = reader.read_u8().map_err(|_| Leb128Error::Truncated)?;
        let group = byte & VALUE_MASK;
        let is_a_sign_alone = group == 0 || group == VALUE_MASK;
        if shift_bits == LAST_SHIFT_BITS && !is_a_sign_alone {
            return Err(Leb128Error::Overflow);
        }
        value |= u64::from(group) << shift_bits;
        let is_negative = group & SIGN_BIT != 0;
        let is_last_byte = byte & CONTINUATION_BIT == 0;
        if is_last_byte {
            let bits_read = shift_bits + VALUE_BITS_PER_BYTE;
            if is_negative && bits_read < u64::BITS {
                value |= u64::MAX << bits_read;
            }
            return Ok(SignedNumber {
                value: value.cast_signed(),
                is_longer_than_needed: is_a_sign_alone && sign_before == Some(is_negative),
            });
        }
        sign_before = Some(is_negative);
    }
    Err(Leb128Error::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(value: i64) -> Vec<u8> {
        let mut output = Vec::new();
        write_signed_leb128(&mut output, value);
        output
    }

    fn decoded(bytes: &[u8]) -> Result<i64, Leb128Error> {
        read_signed_leb128(&mut ByteReader::new(bytes))
    }

    /// The examples of the DWARF standard, and one that is often given.
    #[test]
    fn passing_known_encodings_match_the_format() {
        let examples: [(i64, &[u8]); 10] = [
            (0, &[0x00]),
            (2, &[0x02]),
            (-2, &[0x7e]),
            (127, &[0xff, 0x00]),
            (-127, &[0x81, 0x7f]),
            (128, &[0x80, 0x01]),
            (-128, &[0x80, 0x7f]),
            (129, &[0x81, 0x01]),
            (-129, &[0xff, 0x7e]),
            (-123_456, &[0xc0, 0xbb, 0x78]),
        ];
        for (value, bytes) in examples {
            assert_eq!(encoded(value), bytes, "{value}");
            assert_eq!(decoded(bytes), Ok(value), "{value}");
        }
    }

    #[test]
    fn inverse_every_boundary_value_round_trips() {
        let mut values = vec![0, 1, -1, i64::MAX, i64::MIN, i64::MAX - 1, i64::MIN + 1];
        for shift_bits in 1..63 {
            let power = 1_i64 << shift_bits;
            for near in [power - 1, power, power + 1] {
                values.extend([near, -near]);
            }
        }
        for value in values {
            let bytes = encoded(value);
            assert_eq!(decoded(&bytes), Ok(value), "{value}");
            assert_eq!(
                read_padded_signed_leb128(&mut ByteReader::new(&bytes)),
                Ok(value)
            );
        }
    }

    #[test]
    fn breaking_a_number_cut_padded_or_too_large_is_refused() {
        let nine_groups = [0x80; 9];
        let with_tenth = |tenth: &[u8]| [&nine_groups[..], tenth].concat();
        for (bytes, error) in [
            (vec![], Leb128Error::Truncated),
            (vec![0x80], Leb128Error::Truncated),
            (vec![0x80, 0x00], Leb128Error::Overlong),
            (vec![0xff, 0x7f], Leb128Error::Overlong),
            (vec![0x83, 0x80, 0x80, 0x80, 0x00], Leb128Error::Overlong),
            (with_tenth(&[0x01]), Leb128Error::Overflow),
            (with_tenth(&[0x7e]), Leb128Error::Overflow),
            (with_tenth(&[0x80, 0x00]), Leb128Error::Overflow),
            (with_tenth(&[0xff, 0x7f]), Leb128Error::Overflow),
        ] {
            assert_eq!(decoded(&bytes), Err(error), "{bytes:02x?}");
        }
        assert_eq!(decoded(&with_tenth(&[0x7f])), Ok(i64::MIN));
    }

    /// As compilers of WebAssembly write a number that they come back to: five bytes for 32 bits.
    #[test]
    fn inverse_a_padded_number_is_read_when_asked_for() {
        let padded: [(&[u8], i64); 3] = [
            (&[0x83, 0x80, 0x80, 0x80, 0x00], 3),
            (&[0xfd, 0xff, 0xff, 0xff, 0x7f], -3),
            (&[0xc0, 0x00], 64),
        ];
        for (bytes, value) in padded {
            let mut reader = ByteReader::new(bytes);
            assert_eq!(read_padded_signed_leb128(&mut reader), Ok(value));
            assert_eq!(reader.unread_byte_count(), 0);
        }
    }

    /// Whoever keeps the unread bytes for the next piece loses none, and the next number is there.
    #[test]
    fn neutral_what_follows_a_number_and_what_is_none_stay_unread() {
        let mut reader = ByteReader::new(&[0x7e, 0xaa]);
        assert_eq!(read_signed_leb128(&mut reader), Ok(-2));
        assert_eq!(reader.unread_byte_count(), 1);
        for bytes in [&[0x80][..], &[0xff, 0x7f, 0x01], &[0x80; 12]] {
            let mut refused = ByteReader::new(bytes);
            assert!(read_signed_leb128(&mut refused).is_err(), "{bytes:02x?}");
            assert_eq!(refused.unread_byte_count(), bytes.len(), "{bytes:02x?}");
        }
    }

    /// One bit of each byte says whether another follows, and one of the last is the sign.
    #[test]
    fn derived_a_byte_holds_sixty_four_numbers_on_each_side() {
        for (value, size_bytes) in [(63, 1), (64, 2), (-64, 1), (-65, 2), (8_191, 2), (8_192, 3)] {
            assert_eq!(encoded(value).len(), size_bytes, "{value}");
        }
        assert_eq!(encoded(i64::MIN).len(), crate::MAX_LEB128_SIZE_BYTES);
    }
}
