// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The variable-length integer nodes use in their own files: coins, undo data, snapshots.
//!
//! Seven bits per byte, most significant group first, the high bit set on every byte but the last,
//! and each continued group less by one, so that every number is written in one way only. It is
//! neither LEB128 nor the `CompactSize` of the network.

use std::fmt;

use bitcoin2050_primitives::ByteReader;

/// Bits of value in each byte; the high bit says that another byte follows.
const VALUE_BITS_PER_BYTE: u32 = 7;
const VALUE_MASK: u8 = 0x7f;
const CONTINUATION_BIT: u8 = 0x80;

/// The most bytes a number takes: ten groups of seven bits for 64.
pub const MAX_VAR_INT_SIZE_BYTES: usize = 10;

/// Why a number could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarIntError {
    /// The input ends inside the number.
    Truncated,
    /// The number is above the largest one its field holds.
    AboveLargest {
        /// The largest number of the field.
        largest: u64,
    },
}

impl fmt::Display for VarIntError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VarIntError::Truncated => formatter.write_str("a number ends early"),
            VarIntError::AboveLargest { largest } => {
                write!(
                    formatter,
                    "a number is above {largest}, the largest of its field"
                )
            }
        }
    }
}

impl std::error::Error for VarIntError {}

/// The bytes of a number, held without an allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodedVarInt {
    bytes: [u8; MAX_VAR_INT_SIZE_BYTES],
    size_bytes: usize,
}

impl EncodedVarInt {
    /// The bytes to write.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.size_bytes).unwrap_or_default()
    }
}

/// The bytes a node writes for `value`.
#[must_use]
pub fn encode_var_int(value: u64) -> EncodedVarInt {
    let mut least_significant_first = [0_u8; MAX_VAR_INT_SIZE_BYTES];
    let mut size_bytes = 0;
    let mut remaining = value;
    for group in &mut least_significant_first {
        let continuation = if size_bytes == 0 { 0 } else { CONTINUATION_BIT };
        let [lowest_byte, ..] = remaining.to_le_bytes();
        *group = (lowest_byte & VALUE_MASK) | continuation;
        size_bytes += 1;
        if remaining <= u64::from(VALUE_MASK) {
            break;
        }
        // At least one: `remaining` is above what one byte holds.
        remaining = (remaining >> VALUE_BITS_PER_BYTE) - 1;
    }
    let mut bytes = [0_u8; MAX_VAR_INT_SIZE_BYTES];
    let groups = least_significant_first.iter().take(size_bytes).rev();
    for (target, group) in bytes.iter_mut().zip(groups) {
        *target = *group;
    }
    EncodedVarInt { bytes, size_bytes }
}

/// Reads one number written by [`encode_var_int`], at most `largest`: what the field it is read
/// for can hold. After an error, `reader` is where it was.
///
/// # Errors
///
/// [`VarIntError::Truncated`] or [`VarIntError::AboveLargest`].
pub fn read_var_int(reader: &mut ByteReader<'_>, largest: u64) -> Result<u64, VarIntError> {
    let start = reader.clone();
    let value = read_groups(reader, largest);
    if value.is_err() {
        *reader = start;
    }
    value
}

/// The groups of a number, up to its last one.
#[inline]
fn read_groups(reader: &mut ByteReader<'_>, largest: u64) -> Result<u64, VarIntError> {
    let above_largest = VarIntError::AboveLargest { largest };
    let mut value: u64 = 0;
    loop {
        // `read_u8` fails only when the input is exhausted.
        let byte = reader.read_u8().map_err(|_| VarIntError::Truncated)?;
        if value > largest >> VALUE_BITS_PER_BYTE {
            return Err(above_largest);
        }
        value = (value << VALUE_BITS_PER_BYTE) | u64::from(byte & VALUE_MASK);
        if value > largest {
            return Err(above_largest);
        }
        let is_last_byte = byte & CONTINUATION_BIT == 0;
        if is_last_byte {
            return Ok(value);
        }
        if value == largest {
            return Err(above_largest);
        }
        value += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(bytes: &[u8], largest: u64) -> Result<u64, VarIntError> {
        read_var_int(&mut ByteReader::new(bytes), largest)
    }

    /// 16,512 is the first number of three bytes: nodes store output 16,512 of a transaction
    /// before output 256 for this reason.
    #[test]
    fn passing_known_encodings_are_those_of_nodes() {
        let cases: [(u64, &[u8]); 5] = [
            (0, &[0x00]),
            (127, &[0x7f]),
            (128, &[0x80, 0x00]),
            (16_511, &[0xff, 0x7f]),
            (16_512, &[0x80, 0x80, 0x00]),
        ];
        for (value, bytes) in cases {
            assert_eq!(encode_var_int(value).as_bytes(), bytes, "value {value}");
        }
    }

    #[test]
    fn inverse_every_boundary_value_reads_back() {
        let mut values = vec![0, 1, 255, 256, u64::from(u32::MAX), u64::MAX - 1, u64::MAX];
        for shift_bits in (7..64).step_by(7) {
            let power = 1_u64 << shift_bits;
            values.extend([power - 1, power, power + 1, power + 127, power + 128]);
        }
        for value in values {
            let encoded = encode_var_int(value);
            assert_eq!(decoded(encoded.as_bytes(), u64::MAX), Ok(value));
        }
    }

    #[test]
    fn breaking_a_value_above_its_field_is_refused() {
        let largest = u64::from(u32::MAX);
        let above = encode_var_int(largest + 1);
        assert_eq!(
            decoded(above.as_bytes(), largest),
            Err(VarIntError::AboveLargest { largest })
        );
        assert_eq!(
            decoded(encode_var_int(largest).as_bytes(), largest),
            Ok(largest)
        );
        assert_eq!(
            decoded(&[0xff; MAX_VAR_INT_SIZE_BYTES + 1], u64::MAX),
            Err(VarIntError::AboveLargest { largest: u64::MAX })
        );
    }

    /// Whatever the largest number is, the one after it is refused; and a number that goes on
    /// past the largest of all does not wrap.
    #[test]
    fn breaking_the_number_after_the_largest_is_refused() {
        for largest in [0, 1, 100, 127, 128, 1_000, 16_511] {
            let after = encode_var_int(largest + 1);
            assert_eq!(
                decoded(after.as_bytes(), largest),
                Err(VarIntError::AboveLargest { largest })
            );
            assert_eq!(
                decoded(encode_var_int(largest).as_bytes(), largest),
                Ok(largest)
            );
        }
        let mut going_on = encode_var_int(u64::MAX).as_bytes().to_vec();
        going_on[MAX_VAR_INT_SIZE_BYTES - 1] |= CONTINUATION_BIT;
        going_on.push(0);
        assert_eq!(
            decoded(&going_on, u64::MAX),
            Err(VarIntError::AboveLargest { largest: u64::MAX })
        );
    }

    #[test]
    fn breaking_a_truncated_value_is_refused() {
        assert_eq!(decoded(&[], u64::MAX), Err(VarIntError::Truncated));
        assert_eq!(decoded(&[0x80], u64::MAX), Err(VarIntError::Truncated));
    }

    #[test]
    fn neutral_bytes_after_the_value_stay_unread() {
        let mut reader = ByteReader::new(&[0x80, 0x00, 0xaa]);
        assert_eq!(read_var_int(&mut reader, u64::MAX), Ok(128));
        assert_eq!(reader.unread_byte_count(), 1);
    }

    #[test]
    fn derived_the_largest_number_takes_ten_bytes() {
        let encoded = encode_var_int(u64::MAX);
        assert_eq!(encoded.as_bytes().len(), MAX_VAR_INT_SIZE_BYTES);
    }

    #[test]
    fn derived_each_error_says_what_is_wrong_with_the_number() {
        assert_eq!(VarIntError::Truncated.to_string(), "a number ends early");
        assert_eq!(
            VarIntError::AboveLargest { largest: 9 }.to_string(),
            "a number is above 9, the largest of its field"
        );
    }
}
