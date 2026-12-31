// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Unsigned LEB128: a number on as few bytes as it needs.
//!
//! Seven bits per byte, least significant group first, the high bit set on every byte but the
//! last. Bitcoin's own `CompactSize` takes three bytes from 253 on, and five from 65,536 on; this
//! one two up to 16,383, and three up to 2,097,151. Only the shortest form is accepted, so that
//! a number is written in one way only; [`read_padded_leb128`] is for files where it is not.
//!
//! A negative number has all its high bits set, and would take ten bytes: [`zigzag`] makes it small first, or
//! [`write_signed_leb128`](crate::write_signed_leb128) writes it as WebAssembly and DWARF do.

use std::fmt;
use std::io::{self, ErrorKind, Read};

use bitcoin2050_primitives::ByteReader;

/// Bits of value carried by each byte.
pub(crate) const VALUE_BITS_PER_BYTE: u32 = 7;
/// The bits of value in one byte.
pub(crate) const VALUE_MASK: u8 = 0x7f;
/// Set on every byte that is followed by another.
pub(crate) const CONTINUATION_BIT: u8 = 0x80;
/// The first number that takes more than two bytes.
const TWO_GROUPS_LIMIT: u64 = 1 << (2 * VALUE_BITS_PER_BYTE);
/// The first number that takes more than three bytes.
const THREE_GROUPS_LIMIT: u64 = 1 << (3 * VALUE_BITS_PER_BYTE);
/// The first number that takes more than the four bytes of a word.
const FOUR_GROUPS_LIMIT: u32 = 1 << (4 * VALUE_BITS_PER_BYTE);
/// The first number that takes more than the eight bytes of a double word.
const EIGHT_GROUPS_LIMIT: u64 = 1 << (8 * VALUE_BITS_PER_BYTE);
/// The bits of value of the first byte of a word.
const GROUP_MASK: u32 = 0x7f;
/// The continuation bit of each byte of a double word.
const EVERY_CONTINUATION_BIT: u64 = u64::from_le_bytes([CONTINUATION_BIT; size_of::<u64>()]);
/// Groups brought together in a double word: one in each byte, two in each half of a half, four in each half.
const LOW_BYTE_OF_PAIRS: u64 = 0x007f_007f_007f_007f;
const LOW_PAIR_OF_FOURS: u64 = 0x0000_3fff_0000_3fff;
const LOW_FOUR: u64 = 0x0000_0000_0fff_ffff;
/// The most bytes a number takes: ten groups of seven bits for 64.
pub const MAX_LEB128_SIZE_BYTES: usize = 10;

/// Why a LEB128 value could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leb128Error {
    /// The input ends inside the value.
    Truncated,
    /// The value uses more bytes than its shortest form.
    Overlong,
    /// The value does not fit in 64 bits.
    Overflow,
}

impl fmt::Display for Leb128Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Leb128Error::Truncated => "a number ends early",
            Leb128Error::Overlong => "a number is longer than its shortest form",
            Leb128Error::Overflow => "a number does not fit in 64 bits",
        };
        formatter.write_str(reason)
    }
}

impl std::error::Error for Leb128Error {}

/// Appends `value` in its shortest form.
// The bytes are made first, in one word, and written in one place. Made one by one in memory, they would be read back
// together, and an x86-64 processor waits a dozen cycles for that. When a function that stays apart is given the output, the
// compiler reads its length again for each number of a list, and the small ones take up to twice the time.
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes a third more time"
)]
#[inline(always)]
pub fn write_leb128(output: &mut Vec<u8>, value: u64) {
    if value <= u64::from(GROUP_MASK) {
        output.push(value.to_le_bytes()[0]);
        return;
    }
    if value < THREE_GROUPS_LIMIT {
        write_two_or_three_groups(output, value);
        return;
    }
    if value >= EIGHT_GROUPS_LIMIT {
        let (first_groups, last_groups, empty_byte_count) = largest_number(value);
        output.extend_from_slice(&first_groups.to_le_bytes());
        output.extend_from_slice(&last_groups.to_le_bytes());
        output.truncate(output.len() - empty_byte_count);
        return;
    }
    let (word, empty_byte_count) = number_in_one_word(value);
    output.extend_from_slice(&word.to_le_bytes());
    output.truncate(output.len() - empty_byte_count);
}

/// A number of two groups, or of three. A list of steps has these beside those of one: written apart, they take half the time
/// that the word takes.
#[inline]
fn write_two_or_three_groups(output: &mut Vec<u8>, value: u64) {
    let [first_group, ..] = value.to_le_bytes();
    let [second_group, ..] = (value >> VALUE_BITS_PER_BYTE).to_le_bytes();
    let first_byte = first_group | CONTINUATION_BIT;
    if value < TWO_GROUPS_LIMIT {
        output.extend_from_slice(&[first_byte, second_group]);
        return;
    }
    let [third_group, ..] = (value >> (2 * VALUE_BITS_PER_BYTE)).to_le_bytes();
    output.extend_from_slice(&[first_byte, second_group | CONTINUATION_BIT, third_group]);
}

/// A number of eight groups or fewer, and how many of the bytes after it are empty.
#[inline]
fn number_in_one_word(value: u64) -> (u64, usize) {
    let groups = match u32::try_from(value) {
        Ok(value) if value < FOUR_GROUPS_LIMIT => u64::from(in_four_groups(value)),
        _ => in_groups(value),
    };
    let empty_byte_count = (groups | 1).leading_zeros() / u8::BITS;
    // The last byte of a number is the one that none follows.
    let followed_bytes = (EVERY_CONTINUATION_BIT >> u8::BITS) >> (empty_byte_count * u8::BITS);
    (groups | followed_bytes, empty_byte_count as usize)
}

/// A number of nine or ten groups: the first eight, the two others, and how many bytes are empty after it.
#[inline]
fn largest_number(value: u64) -> (u64, u16, usize) {
    let first_groups = in_groups(value) | EVERY_CONTINUATION_BIT;
    // The ninth group, under the highest bit of the number: that bit says that a tenth byte follows, and is what it holds.
    let [.., ninth] = value.to_le_bytes();
    let tenth = ninth >> VALUE_BITS_PER_BYTE;
    let last_groups = u16::from_le_bytes([ninth, tenth]);
    (first_groups, last_groups, usize::from(tenth == 0))
}

/// The four groups of a number that has no more, one in each byte. Each is put in its place without a loop.
#[inline]
fn in_four_groups(value: u32) -> u32 {
    let first_group = value & GROUP_MASK;
    let second_group = (value << 1) & (GROUP_MASK << 8);
    let third_group = (value << 2) & (GROUP_MASK << 16);
    let fourth_group = (value << 3) & (GROUP_MASK << 24);
    first_group | second_group | third_group | fourth_group
}

/// The first eight groups of `value`, one in each byte. They are parted in two, then each half in two, and so on.
#[inline]
fn in_groups(value: u64) -> u64 {
    let fours = (value & LOW_FOUR) | ((value << 4) & (LOW_FOUR << 32));
    let pairs = (fours & LOW_PAIR_OF_FOURS) | ((fours << 2) & (LOW_PAIR_OF_FOURS << 16));
    (pairs & LOW_BYTE_OF_PAIRS) | ((pairs << 1) & (LOW_BYTE_OF_PAIRS << 8))
}

/// Bytes [`write_leb128`] takes for `value`.
#[must_use]
pub fn leb128_size_bytes(value: u64) -> usize {
    let significant_bits = u64::BITS - value.leading_zeros();
    let groups = significant_bits.div_ceil(VALUE_BITS_PER_BYTE).max(1);
    usize::try_from(groups).unwrap_or(usize::MAX)
}

/// `value` as a number without a sign, small when it is near zero on either side: 0, -1, 1, -2, 2 become 0, 1, 2, 3, 4.
/// Write that with [`write_leb128`], and give what you read to [`unzigzag`].
///
/// This is what Protocol Buffers does for its `sint64`. WebAssembly and DWARF have another writing, that of
/// [`write_signed_leb128`](crate::write_signed_leb128).
#[must_use]
pub const fn zigzag(value: i64) -> u64 {
    let sign_in_every_bit = value >> (i64::BITS - 1);
    ((value << 1) ^ sign_in_every_bit).cast_unsigned()
}

/// The number that [`zigzag`] was given.
#[must_use]
pub const fn unzigzag(folded: u64) -> i64 {
    let magnitude = (folded >> 1).cast_signed();
    let sign_in_every_bit = -(folded & 1).cast_signed();
    magnitude ^ sign_in_every_bit
}

/// Reads one number written by [`write_leb128`]. What follows it stays unread, and after an error `reader` is where it
/// was: when the bytes come in pieces, a [`Leb128Error::Truncated`] says to wait for the next one, and to read again.
///
/// A number longer than its shortest form is refused, though some compilers write their sizes so: see
/// [`read_padded_leb128`].
///
/// # Errors
///
/// [`Leb128Error::Truncated`], [`Leb128Error::Overlong`] or [`Leb128Error::Overflow`].
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes up to four times the time"
)]
#[inline(always)]
pub fn read_leb128(reader: &mut ByteReader<'_>) -> Result<u64, Leb128Error> {
    let number = first_number_of(reader.unread_bytes())?;
    if number.last_byte == 0 && number.size_bytes > 1 {
        return Err(Leb128Error::Overlong);
    }
    take(reader, &number)
}

/// [`read_leb128`], for numbers that another program may have written longer than they need: WebAssembly allows it, and
/// its compilers do it. Ten bytes at most. What you read so and write again may not give the same bytes back.
///
/// # Errors
///
/// [`Leb128Error::Truncated`] or [`Leb128Error::Overflow`]; `reader` is then where it was.
pub fn read_padded_leb128(reader: &mut ByteReader<'_>) -> Result<u64, Leb128Error> {
    let number = first_number_of(reader.unread_bytes())?;
    take(reader, &number)
}

/// The value of a number that was just seen at the start of `reader`, whose bytes are now read.
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes up to four times the time"
)]
#[inline(always)]
fn take(reader: &mut ByteReader<'_>, number: &Number) -> Result<u64, Leb128Error> {
    match reader.read_bytes(number.size_bytes) {
        Ok(_) => Ok(number.value),
        Err(_) => Err(Leb128Error::Truncated),
    }
}

/// The next number of `source`, a file or a connection, that [`write_leb128`] wrote; `None` when it ends there. What
/// follows the number stays unread: put a [`BufReader`](std::io::BufReader) around a file, for it is read byte by byte.
///
/// A connection that gives up after a time loses the bytes that it gave of a number: read it by pieces, with
/// [`read_leb128`].
///
/// # Errors
///
/// That of `source`; [`ErrorKind::UnexpectedEof`] when it ends inside the number; [`ErrorKind::InvalidData`], with the
/// [`Leb128Error`] inside, when this is no number.
pub fn read_leb128_from(source: &mut impl Read) -> io::Result<Option<u64>> {
    let mut number = [0; MAX_LEB128_SIZE_BYTES];
    let mut received_bytes = 0;
    for place in &mut number {
        let Some(byte) = next_byte(source)? else {
            if received_bytes == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                Leb128Error::Truncated,
            ));
        };
        *place = byte;
        received_bytes += 1;
        let is_last_byte = byte & CONTINUATION_BIT == 0;
        if is_last_byte {
            break;
        }
    }
    let received = number.get(..received_bytes).unwrap_or_default();
    read_leb128(&mut ByteReader::new(received))
        .map(Some)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

/// The next byte of `source`; `None` at its end.
fn next_byte(source: &mut impl Read) -> io::Result<Option<u8>> {
    let mut byte = [0];
    loop {
        match source.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(byte[0])),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// A number at the start of some bytes, and the last of its bytes: zero when it is longer than its shortest form.
struct Number {
    value: u64,
    last_byte: u8,
    size_bytes: usize,
}

/// The bytes that the first `count` numbers of `bytes` take, well formed or not; `None` when there are
/// fewer. The last byte of a number is the one without its continuation bit: they are counted eight
/// bytes at a time.
pub(crate) fn size_of_first_leb128(bytes: &[u8], count: usize) -> Option<usize> {
    const WORD_SIZE_BYTES: usize = size_of::<u64>();
    let mut numbers_left = count;
    let mut size_bytes = 0;
    let (words, _) = bytes.as_chunks::<WORD_SIZE_BYTES>();
    for word in words {
        let last_bytes = !u64::from_le_bytes(*word) & EVERY_CONTINUATION_BIT;
        let numbers_in_word = usize::try_from(last_bytes.count_ones()).ok()?;
        if numbers_in_word >= numbers_left {
            break;
        }
        numbers_left -= numbers_in_word;
        size_bytes += WORD_SIZE_BYTES;
    }
    for byte in bytes.get(size_bytes..)? {
        if numbers_left == 0 {
            break;
        }
        size_bytes += 1;
        let is_last_byte = byte & CONTINUATION_BIT == 0;
        if is_last_byte {
            numbers_left -= 1;
        }
    }
    (numbers_left == 0).then_some(size_bytes)
}

/// The number that `bytes` start with. Most are of one to three bytes, and each of these sizes is read where it is needed, without a loop.
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes up to four times the time"
)]
#[inline(always)]
fn first_number_of(bytes: &[u8]) -> Result<Number, Leb128Error> {
    let number = |value: u32, last_byte: u8, size_bytes: usize| Number {
        value: u64::from(value),
        last_byte,
        size_bytes,
    };
    let group =
        |byte: u8, place: u32| u32::from(byte & VALUE_MASK) << (place * VALUE_BITS_PER_BYTE);
    let is_last = |byte: u8| byte & CONTINUATION_BIT == 0;
    match *bytes {
        [first, ..] if is_last(first) => Ok(number(u32::from(first), first, 1)),
        [first, second, ..] if is_last(second) => {
            Ok(number(group(first, 0) | group(second, 1), second, 2))
        }
        [first, second, third, ..] if is_last(third) => {
            let value = group(first, 0) | group(second, 1) | group(third, 2);
            Ok(number(value, third, 3))
        }
        _ => first_long_number_of(bytes),
    }
}

/// A number of four bytes or more, or one that ends too soon.
///
/// Each size has its own branch, and the place of the next number is then known by the branch taken. Computed from the
/// bytes instead, it would make each number wait for the one before.
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes up to four times the time"
)]
#[inline(always)]
fn first_long_number_of(bytes: &[u8]) -> Result<Number, Leb128Error> {
    let Some((first_word, after_word)) = bytes.split_first_chunk() else {
        return read_byte_by_byte(bytes);
    };
    let word = u64::from_le_bytes(*first_word);
    let ends_at = |place: u32| word & (u64::from(CONTINUATION_BIT) << (place * u8::BITS)) == 0;
    if ends_at(3) {
        return Ok(number_of_size::<4>(word));
    }
    if ends_at(4) {
        return Ok(number_of_size::<5>(word));
    }
    if ends_at(5) {
        return Ok(number_of_size::<6>(word));
    }
    if ends_at(6) {
        return Ok(number_of_size::<7>(word));
    }
    if ends_at(7) {
        return Ok(number_of_size::<8>(word));
    }
    let eight_groups = number_of_size::<8>(word).value;
    match *after_word {
        [ninth, ..] if ninth & CONTINUATION_BIT == 0 => Ok(Number {
            value: eight_groups | u64::from(ninth) << (8 * VALUE_BITS_PER_BYTE),
            last_byte: ninth,
            size_bytes: 9,
        }),
        // Of the seven bits of the tenth group, one is left in 64.
        [ninth, tenth @ (0 | 1), ..] => Ok(Number {
            value: eight_groups
                | u64::from(ninth & VALUE_MASK) << (8 * VALUE_BITS_PER_BYTE)
                | u64::from(tenth) << (9 * VALUE_BITS_PER_BYTE),
            last_byte: tenth,
            size_bytes: 10,
        }),
        [_, _, ..] => Err(Leb128Error::Overflow),
        [] | [_] => Err(Leb128Error::Truncated),
    }
}

/// The number of `SIZE_BYTES` bytes that a word starts with. Its groups are brought together two by two, without a loop.
#[allow(
    clippy::inline_always,
    reason = "a list calls it for each number: apart, it takes up to four times the time"
)]
#[inline(always)]
fn number_of_size<const SIZE_BYTES: u32>(word: u64) -> Number {
    let own_bytes = word & (u64::MAX >> (u64::BITS - SIZE_BYTES * u8::BITS));
    let [last_byte, ..] = (own_bytes >> ((SIZE_BYTES - 1) * u8::BITS)).to_le_bytes();

    let pairs = (own_bytes & LOW_BYTE_OF_PAIRS) | ((own_bytes >> 1) & (LOW_BYTE_OF_PAIRS << 7));
    let fours = (pairs & LOW_PAIR_OF_FOURS) | ((pairs >> 2) & (LOW_PAIR_OF_FOURS << 14));
    let value = (fours & LOW_FOUR) | ((fours >> 4) & (LOW_FOUR << 28));
    Number {
        value,
        last_byte,
        size_bytes: SIZE_BYTES as usize,
    }
}

/// A number near the end of its bytes: fewer than a word, so its groups never go past 64 bits.
fn read_byte_by_byte(bytes: &[u8]) -> Result<Number, Leb128Error> {
    let mut value = 0;
    let mut shift_bits = 0;
    for (index, byte) in bytes.iter().enumerate() {
        value |= u64::from(byte & VALUE_MASK) << shift_bits;
        let is_last_byte = byte & CONTINUATION_BIT == 0;
        if is_last_byte {
            return Ok(Number {
                value,
                last_byte: *byte,
                size_bytes: index + 1,
            });
        }
        shift_bits += VALUE_BITS_PER_BYTE;
    }
    Err(Leb128Error::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(value: u64) -> Vec<u8> {
        let mut output = Vec::new();
        write_leb128(&mut output, value);
        output
    }

    fn decoded(bytes: &[u8]) -> Result<u64, Leb128Error> {
        let mut reader = ByteReader::new(bytes);
        read_leb128(&mut reader)
    }

    /// The format, as it is said: seven bits after seven bits. What every way of writing is held to.
    fn write_byte_by_byte(output: &mut Vec<u8>, value: u64) {
        let mut remaining_value = value;
        loop {
            let low_bits = remaining_value.to_le_bytes()[0] & VALUE_MASK;
            remaining_value >>= VALUE_BITS_PER_BYTE;
            if remaining_value == 0 {
                output.push(low_bits);
                return;
            }
            output.push(low_bits | CONTINUATION_BIT);
        }
    }

    #[test]
    fn passing_known_encodings_match_the_format() {
        assert_eq!(encoded(0), vec![0x00]);
        assert_eq!(encoded(127), vec![0x7f]);
        assert_eq!(encoded(128), vec![0x80, 0x01]);
        assert_eq!(encoded(300), vec![0xac, 0x02]);
    }

    #[test]
    fn inverse_every_boundary_value_round_trips() {
        let mut boundary_values = vec![0, 1, u64::MAX, u64::MAX - 1];
        for shift_bits in (7..64).step_by(7) {
            let power = 1_u64 << shift_bits;
            boundary_values.extend([power - 1, power, power + 1]);
        }
        for value in boundary_values {
            let bytes = encoded(value);
            assert_eq!(decoded(&bytes), Ok(value), "value {value}");
            assert!(bytes.len() <= MAX_LEB128_SIZE_BYTES, "size of {value}");
        }
    }

    /// A number is read in one of several ways, by its size and by how many bytes are left: all give the same answer, and leave what follows
    /// unread.
    #[test]
    fn neutral_what_follows_a_number_changes_nothing_in_how_it_is_read() {
        let mut numbers = vec![0, 1, u64::MAX, u64::MAX - 1, 0x5555_5555_5555_5555];
        for shift_bits in 0..64 {
            let power = 1_u64 << shift_bits;
            numbers.extend([power - 1, power, power + 1]);
        }
        for number in numbers {
            let bytes = encoded(number);
            for following in 0..12 {
                for filling in [0x00, 0x7f, 0x80, 0xff] {
                    let mut input = bytes.clone();
                    input.extend(vec![filling; following]);
                    let mut reader = ByteReader::new(&input);
                    let case = format!("{number:#x}, then {following} of {filling:#x}");
                    assert_eq!(read_leb128(&mut reader), Ok(number), "{case}");
                    assert_eq!(reader.consumed_bytes(), bytes.len(), "{case}");
                }
            }
        }
    }

    /// Every way of being wrong, near the end of the bytes and far from it: the same refusal, and nothing is read.
    #[test]
    fn breaking_a_wrong_number_is_refused_the_same_near_the_end_and_far_from_it() {
        for size_bytes in 1..=10 {
            let mut longer = vec![0x81; size_bytes];
            longer.push(0x00);
            let refusal = if size_bytes < 10 {
                Leb128Error::Overlong
            } else {
                Leb128Error::Overflow
            };
            for following in 0..12 {
                let mut input = longer.clone();
                input.extend(vec![0x01; following]);
                let mut reader = ByteReader::new(&input);
                assert_eq!(
                    read_leb128(&mut reader),
                    Err(refusal),
                    "{size_bytes}, {following}"
                );
                assert_eq!(reader.consumed_bytes(), 0);
            }
            if size_bytes < 10 {
                assert_eq!(
                    decoded(&vec![0x81; size_bytes]),
                    Err(Leb128Error::Truncated)
                );
            }
        }
    }

    /// Both ways of writing meet at four groups: they give the same bytes on each side of every
    /// boundary, and on numbers drawn over the whole range of the first one.
    #[test]
    fn neutral_a_number_written_in_one_word_is_the_one_written_byte_by_byte() {
        const PRIME_STEP: usize = 99_991;
        let mut values: Vec<u64> = (0..u64::from(FOUR_GROUPS_LIMIT))
            .step_by(PRIME_STEP)
            .collect();
        for shift_bits in 0..=30 {
            let power = 1_u64 << shift_bits;
            values.extend([power - 1, power, power + 1]);
        }
        for value in values {
            let mut expected = vec![0xab];
            write_byte_by_byte(&mut expected, value);
            let mut written = vec![0xab];
            write_leb128(&mut written, value);
            assert_eq!(written, expected, "{value}");
        }
    }

    /// The same for the numbers of five groups or more, where three ways of writing meet: on each side of every
    /// power of two, and with their bits drawn.
    #[test]
    fn neutral_a_long_number_is_the_one_written_byte_by_byte() {
        const DRAWN_COUNT: u64 = 100_000;
        let mut values = vec![u64::MAX, 0x5555_5555_5555_5555, 0xaaaa_aaaa_aaaa_aaaa];
        for shift_bits in 28..64 {
            let power = 1_u64 << shift_bits;
            values.extend([power - 1, power, power + 1, power | 1 << 7]);
        }
        let golden_ratio = 0x9e37_79b9_7f4a_7c15_u64;
        values.extend((1..=DRAWN_COUNT).map(|index| {
            let drawn = index.wrapping_mul(golden_ratio);
            drawn >> (index % 36)
        }));
        for value in values {
            let mut expected = vec![0xab];
            write_byte_by_byte(&mut expected, value);
            let mut written = vec![0xab];
            write_leb128(&mut written, value);
            assert_eq!(written, expected, "{value:#x}");
            assert_eq!(leb128_size_bytes(value), written.len() - 1, "{value:#x}");
        }
    }

    #[test]
    fn breaking_truncated_value_is_refused() {
        assert_eq!(decoded(&[]), Err(Leb128Error::Truncated));
        assert_eq!(decoded(&[0x80]), Err(Leb128Error::Truncated));
    }

    /// Five bytes for a small number, as compilers write a size that they come back to: refused, or read on demand.
    #[test]
    fn inverse_a_padded_number_is_read_when_asked_for() {
        let padded = [0x83, 0x80, 0x80, 0x80, 0x00, 0xaa];
        assert_eq!(decoded(&padded), Err(Leb128Error::Overlong));
        let mut reader = ByteReader::new(&padded);
        assert_eq!(read_padded_leb128(&mut reader), Ok(3));
        assert_eq!(reader.unread_byte_count(), 1);
        for value in [0, 1, 127, 128, u64::MAX] {
            let bytes = encoded(value);
            assert_eq!(read_padded_leb128(&mut ByteReader::new(&bytes)), Ok(value));
        }
    }

    #[test]
    fn breaking_a_padded_number_is_still_bounded() {
        for (size_bytes, error) in [(11, Leb128Error::Overflow), (3, Leb128Error::Truncated)] {
            let bytes = vec![CONTINUATION_BIT; size_bytes];
            let mut reader = ByteReader::new(&bytes);
            assert_eq!(read_padded_leb128(&mut reader), Err(error));
            assert_eq!(reader.unread_byte_count(), size_bytes);
        }
    }

    /// Whoever keeps the unread bytes for the next piece loses none.
    #[test]
    fn neutral_a_number_that_cannot_be_read_leaves_the_reader_where_it_was() {
        let refused: [&[u8]; 5] = [&[], &[0x80], &[0xff; 9], &[0x80, 0x00], &[0xff; 12]];
        for bytes in refused {
            let mut reader = ByteReader::new(bytes);
            assert!(read_leb128(&mut reader).is_err(), "{bytes:?}");
            assert_eq!(reader.unread_byte_count(), bytes.len(), "{bytes:?}");
        }
    }

    #[test]
    fn inverse_a_negative_number_comes_back_and_stays_small() {
        let folded: Vec<u64> = [0, -1, 1, -2, 2].map(zigzag).to_vec();
        assert_eq!(folded, [0, 1, 2, 3, 4]);
        assert_eq!(zigzag(i64::MIN), u64::MAX);
        for value in [0, 1, -1, 63, -64, 64, i64::MAX, i64::MIN, i64::MIN + 1] {
            assert_eq!(unzigzag(zigzag(value)), value);
        }
        assert_eq!(encoded(zigzag(-64)).len(), 1);
        assert_eq!(encoded(zigzag(-65)).len(), 2);
    }

    #[test]
    fn breaking_overlong_value_is_refused() {
        assert_eq!(decoded(&[0x80, 0x00]), Err(Leb128Error::Overlong));
        assert_eq!(decoded(&[0xff, 0x80, 0x00]), Err(Leb128Error::Overlong));
    }

    #[test]
    fn breaking_value_above_64_bits_is_refused() {
        let mut eleven_bytes = vec![0xff; MAX_LEB128_SIZE_BYTES];
        eleven_bytes.push(0x01);
        assert_eq!(decoded(&eleven_bytes), Err(Leb128Error::Overflow));
        let mut tenth_byte_too_large = vec![0xff; MAX_LEB128_SIZE_BYTES - 1];
        tenth_byte_too_large.push(0x02);
        assert_eq!(decoded(&tenth_byte_too_large), Err(Leb128Error::Overflow));
    }

    #[test]
    fn neutral_bytes_after_the_value_stay_unread() {
        let mut reader = ByteReader::new(&[0x05, 0xaa]);
        assert_eq!(read_leb128(&mut reader), Ok(5));
        assert_eq!(reader.unread_byte_count(), 1);
    }

    #[test]
    fn derived_ten_bytes_hold_every_u64() {
        assert_eq!(encoded(u64::MAX).len(), MAX_LEB128_SIZE_BYTES);
    }

    /// Four groups of seven bits: past it, a number takes more than the four bytes of a word.
    #[test]
    fn derived_one_word_holds_every_number_of_twenty_eight_bits() {
        assert_eq!(FOUR_GROUPS_LIMIT, 268_435_456);
        assert_eq!(encoded(u64::from(FOUR_GROUPS_LIMIT) - 1).len(), 4);
        assert_eq!(encoded(u64::from(FOUR_GROUPS_LIMIT)).len(), 5);
    }

    #[test]
    fn derived_each_error_says_what_is_wrong_with_the_number() {
        assert_eq!(Leb128Error::Truncated.to_string(), "a number ends early");
        assert_eq!(
            Leb128Error::Overlong.to_string(),
            "a number is longer than its shortest form"
        );
        assert_eq!(
            Leb128Error::Overflow.to_string(),
            "a number does not fit in 64 bits"
        );
    }
}
