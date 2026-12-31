// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Several byte streams in one, and a cursor that reads one of them.
//!
//! Each kind of field has its own stream (small codes, txids, amounts, signatures): a compressor
//! then sees long runs of similar bytes, not random and structured ones mixed.
//!
//! Layout: one format byte, the LEB128 length of each stream, then the streams back to back. The
//! lengths must add up to exactly the bytes that follow.

use std::fmt;

use bitcoin2050_primitives::ByteReader;

use crate::leb128::{
    Leb128Error, read_leb128, read_padded_leb128, size_of_first_leb128, unzigzag, write_leb128,
};
use crate::signed_leb128::{read_padded_signed_leb128, read_signed_leb128};
use crate::sizes::{bytes_word, one_or_many, size_as_u64};

/// Room made for the length of a stream: three bytes write up to 2 MB, and a longer length only
/// makes the vector grow once.
const USUAL_LENGTH_SIZE_BYTES: usize = 3;

/// Why a container could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerError {
    /// The container is empty: not even its format byte.
    Empty,
    /// The format byte is not the one this decoder reads.
    UnknownFormatVersion {
        /// The format byte found.
        found: u8,
        /// The format byte expected.
        expected: u8,
    },
    /// A stream length could not be read.
    StreamLength {
        /// Position of the stream whose length is unreadable.
        stream_position: usize,
        /// Why.
        error: Leb128Error,
    },
    /// The stream lengths add up to more than the bytes that follow them.
    StreamsExceedContainer {
        /// Sum of the announced lengths (saturated).
        announced_bytes: u64,
        /// Bytes after the lengths.
        available_bytes: usize,
    },
    /// Bytes follow the last stream.
    TrailingBytes {
        /// Bytes after the last stream.
        unread_bytes: usize,
    },
}

impl fmt::Display for ContainerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContainerError::Empty => formatter.write_str("no bytes at all"),
            ContainerError::UnknownFormatVersion { found, expected } => {
                write!(
                    formatter,
                    "it starts with the byte {found}, and this format with {expected}"
                )
            }
            ContainerError::StreamLength {
                stream_position,
                error,
            } => write!(formatter, "length of stream {stream_position}: {error}"),
            ContainerError::StreamsExceedContainer {
                announced_bytes,
                available_bytes,
            } => write!(
                formatter,
                "{announced_bytes} {} announced, and {available_bytes} {}",
                one_or_many(*announced_bytes, "byte is", "bytes are"),
                one_or_many(size_as_u64(*available_bytes), "follows", "follow")
            ),
            ContainerError::TrailingBytes { unread_bytes } => write!(
                formatter,
                "{unread_bytes} {} after the last stream",
                bytes_word(*unread_bytes)
            ),
        }
    }
}

impl std::error::Error for ContainerError {}

/// Joins `streams`: one byte that you choose, the length of each stream, then the streams.
#[must_use]
pub fn write_container(format_version: u8, streams: &[&[u8]]) -> Vec<u8> {
    let mut usual_size_bytes = 1_usize;
    for stream in streams {
        usual_size_bytes = usual_size_bytes
            .saturating_add(USUAL_LENGTH_SIZE_BYTES)
            .saturating_add(stream.len());
    }
    let mut container = Vec::with_capacity(usual_size_bytes);
    container.push(format_version);
    for stream in streams {
        write_leb128(&mut container, size_as_u64(stream.len()));
    }
    for stream in streams {
        container.extend_from_slice(stream);
    }
    container
}

/// Splits what [`write_container`] joined. You say how many streams there are, and the first byte.
///
/// # Errors
///
/// Any [`ContainerError`].
pub fn open_container<const STREAM_COUNT: usize>(
    container: &[u8],
    format_version: u8,
) -> Result<[&[u8]; STREAM_COUNT], ContainerError> {
    let Some((&found_version, after_version)) = container.split_first() else {
        return Err(ContainerError::Empty);
    };
    if found_version != format_version {
        return Err(ContainerError::UnknownFormatVersion {
            found: found_version,
            expected: format_version,
        });
    }
    let mut reader = ByteReader::new(after_version);
    let stream_lengths = read_stream_lengths::<STREAM_COUNT>(&mut reader)?;
    // The reader never consumes more than its input, so this range always exists.
    let after_lengths = after_version
        .get(reader.consumed_bytes()..)
        .unwrap_or_default();
    let exceeds_container = ContainerError::StreamsExceedContainer {
        announced_bytes: sum_saturated(&stream_lengths),
        available_bytes: after_lengths.len(),
    };
    let mut rest = after_lengths;
    let mut streams: [&[u8]; STREAM_COUNT] = [&[]; STREAM_COUNT];
    for (stream, length_bytes) in streams.iter_mut().zip(stream_lengths) {
        let (stream_bytes, after_stream) = rest
            .split_at_checked(length_bytes)
            .ok_or(exceeds_container)?;
        *stream = stream_bytes;
        rest = after_stream;
    }
    if !rest.is_empty() {
        return Err(ContainerError::TrailingBytes {
            unread_bytes: rest.len(),
        });
    }
    Ok(streams)
}

fn read_stream_lengths<const STREAM_COUNT: usize>(
    reader: &mut ByteReader<'_>,
) -> Result<[usize; STREAM_COUNT], ContainerError> {
    let mut stream_lengths = [0_usize; STREAM_COUNT];
    for (stream_position, length) in stream_lengths.iter_mut().enumerate() {
        let announced = read_leb128(reader).map_err(|error| ContainerError::StreamLength {
            stream_position,
            error,
        })?;
        // A length that does not fit in memory cannot fit in the container either.
        *length = usize::try_from(announced).unwrap_or(usize::MAX);
    }
    Ok(stream_lengths)
}

fn sum_saturated(lengths: &[usize]) -> u64 {
    let mut total: u64 = 0;
    for length in lengths {
        total = total.saturating_add(size_as_u64(*length));
    }
    total
}

/// Why a stream could not be read, and which stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamReadError<StreamName> {
    /// The stream ends before the value.
    Truncated {
        /// The stream.
        stream: StreamName,
        /// Bytes the value needs.
        needed_bytes: usize,
        /// Bytes left in the stream.
        available_bytes: usize,
    },
    /// A LEB128 value of the stream is malformed.
    Leb128 {
        /// The stream.
        stream: StreamName,
        /// Why.
        error: Leb128Error,
    },
    /// A count is larger than the bytes left in its stream, where each element takes one at
    /// least: it cannot be honest, and is refused before any loop or allocation.
    CountAboveStreamBytes {
        /// The stream.
        stream: StreamName,
        /// The count read.
        count: u64,
        /// Bytes left in the stream.
        available_bytes: usize,
    },
    /// A value does not fit the field it is read for.
    ValueTooLarge {
        /// The stream.
        stream: StreamName,
        /// The value read.
        value: u64,
        /// The largest value of the field.
        limit: u64,
    },
    /// Bytes remain in the stream once the content is decoded.
    UnconsumedBytes {
        /// The stream.
        stream: StreamName,
        /// Bytes left.
        unread_bytes: usize,
    },
}

impl<StreamName: fmt::Debug> fmt::Display for StreamReadError<StreamName> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamReadError::Truncated {
                stream,
                needed_bytes,
                available_bytes,
            } => write!(
                formatter,
                "stream {stream:?}: {needed_bytes} {} needed, {available_bytes} left",
                bytes_word(*needed_bytes)
            ),
            StreamReadError::Leb128 { stream, error } => {
                write!(formatter, "stream {stream:?}: {error}")
            }
            StreamReadError::CountAboveStreamBytes {
                stream,
                count,
                available_bytes,
            } => write!(
                formatter,
                "stream {stream:?}: a list of {count} {} in {available_bytes} {}",
                one_or_many(*count, "element", "elements"),
                bytes_word(*available_bytes)
            ),
            StreamReadError::ValueTooLarge {
                stream,
                value,
                limit,
            } => write!(formatter, "stream {stream:?}: {value} is above {limit}"),
            StreamReadError::UnconsumedBytes {
                stream,
                unread_bytes,
            } => write!(
                formatter,
                "stream {stream:?}: {unread_bytes} {} too many",
                bytes_word(*unread_bytes)
            ),
        }
    }
}

impl<StreamName: fmt::Debug> std::error::Error for StreamReadError<StreamName> {}

/// Reads one stream from hostile bytes, and names it in every error.
///
/// **A read that fails leaves the cursor where it was.** So a stream can come in pieces: when a value is cut short, keep
/// the bytes of [`StreamCursor::unread_byte_count`], add the next piece, and read again.
#[derive(Debug, Clone)]
pub struct StreamCursor<'container, StreamName: Copy> {
    stream: StreamName,
    reader: ByteReader<'container>,
}

impl<'container, StreamName: Copy> StreamCursor<'container, StreamName> {
    /// Reads `bytes`, called `stream` in the errors: an `enum` of yours, or a `&str`.
    #[must_use]
    pub fn new(stream: StreamName, bytes: &'container [u8]) -> Self {
        StreamCursor {
            stream,
            reader: ByteReader::new(bytes),
        }
    }

    /// Bytes not read yet.
    #[must_use]
    pub fn unread_byte_count(&self) -> usize {
        self.reader.unread_byte_count()
    }

    /// The next `size_bytes` bytes, borrowed from the stream.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Truncated`].
    pub fn read_bytes(
        &mut self,
        size_bytes: usize,
    ) -> Result<&'container [u8], StreamReadError<StreamName>> {
        let available_bytes = self.reader.unread_byte_count();
        self.reader
            .read_bytes(size_bytes)
            .map_err(|_| StreamReadError::Truncated {
                stream: self.stream,
                needed_bytes: size_bytes,
                available_bytes,
            })
    }

    /// The next `SIZE_BYTES` bytes, copied: faster than [`StreamCursor::read_bytes`] for the few
    /// bytes of a size you know, a hash or a key.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Truncated`].
    #[inline]
    pub fn read_array<const SIZE_BYTES: usize>(
        &mut self,
    ) -> Result<[u8; SIZE_BYTES], StreamReadError<StreamName>> {
        let available_bytes = self.reader.unread_byte_count();
        self.reader
            .read_array::<SIZE_BYTES>()
            .map_err(|_| StreamReadError::Truncated {
                stream: self.stream,
                needed_bytes: SIZE_BYTES,
                available_bytes,
            })
    }

    /// The next byte.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Truncated`].
    pub fn read_byte(&mut self) -> Result<u8, StreamReadError<StreamName>> {
        let available_bytes = self.reader.unread_byte_count();
        self.reader
            .read_u8()
            .map_err(|_| StreamReadError::Truncated {
                stream: self.stream,
                needed_bytes: 1,
                available_bytes,
            })
    }

    /// The value that `read` gives; when it fails, the cursor stays where it was.
    fn read_or_stay<Value>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<Value, StreamReadError<StreamName>>,
    ) -> Result<Value, StreamReadError<StreamName>> {
        let start = self.reader.clone();
        let value = read(self);
        if value.is_err() {
            self.reader = start;
        }
        value
    }

    /// The next number, which was given to [`zigzag`](crate::zigzag): it may be negative.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`].
    #[inline]
    pub fn read_zigzag(&mut self) -> Result<i64, StreamReadError<StreamName>> {
        self.read_leb128().map(unzigzag)
    }

    /// The next number.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`].
    #[inline]
    pub fn read_leb128(&mut self) -> Result<u64, StreamReadError<StreamName>> {
        read_leb128(&mut self.reader).map_err(|error| StreamReadError::Leb128 {
            stream: self.stream,
            error,
        })
    }

    /// The next number of a stream that another program wrote, maybe longer than it needs, see
    /// [`read_padded_leb128`](crate::read_padded_leb128).
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`].
    pub fn read_padded_leb128(&mut self) -> Result<u64, StreamReadError<StreamName>> {
        read_padded_leb128(&mut self.reader).map_err(|error| StreamReadError::Leb128 {
            stream: self.stream,
            error,
        })
    }

    /// The next number, which [`write_signed_leb128`](crate::write_signed_leb128) or a tool of WebAssembly or DWARF wrote: it may be
    /// negative.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`].
    pub fn read_signed_leb128(&mut self) -> Result<i64, StreamReadError<StreamName>> {
        read_signed_leb128(&mut self.reader).map_err(|error| StreamReadError::Leb128 {
            stream: self.stream,
            error,
        })
    }

    /// The same, maybe longer than it needs, see
    /// [`read_padded_signed_leb128`](crate::read_padded_signed_leb128).
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`].
    pub fn read_padded_signed_leb128(&mut self) -> Result<i64, StreamReadError<StreamName>> {
        read_padded_signed_leb128(&mut self.reader).map_err(|error| StreamReadError::Leb128 {
            stream: self.stream,
            error,
        })
    }

    /// Passes over the next `count` numbers without reading them, to come faster to the one after.
    /// That they are there is checked, not that each is well formed.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`] when the stream ends before the last of them: the cursor stays
    /// where it was.
    pub fn skip_leb128(&mut self, count: usize) -> Result<(), StreamReadError<StreamName>> {
        // Read by another cursor: this one stays where it is.
        let unread_bytes = self
            .reader
            .clone()
            .read_bytes(self.reader.unread_byte_count())
            .unwrap_or_default();
        let Some(size_bytes) = size_of_first_leb128(unread_bytes, count) else {
            return Err(StreamReadError::Leb128 {
                stream: self.stream,
                error: Leb128Error::Truncated,
            });
        };
        self.read_bytes(size_bytes)?;
        Ok(())
    }

    /// The next number, which must fit in 32 bits: an index, a sequence, a lock time.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`] or [`StreamReadError::ValueTooLarge`].
    pub fn read_leb128_u32(&mut self) -> Result<u32, StreamReadError<StreamName>> {
        self.read_or_stay(|cursor| {
            let value = cursor.read_leb128()?;
            u32::try_from(value).map_err(|_| StreamReadError::ValueTooLarge {
                stream: cursor.stream,
                value,
                limit: u64::from(u32::MAX),
            })
        })
    }

    /// The next number, a length or a position in memory.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`] or [`StreamReadError::ValueTooLarge`].
    pub fn read_leb128_usize(&mut self) -> Result<usize, StreamReadError<StreamName>> {
        self.read_or_stay(|cursor| {
            let value = cursor.read_leb128()?;
            usize::try_from(value).map_err(|_| StreamReadError::ValueTooLarge {
                stream: cursor.stream,
                value,
                limit: size_as_u64(usize::MAX),
            })
        })
    }

    /// The next number, a count of elements that each take at least one byte of this stream:
    /// refused when it is above the bytes left, so that you can loop on it.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::Leb128`] or [`StreamReadError::CountAboveStreamBytes`].
    pub fn read_count(&mut self) -> Result<usize, StreamReadError<StreamName>> {
        self.read_or_stay(|cursor| {
            let count = cursor.read_leb128()?;
            let available_bytes = cursor.reader.unread_byte_count();
            match usize::try_from(count) {
                Ok(element_count) if element_count <= available_bytes => Ok(element_count),
                _ => Err(StreamReadError::CountAboveStreamBytes {
                    stream: cursor.stream,
                    count,
                    available_bytes,
                }),
            }
        })
    }

    /// Checks that everything was read.
    ///
    /// # Errors
    ///
    /// [`StreamReadError::UnconsumedBytes`].
    pub fn expect_end(&self) -> Result<(), StreamReadError<StreamName>> {
        let unread_bytes = self.reader.unread_byte_count();
        if unread_bytes != 0 {
            return Err(StreamReadError::UnconsumedBytes {
                stream: self.stream,
                unread_bytes,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERSION: u8 = 7;

    /// Numbers of one to ten bytes, passed over from each place to each other: the cursor stops where
    /// the numbers written before it end.
    #[test]
    fn derived_numbers_passed_over_end_where_they_were_written() {
        let mut stream = Vec::new();
        let mut ends = vec![0];
        for shift_bits in 0..u64::BITS {
            for number in [1_u64 << shift_bits, 5, u64::MAX >> shift_bits] {
                write_leb128(&mut stream, number);
                ends.push(stream.len());
            }
        }
        for first in 0..ends.len() {
            for (count, end) in ends[first..].iter().enumerate() {
                let mut cursor = StreamCursor::new("numbers", &stream);
                assert_eq!(cursor.skip_leb128(first), Ok(()));
                assert_eq!(cursor.skip_leb128(count), Ok(()));
                assert_eq!(stream.len() - cursor.unread_byte_count(), *end);
            }
        }
    }

    #[test]
    fn breaking_more_numbers_than_there_are_is_refused_and_the_cursor_stays() {
        let truncated = Err(StreamReadError::Leb128 {
            stream: "numbers",
            error: Leb128Error::Truncated,
        });
        for stream in [&[][..], &[1, 2, 3], &[0x80; 20], &[1, 0x80, 0x80]] {
            let mut cursor = StreamCursor::new("numbers", stream);
            assert_eq!(cursor.skip_leb128(4), truncated);
            assert_eq!(cursor.skip_leb128(usize::MAX), truncated);
            assert_eq!(cursor.unread_byte_count(), stream.len());
            assert_eq!(cursor.skip_leb128(0), Ok(()));
            assert_eq!(cursor.unread_byte_count(), stream.len());
        }
    }

    /// 3, then 7 on five bytes, as a compiler of WebAssembly leaves it, then a number cut short.
    #[test]
    fn passing_a_number_longer_than_it_needs_is_read_when_asked_so() {
        let overlong = StreamReadError::Leb128 {
            stream: "sizes",
            error: Leb128Error::Overlong,
        };
        let truncated = StreamReadError::Leb128 {
            stream: "sizes",
            error: Leb128Error::Truncated,
        };
        let mut cursor = StreamCursor::new("sizes", &[3, 0x87, 0x80, 0x80, 0x80, 0, 0x80]);
        assert_eq!(cursor.read_padded_leb128(), Ok(3));
        assert_eq!(cursor.read_leb128(), Err(overlong));
        assert_eq!(cursor.read_padded_leb128(), Ok(7));
        assert_eq!(cursor.read_padded_leb128(), Err(truncated));
        assert_eq!(cursor.read_padded_signed_leb128(), Err(truncated));
        assert_eq!(cursor.read_signed_leb128(), Err(truncated));
    }

    /// Every way to read, on bytes that it refuses.
    #[test]
    fn neutral_a_read_that_fails_leaves_the_cursor_where_it_was() {
        type Read = fn(&mut StreamCursor<'_, &'static str>) -> bool;
        let refused: [(&[u8], Read); 12] = [
            (&[], |cursor| cursor.read_byte().is_err()),
            (&[1, 2], |cursor| cursor.read_bytes(3).is_err()),
            (&[1, 2], |cursor| cursor.read_array::<3>().is_err()),
            (&[0x80, 0x80], |cursor| cursor.read_leb128().is_err()),
            (&[0x80, 0x80], |cursor| cursor.read_zigzag().is_err()),
            (&[0x80, 0x80], |cursor| cursor.read_padded_leb128().is_err()),
            (&[0x80, 0x80], |cursor| cursor.read_signed_leb128().is_err()),
            (&[0x80, 0x80], |cursor| {
                cursor.read_padded_signed_leb128().is_err()
            }),
            (&[0x80; 4], |cursor| cursor.skip_leb128(1).is_err()),
            (&[0xff, 0xff, 0xff, 0xff, 0x7f], |cursor| {
                cursor.read_leb128_u32().is_err()
            }),
            (&[0x80, 0x80], |cursor| cursor.read_leb128_usize().is_err()),
            (&[3, 1, 1], |cursor| cursor.read_count().is_err()),
        ];
        for (position, (bytes, is_refused)) in refused.into_iter().enumerate() {
            let mut cursor = StreamCursor::new("numbers", bytes);
            assert!(is_refused(&mut cursor), "read {position}");
            assert_eq!(cursor.unread_byte_count(), bytes.len(), "read {position}");
        }
    }

    /// A stream that comes one byte at a time gives the same numbers, whatever number a piece cuts.
    #[test]
    fn derived_numbers_that_come_in_pieces_are_the_same() {
        let numbers = [-300, 5, i64::MIN, 0, 1 << 40, -1];
        let mut stream = Vec::new();
        for number in numbers {
            write_leb128(&mut stream, crate::zigzag(number));
        }
        let (mut waiting, mut read) = (Vec::new(), Vec::new());
        for byte in stream {
            waiting.push(byte);
            let mut cursor = StreamCursor::new("numbers", &waiting);
            while let Ok(number) = cursor.read_zigzag() {
                read.push(number);
            }
            let read_size_bytes = waiting.len() - cursor.unread_byte_count();
            waiting.drain(..read_size_bytes);
        }
        assert_eq!(read, numbers);
        assert_eq!(waiting, []);
    }

    #[test]
    fn passing_container_opens_into_its_streams() {
        let container = write_container(VERSION, &[b"abc", b"", b"de"]);
        let streams = open_container::<3>(&container, VERSION).unwrap();
        assert_eq!(streams, [&b"abc"[..], &b""[..], &b"de"[..]]);
    }

    #[test]
    fn breaking_wrong_version_is_refused_with_both_values() {
        let container = write_container(VERSION, &[b"abc"]);
        assert_eq!(
            open_container::<1>(&container, VERSION + 1),
            Err(ContainerError::UnknownFormatVersion {
                found: VERSION,
                expected: VERSION + 1
            })
        );
        assert_eq!(
            open_container::<1>(&[], VERSION),
            Err(ContainerError::Empty)
        );
    }

    #[test]
    fn breaking_truncated_or_padded_container_is_refused() {
        let container = write_container(VERSION, &[b"abc", b"de"]);
        let truncated = container.get(..container.len() - 1).unwrap();
        assert_eq!(
            open_container::<2>(truncated, VERSION),
            Err(ContainerError::StreamsExceedContainer {
                announced_bytes: 5,
                available_bytes: 4
            })
        );
        let mut padded = container.clone();
        padded.push(0);
        assert_eq!(
            open_container::<2>(&padded, VERSION),
            Err(ContainerError::TrailingBytes { unread_bytes: 1 })
        );
    }

    #[test]
    fn breaking_count_larger_than_the_stream_is_refused_before_any_loop() {
        let mut stream_bytes = Vec::new();
        write_leb128(&mut stream_bytes, 1 << 40);
        let mut cursor = StreamCursor::new("structure", &stream_bytes);
        assert_eq!(
            cursor.read_count(),
            Err(StreamReadError::CountAboveStreamBytes {
                stream: "structure",
                count: 1 << 40,
                available_bytes: 0
            })
        );
    }

    #[test]
    fn breaking_a_number_above_thirty_two_bits_is_refused_with_its_limit() {
        let mut stream_bytes = Vec::new();
        write_leb128(&mut stream_bytes, 1 << 32);
        let mut cursor = StreamCursor::new("sequences", &stream_bytes);
        assert_eq!(
            cursor.read_leb128_u32(),
            Err(StreamReadError::ValueTooLarge {
                stream: "sequences",
                value: 1 << 32,
                limit: u64::from(u32::MAX),
            })
        );
    }

    #[test]
    fn inverse_written_values_read_back() {
        let mut stream_bytes = Vec::new();
        write_leb128(&mut stream_bytes, u64::from(u32::MAX));
        stream_bytes.extend_from_slice(b"xy");
        let mut cursor = StreamCursor::new("structure", &stream_bytes);
        assert_eq!(cursor.read_leb128_u32(), Ok(u32::MAX));
        let truncated = StreamReadError::Truncated {
            stream: "structure",
            needed_bytes: 3,
            available_bytes: 2,
        };
        assert_eq!(cursor.read_array::<3>(), Err(truncated));
        assert_eq!(cursor.read_array(), Ok(*b"x"));
        assert_eq!(cursor.read_bytes(1), Ok(&b"y"[..]));
        assert_eq!(cursor.expect_end(), Ok(()));
    }

    #[test]
    fn neutral_empty_streams_cost_one_length_byte_each() {
        let container = write_container(VERSION, &[b"", b"", b""]);
        assert_eq!(container, vec![VERSION, 0, 0, 0]);
    }

    #[test]
    fn derived_unread_bytes_are_reported_by_stream() {
        let cursor = StreamCursor::new("amounts", b"zz");
        assert_eq!(
            cursor.expect_end(),
            Err(StreamReadError::UnconsumedBytes {
                stream: "amounts",
                unread_bytes: 2
            })
        );
    }

    /// A list as long as the bytes left is the longest that can be true.
    #[test]
    fn passing_a_count_and_a_length_are_read_as_written() {
        let stream_bytes = [3, 200, 1, 9, 9, 9];
        let mut cursor = StreamCursor::new("structure", &stream_bytes);
        assert_eq!(cursor.read_count(), Ok(3));
        assert_eq!(cursor.read_leb128_usize(), Ok(200));

        let mut full = StreamCursor::new("structure", &[3, 9, 9, 9]);
        assert_eq!(full.read_count(), Ok(3));
        let mut one_short = StreamCursor::new("structure", &[3, 9, 9]);
        assert!(matches!(
            one_short.read_count(),
            Err(StreamReadError::CountAboveStreamBytes { count: 3, .. })
        ));
    }

    #[test]
    fn derived_each_refusal_of_a_container_says_what_is_wrong() {
        let refusals = [
            (ContainerError::Empty, "no bytes at all"),
            (
                ContainerError::UnknownFormatVersion {
                    found: 2,
                    expected: 1,
                },
                "it starts with the byte 2, and this format with 1",
            ),
            (
                ContainerError::StreamLength {
                    stream_position: 4,
                    error: Leb128Error::Truncated,
                },
                "length of stream 4: a number ends early",
            ),
            (
                ContainerError::StreamsExceedContainer {
                    announced_bytes: 5,
                    available_bytes: 4,
                },
                "5 bytes are announced, and 4 follow",
            ),
            (
                ContainerError::TrailingBytes { unread_bytes: 1 },
                "1 byte after the last stream",
            ),
        ];
        for (refusal, text) in refusals {
            assert_eq!(refusal.to_string(), text);
        }
    }

    #[test]
    fn derived_one_byte_and_one_element_are_said_in_the_singular() {
        let one_announced = ContainerError::StreamsExceedContainer {
            announced_bytes: 1,
            available_bytes: 0,
        };
        let one_follows = ContainerError::StreamsExceedContainer {
            announced_bytes: 2,
            available_bytes: 1,
        };
        assert_eq!(
            [one_announced, one_follows].map(|error| error.to_string()),
            [
                "1 byte is announced, and 0 follow",
                "2 bytes are announced, and 1 follows"
            ]
        );
        let stream = "codes";
        let of_a_stream = [
            StreamReadError::Truncated {
                stream,
                needed_bytes: 1,
                available_bytes: 0,
            },
            StreamReadError::CountAboveStreamBytes {
                stream,
                count: 1,
                available_bytes: 0,
            },
            StreamReadError::CountAboveStreamBytes {
                stream,
                count: 2,
                available_bytes: 1,
            },
            StreamReadError::UnconsumedBytes {
                stream,
                unread_bytes: 1,
            },
        ];
        assert_eq!(
            of_a_stream.map(|error| error.to_string()),
            [
                "stream \"codes\": 1 byte needed, 0 left",
                "stream \"codes\": a list of 1 element in 0 bytes",
                "stream \"codes\": a list of 2 elements in 1 byte",
                "stream \"codes\": 1 byte too many",
            ]
        );
    }
}
