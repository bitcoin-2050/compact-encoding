// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Numbers read straight from a file or a connection.

use std::io::{self, BufReader, ErrorKind, Read};

use bitcoin2050_compact_encoding::{
    ByteReader, Leb128Error, read_leb128, read_leb128_from, write_leb128,
};
use proptest::collection::vec;
use proptest::prelude::{any, proptest};

const NUMBERS: [u64; 6] = [0, 127, 128, 300, 1 << 40, u64::MAX];

fn bytes_of(numbers: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for number in numbers {
        write_leb128(&mut bytes, *number);
    }
    bytes
}

/// Gives one byte at a time, and says before each that it was interrupted.
struct Interrupted<'bytes> {
    left: &'bytes [u8],
    is_interrupted: bool,
}

impl Read for Interrupted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.is_interrupted = !self.is_interrupted;
        if self.is_interrupted {
            return Err(ErrorKind::Interrupted.into());
        }
        let count = buffer.len().min(1);
        self.left.read(&mut buffer[..count])
    }
}

#[test]
fn passing_the_numbers_of_a_file_come_one_after_the_other() {
    let bytes = bytes_of(&NUMBERS);
    let mut file = BufReader::new(bytes.as_slice());
    for expected in NUMBERS {
        assert_eq!(read_leb128_from(&mut file).unwrap(), Some(expected));
    }
    assert_eq!(read_leb128_from(&mut file).unwrap(), None);
    assert_eq!(read_leb128_from(&mut file).unwrap(), None);
}

/// The error of the numbers is inside that of the reading, for a program that asks.
#[test]
fn breaking_a_number_cut_too_long_or_too_large_is_refused_with_its_reason() {
    let too_large = [0xff; 11];
    let cases: [(&[u8], ErrorKind, Leb128Error); 4] = [
        (&[0x80], ErrorKind::UnexpectedEof, Leb128Error::Truncated),
        (&[0x80, 0x00], ErrorKind::InvalidData, Leb128Error::Overlong),
        (&too_large, ErrorKind::InvalidData, Leb128Error::Overflow),
        (&[0x80; 10], ErrorKind::InvalidData, Leb128Error::Overflow),
    ];
    for (mut bytes, kind, reason) in cases {
        let refusal = read_leb128_from(&mut bytes).unwrap_err();
        assert_eq!(refusal.kind(), kind, "{reason}");
        let inside = refusal.get_ref().unwrap().downcast_ref::<Leb128Error>();
        assert_eq!(inside, Some(&reason));
    }
}

/// An error of the file itself is given as it is.
#[test]
fn breaking_a_file_that_fails_gives_its_own_error() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(ErrorKind::PermissionDenied.into())
        }
    }
    let error = read_leb128_from(&mut Failing).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn neutral_what_follows_a_number_stays_unread() {
    let mut file: &[u8] = &[0xac, 0x02, b'e', b'n', b'd'];
    assert_eq!(read_leb128_from(&mut file).unwrap(), Some(300));
    assert_eq!(file, b"end");
}

/// A read that a signal stops is started again, and loses nothing.
#[test]
fn inverse_numbers_written_are_read_through_interruptions() {
    let bytes = bytes_of(&NUMBERS);
    let mut source = Interrupted {
        left: &bytes,
        is_interrupted: false,
    };
    let mut read = Vec::new();
    while let Some(number) = read_leb128_from(&mut source).unwrap() {
        read.push(number);
    }
    assert_eq!(read, NUMBERS);
}

proptest! {
    /// Whatever the bytes, a file and the memory give the same number, or the same refusal.
    #[test]
    fn derived_a_file_and_the_memory_give_the_same_answer(bytes in vec(any::<u8>(), 1..14)) {
        let from_memory = read_leb128(&mut ByteReader::new(&bytes));
        match read_leb128_from(&mut bytes.as_slice()) {
            Ok(number) => assert_eq!(number, from_memory.ok()),
            Err(refusal) => {
                let reason = refusal.get_ref().unwrap().downcast_ref::<Leb128Error>();
                assert_eq!(reason, from_memory.as_ref().err());
            }
        }
    }
}
