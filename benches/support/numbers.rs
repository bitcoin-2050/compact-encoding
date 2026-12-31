// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A list of numbers in LEB128, written and read back by this crate and by `varint-rs`.
//! `tests/measured_operations.rs` checks that both write the same bytes and read the same
//! numbers.

use bitcoin2050_compact_encoding::{read_leb128, write_leb128};
use bitcoin2050_primitives::ByteReader;
use varint_rs::{VarintReader, VarintWriter};

/// The numbers of a list: the changes between the measures of a sensor, in the order of a million.
pub(crate) const NUMBER_COUNT: usize = 1_000_000;

/// The seed of the numbers: the same list at each run.
const SEED: u64 = 88_172_645_463_325_252;

/// Numbers under `end`, drawn from [`SEED`] (Marsaglia, "Xorshift RNGs", 2003).
pub(crate) fn numbers_under(end: u64) -> Vec<u64> {
    let mut state = SEED;
    let mut numbers = Vec::with_capacity(NUMBER_COUNT);
    for _ in 0..NUMBER_COUNT {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        numbers.push(state % end);
    }
    numbers
}

pub(crate) fn write_with_ours(numbers: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for number in numbers {
        write_leb128(&mut bytes, *number);
    }
    bytes
}

pub(crate) fn write_with_varint_rs(numbers: &[u64]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for number in numbers {
        bytes.write_u64_varint(*number).unwrap();
    }
    bytes
}

/// The sum of the numbers: what a reader does with them costs as much on both sides.
pub(crate) fn sum_with_ours(bytes: &[u8]) -> u64 {
    let mut reader = ByteReader::new(bytes);
    let mut sum = 0_u64;
    for _ in 0..NUMBER_COUNT {
        sum = sum.wrapping_add(read_leb128(&mut reader).unwrap());
    }
    sum
}

pub(crate) fn sum_with_varint_rs(mut bytes: &[u8]) -> u64 {
    let mut sum = 0_u64;
    for _ in 0..NUMBER_COUNT {
        sum = sum.wrapping_add(bytes.read_u64_varint().unwrap());
    }
    sum
}
