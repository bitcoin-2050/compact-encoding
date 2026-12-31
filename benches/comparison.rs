// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The outputs of a real block, by this crate and by `bitcoin`: the bytes they take, then the
//! time to write and read them. Then lists of a million numbers, by this crate and by
//! `varint-rs`. `cargo bench`, a minute, on one thread.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed block does not read must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "support/numbers.rs"]
mod numbers;
#[path = "support/operations.rs"]
mod operations;

use std::hint::black_box;

use alternated::{compare, print_table_header};

fn main() {
    let outputs = operations::outputs();
    let our_bytes = operations::write_with_ours(&outputs);
    let their_bytes = operations::write_with_rust_bitcoin(&outputs);
    println!(
        "{} outputs: {} bytes, {} with bitcoin\n",
        outputs.len(),
        our_bytes.len(),
        their_bytes.len()
    );
    print_table_header();
    compare(
        "Write the outputs of a block",
        || operations::write_with_ours(black_box(&outputs)),
        "bitcoin",
        || operations::write_with_rust_bitcoin(black_box(&outputs)),
    );
    compare(
        "Read them",
        || operations::read_with_ours(black_box(&our_bytes)),
        "bitcoin",
        || operations::read_with_rust_bitcoin(black_box(&their_bytes)),
    );
    for (size, end) in [
        ("under 100", 100),
        ("under 1,000", 1_000),
        ("under 100,000", 100_000),
        ("under 10^12", 1_000_000_000_000),
        ("of 64 bits", u64::MAX),
    ] {
        compare_numbers(size, &numbers::numbers_under(end));
    }
}

fn compare_numbers(size: &str, list: &[u64]) {
    let bytes = numbers::write_with_ours(list);
    compare(
        &format!("Write a million numbers {size}"),
        || numbers::write_with_ours(black_box(list)),
        "varint-rs",
        || numbers::write_with_varint_rs(black_box(list)),
    );
    compare(
        &format!("Read them, {size}"),
        || numbers::sum_with_ours(black_box(&bytes)),
        "varint-rs",
        || numbers::sum_with_varint_rs(black_box(&bytes)),
    );
}
