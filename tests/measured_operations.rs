// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The two sides of `benches/comparison.rs` do the same work, and what the comparison claims
//! holds.

#[path = "../benches/support/numbers.rs"]
mod numbers;
#[path = "../benches/support/operations.rs"]
mod operations;

#[test]
fn inverse_both_sides_give_every_output_of_a_real_block_back() {
    let outputs = operations::outputs();
    assert!(outputs.len() > 1_000, "{} outputs", outputs.len());

    let ours = operations::write_with_ours(&outputs);
    assert_eq!(operations::read_with_ours(&ours), outputs);

    let theirs = operations::write_with_rust_bitcoin(&outputs);
    assert_eq!(operations::read_with_rust_bitcoin(&theirs), outputs);
}

#[test]
fn inverse_both_readers_of_numbers_read_what_the_other_wrote() {
    for end in [100, 100_000, u64::MAX] {
        let list = numbers::numbers_under(end);
        let sum = list
            .iter()
            .fold(0_u64, |sum, number| sum.wrapping_add(*number));

        let ours = numbers::write_with_ours(&list);
        assert_eq!(ours, numbers::write_with_varint_rs(&list));

        assert_eq!(numbers::sum_with_ours(&ours), sum);
        assert_eq!(numbers::sum_with_varint_rs(&ours), sum);
    }
}

#[test]
fn derived_the_outputs_of_a_real_block_take_fewer_bytes() {
    let outputs = operations::outputs();
    let ours = operations::write_with_ours(&outputs);
    let theirs = operations::write_with_rust_bitcoin(&outputs);
    assert!(
        ours.len() < theirs.len(),
        "{} and {}",
        ours.len(),
        theirs.len()
    );
}
