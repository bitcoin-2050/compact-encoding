// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a changed bit does to a script written in few bytes: nothing here can tell a hash from another one,
//! so a checksum around the bytes has to.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_compact_encoding::{read_output_script, write_output_script};
use bitcoin2050_primitives::ByteReader;

#[test]
fn derived_a_bit_changed_in_a_hash_is_read_as_another_hash() {
    let mut script = vec![0x00, 0x14];
    script.extend([0xab; 20]);
    let mut written = Vec::new();
    write_output_script(&script, &mut written);
    let hash_start = written.len() - 20;
    for position in hash_start..written.len() {
        let mut changed = written.clone();
        changed[position] ^= 1;
        let mut read = Vec::new();
        read_output_script(&mut ByteReader::new(&changed), &mut read).unwrap();
        let mut expected = script.clone();
        expected[2 + position - hash_start] ^= 1;
        assert_eq!(read, expected);
    }
}
