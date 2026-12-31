// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Sizes in memory, as the encodings hold them, and as the errors say them.

/// A size in memory as a `u64`: exact on every 32- and 64-bit target.
pub(crate) fn size_as_u64(size: usize) -> u64 {
    u64::try_from(size).unwrap_or(u64::MAX)
}

/// The word that goes with `count`: `one` for a single thing, `many` for none or several.
pub(crate) fn one_or_many(count: u64, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 { one } else { many }
}

/// `byte` or `bytes`, after `count`.
pub(crate) fn bytes_word(count: usize) -> &'static str {
    one_or_many(size_as_u64(count), "byte", "bytes")
}
