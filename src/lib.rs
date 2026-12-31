// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Writes the numbers, the amounts and the scripts of Bitcoin in few bytes, and reads them back.
//!
//! - A number: [`write_leb128`] and [`read_leb128`], one byte up to 127, two up to 16,383. One that may be
//!   negative goes through [`zigzag`].
//! - An amount: [`compress_amount`] makes a round one a small number, to write as above.
//! - An output script: [`write_output_script`] keeps the hash or the key, and one code for all that
//!   is fixed around it; [`read_output_script`] gives the script back. To put the hashes apart, for
//!   a compressor, [`classify_output_script`] and [`append_output_script`] do half the work.
//! - Many values of several kinds: [`write_container`] keeps each kind in its own stream, which a
//!   compressor likes, and [`StreamCursor`] reads one.
//!
//! For the files that nodes write themselves (coins, undo data, snapshots), [`encode_var_int`] and
//! [`read_var_int`] are their own way to write a number; with the feature `node-scripts`,
//! `write_node_script` and `append_node_script` are their own way to write a script.
//!
//! Everything comes back exactly. What is read may be damaged, or made to harm: what no writer writes is
//! refused with an error, never a panic, and a count is checked before you loop on it. A bit changed in a
//! hash or in an amount gives another hash or another amount, and no error: put a checksum around your bytes.
//!
//! ```
//! use bitcoin2050_compact_encoding::{compress_amount, write_leb128};
//!
//! // Half a bitcoin: eight bytes in a transaction, one here.
//! let mut bytes = Vec::new();
//! write_leb128(&mut bytes, compress_amount(50_000_000)?);
//! assert_eq!(bytes.len(), 1);
//! # Ok::<(), bitcoin2050_compact_encoding::AmountError>(())
//! ```

#![warn(missing_debug_implementations)]

mod amount;
mod leb128;
#[cfg(feature = "node-scripts")]
mod node_script;
mod output_script;
mod signed_leb128;
mod sizes;
mod streams;
mod var_int;

pub use amount::{AmountError, compress_amount, decompress_amount};
/// What the functions that read a single value take: bytes in memory, and the place where the reading is.
pub use bitcoin2050_primitives::ByteReader;
pub use leb128::{
    Leb128Error, MAX_LEB128_SIZE_BYTES, leb128_size_bytes, read_leb128, read_leb128_from,
    read_padded_leb128, unzigzag, write_leb128, zigzag,
};
#[cfg(feature = "node-scripts")]
pub use node_script::{
    NODE_SCRIPT_FORM_COUNT, NodeScriptError, NodeScriptForm, append_node_script,
    node_script_form_of, write_node_script,
};
pub use output_script::{
    ClassifiedScript, FixedScriptBytes, OutputScriptError, OutputScriptKind, PayloadSizeMismatch,
    append_output_script, classify_output_script, read_output_script, write_output_script,
};
pub use signed_leb128::{read_padded_signed_leb128, read_signed_leb128, write_signed_leb128};
pub use streams::{ContainerError, StreamCursor, StreamReadError, open_container, write_container};
pub use var_int::{
    EncodedVarInt, MAX_VAR_INT_SIZE_BYTES, VarIntError, encode_var_int, read_var_int,
};

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
