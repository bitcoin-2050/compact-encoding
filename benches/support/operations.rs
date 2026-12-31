// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The outputs of a real block, written and read back by this crate and by `bitcoin`, in the
//! encoding of a transaction. `tests/measured_operations.rs` checks that both give the same
//! outputs back.

use bitcoin::consensus::encode::{Decodable, Encodable};
use bitcoin2050_compact_encoding::{
    read_leb128, read_output_script, write_leb128, write_output_script,
};
use bitcoin2050_primitives::ByteReader;

/// Mainnet block 965,001: 1.5 MB.
const BLOCK_965001: &[u8] = include_bytes!("../../tests/data/block965001.raw");

/// Every output of the block, in order.
pub(crate) fn outputs() -> Vec<bitcoin::TxOut> {
    let block: bitcoin::Block = bitcoin::consensus::deserialize(BLOCK_965001).unwrap();
    let transactions = block.txdata.into_iter();
    transactions
        .flat_map(|transaction| transaction.output)
        .collect()
}

/// The satoshis as a number, then the script, each in few bytes.
pub(crate) fn write_with_ours(outputs: &[bitcoin::TxOut]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for output in outputs {
        write_leb128(&mut bytes, output.value.to_sat());
        write_output_script(output.script_pubkey.as_bytes(), &mut bytes);
    }
    bytes
}

pub(crate) fn read_with_ours(bytes: &[u8]) -> Vec<bitcoin::TxOut> {
    let mut reader = ByteReader::new(bytes);
    let mut outputs = Vec::new();
    while reader.unread_byte_count() > 0 {
        let amount_sats = read_leb128(&mut reader).unwrap();
        let mut script = Vec::new();
        read_output_script(&mut reader, &mut script).unwrap();
        outputs.push(bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(amount_sats),
            script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
        });
    }
    outputs
}

/// Eight bytes for the amount, the length of the script, the script.
pub(crate) fn write_with_rust_bitcoin(outputs: &[bitcoin::TxOut]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for output in outputs {
        output.consensus_encode(&mut bytes).unwrap();
    }
    bytes
}

pub(crate) fn read_with_rust_bitcoin(mut bytes: &[u8]) -> Vec<bitcoin::TxOut> {
    let mut outputs = Vec::new();
    while !bytes.is_empty() {
        outputs.push(bitcoin::TxOut::consensus_decode(&mut bytes).unwrap());
    }
    outputs
}
