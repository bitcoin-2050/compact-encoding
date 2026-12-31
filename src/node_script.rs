// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Output scripts as nodes keep them in their own files: coins, undo data, snapshots.
//!
//! Six forms hold the commonest scripts of the first years: a code of one byte, then a hash or the
//! x coordinate of a key. Any other script is its size plus six, then the script. An uncompressed
//! key is kept by its x coordinate and the parity of y: giving it back takes a computation on the
//! curve, and a coordinate that no point has gives no script.

use std::fmt;

use secp256k1::PublicKey;

use crate::output_script::{OutputScriptKind, append_split_script, classify_output_script};
use crate::sizes::{bytes_word, size_as_u64};
use crate::var_int::encode_var_int;

/// How many forms there are. A size code below it names a form, one from it on is the size of the
/// script plus this.
pub const NODE_SCRIPT_FORM_COUNT: u64 = 6;

const HASH160_SIZE_BYTES: usize = 20;
const X_COORDINATE_SIZE_BYTES: usize = 32;
/// Prefixes of a compressed key, by the parity of its y.
const EVEN_Y_PREFIX: u8 = 0x02;
const ODD_Y_PREFIX: u8 = 0x03;
/// Prefix of an uncompressed key, x and y after it.
const UNCOMPRESSED_KEY_PREFIX: u8 = 0x04;

/// One of the six forms. The discriminant is the code a node writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NodeScriptForm {
    /// P2PKH: the 20 bytes of the key hash.
    KeyHash = 0,
    /// P2SH: the 20 bytes of the script hash.
    ScriptHash = 1,
    /// P2PK with a compressed key of even y: its x coordinate.
    EvenCompressedKey = 2,
    /// P2PK with a compressed key of odd y: its x coordinate.
    OddCompressedKey = 3,
    /// P2PK with an uncompressed key of even y: its x coordinate.
    EvenUncompressedKey = 4,
    /// P2PK with an uncompressed key of odd y: its x coordinate.
    OddUncompressedKey = 5,
}

impl NodeScriptForm {
    /// The form a size code names, `None` for the size of a script kept whole.
    #[must_use]
    pub fn from_size_code(size_code: u64) -> Option<NodeScriptForm> {
        match size_code {
            0 => Some(NodeScriptForm::KeyHash),
            1 => Some(NodeScriptForm::ScriptHash),
            2 => Some(NodeScriptForm::EvenCompressedKey),
            3 => Some(NodeScriptForm::OddCompressedKey),
            4 => Some(NodeScriptForm::EvenUncompressedKey),
            5 => Some(NodeScriptForm::OddUncompressedKey),
            _ => None,
        }
    }

    /// The code a node writes.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Bytes that follow the code: a hash or an x coordinate.
    #[must_use]
    pub fn payload_size_bytes(self) -> usize {
        match self {
            NodeScriptForm::KeyHash | NodeScriptForm::ScriptHash => HASH160_SIZE_BYTES,
            NodeScriptForm::EvenCompressedKey
            | NodeScriptForm::OddCompressedKey
            | NodeScriptForm::EvenUncompressedKey
            | NodeScriptForm::OddUncompressedKey => X_COORDINATE_SIZE_BYTES,
        }
    }
}

/// Why there is no script to give back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeScriptError {
    /// The payload has not the size of its form.
    PayloadSizeMismatch {
        /// The form.
        form: NodeScriptForm,
        /// The size given.
        size_bytes: usize,
    },
    /// The x coordinate kept for an uncompressed key is that of no point of the curve.
    KeyNotOnCurve,
}

impl fmt::Display for NodeScriptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeScriptError::PayloadSizeMismatch { form, size_bytes } => write!(
                formatter,
                "{size_bytes} {} for a script kept in {}",
                bytes_word(*size_bytes),
                form.payload_size_bytes()
            ),
            NodeScriptError::KeyNotOnCurve => {
                formatter.write_str("the x coordinate of a key is not on the curve")
            }
        }
    }
}

impl std::error::Error for NodeScriptError {}

/// The form a node keeps `script` in, and the bytes of the script that follow its code; `None` for
/// a script kept whole. An uncompressed key that is no point of the curve is kept whole.
#[must_use]
pub fn node_script_form_of(script: &[u8]) -> Option<(NodeScriptForm, &[u8])> {
    let classified = classify_output_script(script);
    let stored_bytes = classified.stored_bytes;
    let form = match classified.kind {
        OutputScriptKind::PayToPublicKeyHash => NodeScriptForm::KeyHash,
        OutputScriptKind::PayToScriptHash => NodeScriptForm::ScriptHash,
        OutputScriptKind::PayToEvenCompressedKey => NodeScriptForm::EvenCompressedKey,
        OutputScriptKind::PayToOddCompressedKey => NodeScriptForm::OddCompressedKey,
        OutputScriptKind::PayToUncompressedKey => uncompressed_key_form(stored_bytes)?,
        OutputScriptKind::Verbatim
        | OutputScriptKind::PayToWitnessPublicKeyHash
        | OutputScriptKind::PayToWitnessScriptHash
        | OutputScriptKind::PayToTaproot
        | OutputScriptKind::PayToAnchor => return None,
    };
    let payload = stored_bytes.get(..form.payload_size_bytes())?;
    Some((form, payload))
}

/// The form of an uncompressed key given by its x and y coordinates, if it is a point.
fn uncompressed_key_form(coordinates: &[u8]) -> Option<NodeScriptForm> {
    let key = [&[UNCOMPRESSED_KEY_PREFIX], coordinates].concat();
    let compressed_key = PublicKey::from_slice(&key).ok()?.serialize();
    match compressed_key.first() {
        Some(&EVEN_Y_PREFIX) => Some(NodeScriptForm::EvenUncompressedKey),
        Some(&ODD_Y_PREFIX) => Some(NodeScriptForm::OddUncompressedKey),
        _ => None,
    }
}

/// Appends the script that `form` and `payload` stand for. Read `payload` with the size
/// [`NodeScriptForm::payload_size_bytes`] gives.
///
/// # Errors
///
/// [`NodeScriptError`]: nothing is appended.
pub fn append_node_script(
    form: NodeScriptForm,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), NodeScriptError> {
    if payload.len() != form.payload_size_bytes() {
        return Err(NodeScriptError::PayloadSizeMismatch {
            form,
            size_bytes: payload.len(),
        });
    }
    let kind = match form {
        NodeScriptForm::KeyHash => OutputScriptKind::PayToPublicKeyHash,
        NodeScriptForm::ScriptHash => OutputScriptKind::PayToScriptHash,
        NodeScriptForm::EvenCompressedKey => OutputScriptKind::PayToEvenCompressedKey,
        NodeScriptForm::OddCompressedKey => OutputScriptKind::PayToOddCompressedKey,
        NodeScriptForm::EvenUncompressedKey => {
            return append_uncompressed_key_script(EVEN_Y_PREFIX, payload, output);
        }
        NodeScriptForm::OddUncompressedKey => {
            return append_uncompressed_key_script(ODD_Y_PREFIX, payload, output);
        }
    };
    append_split_script(kind, payload, output);
    Ok(())
}

fn append_uncompressed_key_script(
    y_prefix: u8,
    x_coordinate: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), NodeScriptError> {
    let compressed_key = [&[y_prefix], x_coordinate].concat();
    let key = PublicKey::from_slice(&compressed_key).map_err(|_| NodeScriptError::KeyNotOnCurve)?;
    let uncompressed_key = key.serialize_uncompressed();
    let (_, coordinates) = uncompressed_key.split_at(1);
    append_split_script(OutputScriptKind::PayToUncompressedKey, coordinates, output);
    Ok(())
}

/// Appends `script` as a node keeps it: its form when it has one, its size plus six and the whole
/// script otherwise.
pub fn write_node_script(script: &[u8], output: &mut Vec<u8>) {
    if let Some((form, payload)) = node_script_form_of(script) {
        output.push(form.code());
        output.extend_from_slice(payload);
        return;
    }
    let size_code = size_as_u64(script.len()).saturating_add(NODE_SCRIPT_FORM_COUNT);
    output.extend_from_slice(encode_var_int(size_code).as_bytes());
    output.extend_from_slice(script);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The generator of the curve (SEC 2): its x coordinate, and its y, which is even.
    const GENERATOR_X: [u8; 32] = [
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
        0x17, 0x98,
    ];
    const GENERATOR_Y: [u8; 32] = [
        0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
        0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10,
        0xd4, 0xb8,
    ];
    /// No point of the curve has this x coordinate: 5^3 + 7 is not a square.
    const X_OF_NO_POINT: [u8; 32] = {
        let mut coordinate = [0; 32];
        coordinate[31] = 5;
        coordinate
    };

    fn uncompressed_key_script(x_coordinate: &[u8], y_coordinate: &[u8]) -> Vec<u8> {
        [&[0x41, 0x04][..], x_coordinate, y_coordinate, &[0xac]].concat()
    }

    /// The script a node reads back from what `write_node_script` wrote.
    fn read_back(stored: &[u8]) -> Vec<u8> {
        let mut reader = bitcoin2050_primitives::ByteReader::new(stored);
        let size_code = crate::read_var_int(&mut reader, u64::from(u32::MAX)).unwrap();
        let rest = &stored[reader.consumed_bytes()..];
        let Some(form) = NodeScriptForm::from_size_code(size_code) else {
            assert_eq!(size_code, rest.len() as u64 + NODE_SCRIPT_FORM_COUNT);
            return rest.to_vec();
        };
        assert_eq!(rest.len(), form.payload_size_bytes());
        let mut script = Vec::new();
        append_node_script(form, rest, &mut script).unwrap();
        script
    }

    #[test]
    fn passing_a_key_hash_script_takes_twenty_one_bytes() {
        let script = [&[0x76, 0xa9, 20][..], &[0x33; 20], &[0x88, 0xac]].concat();
        let mut stored = Vec::new();
        write_node_script(&script, &mut stored);
        assert_eq!(stored, [&[0][..], &[0x33; 20]].concat());
        assert_eq!(read_back(&stored), script);
    }

    #[test]
    fn passing_an_uncompressed_key_is_kept_by_its_x_coordinate() {
        let script = uncompressed_key_script(&GENERATOR_X, &GENERATOR_Y);
        let mut stored = Vec::new();
        write_node_script(&script, &mut stored);
        assert_eq!(stored, [&[4][..], &GENERATOR_X].concat());
        assert_eq!(read_back(&stored), script);
    }

    #[test]
    fn inverse_every_form_and_every_other_script_reads_back() {
        let odd_y_script = {
            let mut script = Vec::new();
            let odd = NodeScriptForm::OddUncompressedKey;
            append_node_script(odd, &GENERATOR_X, &mut script).unwrap();
            script
        };
        let scripts = [
            [&[0xa9, 20][..], &[0x44; 20], &[0x87]].concat(),
            [&[0x21, 0x02][..], &[0x55; 32], &[0xac]].concat(),
            [&[0x21, 0x03][..], &[0x55; 32], &[0xac]].concat(),
            odd_y_script,
            uncompressed_key_script(&GENERATOR_X, &[0x01; 32]),
            [&[0x00, 0x14][..], &[0x66; 20]].concat(),
            [&[0x51, 0x20][..], &[0x77; 32]].concat(),
            vec![0x51; 10_000],
            Vec::new(),
        ];
        for script in scripts {
            let mut stored = Vec::new();
            write_node_script(&script, &mut stored);
            assert_eq!(read_back(&stored), script);
        }
    }

    #[test]
    fn breaking_an_x_coordinate_of_no_point_gives_no_script() {
        let mut output = Vec::new();
        for form in [
            NodeScriptForm::EvenUncompressedKey,
            NodeScriptForm::OddUncompressedKey,
        ] {
            let refused = append_node_script(form, &X_OF_NO_POINT, &mut output);
            assert_eq!(refused, Err(NodeScriptError::KeyNotOnCurve));
        }
        assert_eq!(output, Vec::<u8>::new());
    }

    /// A payload one byte short or long would make another script, valid to nobody.
    #[test]
    fn breaking_a_payload_of_the_wrong_size_is_refused_for_every_form() {
        let mut output = Vec::new();
        for code in 0..NODE_SCRIPT_FORM_COUNT {
            let form = NodeScriptForm::from_size_code(code).unwrap();
            let right_size_bytes = form.payload_size_bytes();
            for size_bytes in [0, right_size_bytes - 1, right_size_bytes + 1] {
                let refused = append_node_script(form, &vec![1; size_bytes], &mut output);
                let mismatch = NodeScriptError::PayloadSizeMismatch { form, size_bytes };
                assert_eq!(refused, Err(mismatch));
            }
        }
        assert_eq!(output, Vec::<u8>::new());
    }

    /// A key that is no point has no parity to keep, and a compressed one is kept on its prefix
    /// alone.
    #[test]
    fn neutral_only_an_uncompressed_key_must_be_a_point() {
        let no_point = uncompressed_key_script(&X_OF_NO_POINT, &[0x01; 32]);
        assert_eq!(node_script_form_of(&no_point), None);
        // The only way for a node to keep it: whole, after its size plus six.
        let mut stored = Vec::new();
        write_node_script(&no_point, &mut stored);
        assert_eq!(stored, [&[67 + 6][..], &no_point].concat());
        assert_eq!(read_back(&stored), no_point);
        let compressed = [&[0x21, 0x02][..], &X_OF_NO_POINT, &[0xac]].concat();
        assert_eq!(
            node_script_form_of(&compressed),
            Some((NodeScriptForm::EvenCompressedKey, &X_OF_NO_POINT[..]))
        );
    }

    #[test]
    fn derived_each_code_names_its_form_and_six_is_the_empty_script() {
        for code in 0..NODE_SCRIPT_FORM_COUNT {
            let form = NodeScriptForm::from_size_code(code).unwrap();
            assert_eq!(u64::from(form.code()), code);
        }
        assert_eq!(NodeScriptForm::from_size_code(NODE_SCRIPT_FORM_COUNT), None);
        let mut stored = Vec::new();
        write_node_script(&[], &mut stored);
        assert_eq!(stored, [6]);
    }

    /// The point below the generator, on the other side of the axis: the same x coordinate, an odd y.
    #[test]
    fn inverse_an_uncompressed_key_of_odd_y_keeps_its_own_form() {
        let compressed_key = [&[ODD_Y_PREFIX], &GENERATOR_X[..]].concat();
        let key = PublicKey::from_slice(&compressed_key).unwrap();
        let script = uncompressed_key_script(&GENERATOR_X, &key.serialize_uncompressed()[33..]);

        let (form, payload) = node_script_form_of(&script).unwrap();

        assert_eq!(form, NodeScriptForm::OddUncompressedKey);
        assert_eq!(payload, GENERATOR_X);
        let mut rebuilt = Vec::new();
        append_node_script(form, payload, &mut rebuilt).unwrap();
        assert_eq!(rebuilt, script);
    }

    #[test]
    fn derived_each_error_says_what_is_wrong_with_the_script() {
        let form = NodeScriptForm::KeyHash;
        let mismatch = NodeScriptError::PayloadSizeMismatch {
            form,
            size_bytes: 19,
        };

        assert_eq!(mismatch.to_string(), "19 bytes for a script kept in 20");
        let one_given = NodeScriptError::PayloadSizeMismatch {
            form,
            size_bytes: 1,
        };
        assert_eq!(one_given.to_string(), "1 byte for a script kept in 20");
        assert_eq!(
            NodeScriptError::KeyNotOnCurve.to_string(),
            "the x coordinate of a key is not on the curve"
        );
    }
}
