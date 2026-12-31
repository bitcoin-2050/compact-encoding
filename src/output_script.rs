// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Output scripts, written as a code and what is not fixed in them.
//!
//! Nearly every output uses one of a few templates: their fixed opcodes are dropped, and only
//! the hash or the key is kept. Any other script is kept as it is. A template matches only when
//! the script is, byte for byte, its prefix, a payload of its size and its suffix, so the script
//! always comes back exactly.

use std::fmt;

use bitcoin2050_primitives::ByteReader;

use crate::leb128::{Leb128Error, read_leb128, write_leb128};
use crate::sizes::{bytes_word, one_or_many, size_as_u64};

/// `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG`.
const PAY_TO_PUBLIC_KEY_HASH_PREFIX: &[u8] = &[0x76, 0xa9, 0x14];
const PAY_TO_PUBLIC_KEY_HASH_SUFFIX: &[u8] = &[0x88, 0xac];
/// `OP_HASH160 <20 bytes> OP_EQUAL` (BIP16).
const PAY_TO_SCRIPT_HASH_PREFIX: &[u8] = &[0xa9, 0x14];
const PAY_TO_SCRIPT_HASH_SUFFIX: &[u8] = &[0x87];
/// `OP_0 <20 bytes>` (BIP141).
const PAY_TO_WITNESS_PUBLIC_KEY_HASH_PREFIX: &[u8] = &[0x00, 0x14];
/// `OP_0 <32 bytes>` (BIP141).
const PAY_TO_WITNESS_SCRIPT_HASH_PREFIX: &[u8] = &[0x00, 0x20];
/// `OP_1 <32 bytes>` (BIP341).
const PAY_TO_TAPROOT_PREFIX: &[u8] = &[0x51, 0x20];
/// `<33 bytes: 02, x> OP_CHECKSIG` and `<33 bytes: 03, x> OP_CHECKSIG`: the code holds the parity.
const PAY_TO_EVEN_COMPRESSED_KEY_PREFIX: &[u8] = &[0x21, 0x02];
const PAY_TO_ODD_COMPRESSED_KEY_PREFIX: &[u8] = &[0x21, 0x03];
/// `<65 bytes: 04, x, y> OP_CHECKSIG`.
const PAY_TO_UNCOMPRESSED_KEY_PREFIX: &[u8] = &[0x41, 0x04];
const OP_CHECKSIG_SUFFIX: &[u8] = &[0xac];
/// `OP_1 <4e73>`, the pay-to-anchor output (BIP433).
const PAY_TO_ANCHOR_PREFIX: &[u8] = &[0x51, 0x02, 0x4e, 0x73];
/// No fixed bytes after the payload.
const NO_SUFFIX: &[u8] = &[];

/// Bytes of a `HASH160` (RIPEMD-160 of SHA-256).
const HASH160_SIZE_BYTES: usize = 20;
/// Bytes of a SHA-256, a witness script hash or a taproot output key.
const HASH256_SIZE_BYTES: usize = 32;
/// Bytes of a script kept as its code and a hash of 20 bytes.
const CODE_AND_HASH160_SIZE_BYTES: usize = 1 + HASH160_SIZE_BYTES;
/// Bytes of a script kept as its code and 32 bytes.
const CODE_AND_HASH256_SIZE_BYTES: usize = 1 + HASH256_SIZE_BYTES;
/// Bytes of the two coordinates of an uncompressed public key, without its `04` prefix.
const UNCOMPRESSED_KEY_COORDINATES_SIZE_BYTES: usize = 64;

/// The template of an output script. The discriminant is its [`code`](OutputScriptKind::code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OutputScriptKind {
    /// Any other script: write it whole, with its length.
    Verbatim = 0,
    /// P2PKH: a 20-byte key hash.
    PayToPublicKeyHash = 1,
    /// P2SH: a 20-byte script hash.
    PayToScriptHash = 2,
    /// P2WPKH: a 20-byte key hash.
    PayToWitnessPublicKeyHash = 3,
    /// P2WSH: a 32-byte script hash.
    PayToWitnessScriptHash = 4,
    /// P2TR: a 32-byte output key.
    PayToTaproot = 5,
    /// P2PK with a compressed key of even y: 32 bytes of x.
    PayToEvenCompressedKey = 6,
    /// P2PK with a compressed key of odd y: 32 bytes of x.
    PayToOddCompressedKey = 7,
    /// P2PK with an uncompressed key: 64 bytes of x and y.
    PayToUncompressedKey = 8,
    /// P2A: no payload.
    PayToAnchor = 9,
}

/// The fixed bytes around the payload of a template.
struct ScriptTemplate {
    kind: OutputScriptKind,
    prefix: &'static [u8],
    payload_size_bytes: usize,
    suffix: &'static [u8],
}

impl ScriptTemplate {
    fn script_size_bytes(&self) -> usize {
        self.prefix.len() + self.payload_size_bytes + self.suffix.len()
    }

    /// The payload when `script` is exactly this template, `None` otherwise.
    #[allow(
        clippy::inline_always,
        reason = "where the template is a constant, its few fixed bytes become numbers to compare: apart, they are two calls \
                  to the system's comparison for each script"
    )]
    #[inline(always)]
    fn payload_of<'script>(&self, script: &'script [u8]) -> Option<&'script [u8]> {
        if script.len() != self.script_size_bytes() {
            return None;
        }
        let rest = script.strip_prefix(self.prefix)?;
        let payload = rest.strip_suffix(self.suffix)?;
        Some(payload)
    }
}

/// Every template, in the order of the codes: the one of code 1 first.
const TEMPLATES: [ScriptTemplate; 9] = [
    template(
        OutputScriptKind::PayToPublicKeyHash,
        PAY_TO_PUBLIC_KEY_HASH_PREFIX,
        HASH160_SIZE_BYTES,
        PAY_TO_PUBLIC_KEY_HASH_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToScriptHash,
        PAY_TO_SCRIPT_HASH_PREFIX,
        HASH160_SIZE_BYTES,
        PAY_TO_SCRIPT_HASH_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToWitnessPublicKeyHash,
        PAY_TO_WITNESS_PUBLIC_KEY_HASH_PREFIX,
        HASH160_SIZE_BYTES,
        NO_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToWitnessScriptHash,
        PAY_TO_WITNESS_SCRIPT_HASH_PREFIX,
        HASH256_SIZE_BYTES,
        NO_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToTaproot,
        PAY_TO_TAPROOT_PREFIX,
        HASH256_SIZE_BYTES,
        NO_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToEvenCompressedKey,
        PAY_TO_EVEN_COMPRESSED_KEY_PREFIX,
        HASH256_SIZE_BYTES,
        OP_CHECKSIG_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToOddCompressedKey,
        PAY_TO_ODD_COMPRESSED_KEY_PREFIX,
        HASH256_SIZE_BYTES,
        OP_CHECKSIG_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToUncompressedKey,
        PAY_TO_UNCOMPRESSED_KEY_PREFIX,
        UNCOMPRESSED_KEY_COORDINATES_SIZE_BYTES,
        OP_CHECKSIG_SUFFIX,
    ),
    template(
        OutputScriptKind::PayToAnchor,
        PAY_TO_ANCHOR_PREFIX,
        0,
        NO_SUFFIX,
    ),
];

/// The size of a script of each template, for [`write_output_script`].
const PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES: usize =
    script_size_of(OutputScriptKind::PayToPublicKeyHash);
const SCRIPT_HASH_SCRIPT_SIZE_BYTES: usize = script_size_of(OutputScriptKind::PayToScriptHash);
const WITNESS_PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES: usize =
    script_size_of(OutputScriptKind::PayToWitnessPublicKeyHash);
/// Both have the same.
const TAPROOT_OR_WITNESS_SCRIPT_HASH_SCRIPT_SIZE_BYTES: usize =
    script_size_of(OutputScriptKind::PayToTaproot);
/// The same for a key of even y and one of odd y.
const COMPRESSED_KEY_SCRIPT_SIZE_BYTES: usize =
    script_size_of(OutputScriptKind::PayToEvenCompressedKey);
const UNCOMPRESSED_KEY_SCRIPT_SIZE_BYTES: usize =
    script_size_of(OutputScriptKind::PayToUncompressedKey);
const ANCHOR_SCRIPT_SIZE_BYTES: usize = script_size_of(OutputScriptKind::PayToAnchor);

const fn script_size_of(kind: OutputScriptKind) -> usize {
    match kind.fixed_bytes() {
        Some(fixed) => fixed.prefix.len() + fixed.payload_size_bytes + fixed.suffix.len(),
        None => 0,
    }
}

const fn template(
    kind: OutputScriptKind,
    prefix: &'static [u8],
    payload_size_bytes: usize,
    suffix: &'static [u8],
) -> ScriptTemplate {
    ScriptTemplate {
        kind,
        prefix,
        payload_size_bytes,
        suffix,
    }
}

/// A script split into its template and the bytes to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassifiedScript<'script> {
    /// The template, or [`OutputScriptKind::Verbatim`].
    pub kind: OutputScriptKind,
    /// The payload of the template, or the whole script when verbatim.
    pub stored_bytes: &'script [u8],
}

/// The bytes of a templated script that never change, and the size of what lies between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedScriptBytes {
    /// The bytes before the payload.
    pub prefix: &'static [u8],
    /// The size of the payload.
    pub payload_size_bytes: usize,
    /// The bytes after the payload.
    pub suffix: &'static [u8],
}

impl OutputScriptKind {
    /// Every kind that has a template, in the order of their codes: the one of code 1 first.
    #[expect(
        clippy::indexing_slicing,
        reason = "a constant made by the compiler: a wrong index stops the build"
    )]
    pub const TEMPLATED: [OutputScriptKind; 9] = {
        let mut kinds = [OutputScriptKind::PayToAnchor; TEMPLATES.len()];
        let mut position = 0;
        while position < TEMPLATES.len() {
            kinds[position] = TEMPLATES[position].kind;
            position += 1;
        }
        kinds
    };

    /// What never changes in a script of this kind, `None` for a verbatim one. For who rebuilds many
    /// scripts and keeps a table of them: [`append_output_script`] rebuilds one.
    #[expect(
        clippy::indexing_slicing,
        reason = "each kind but the first has its template at the place of its code, checked by a test"
    )]
    #[must_use]
    pub const fn fixed_bytes(self) -> Option<FixedScriptBytes> {
        let Some(position) = (self as usize).checked_sub(1) else {
            return None;
        };
        let template = &TEMPLATES[position];
        Some(FixedScriptBytes {
            prefix: template.prefix,
            payload_size_bytes: template.payload_size_bytes,
            suffix: template.suffix,
        })
    }

    /// The kind that `code` stands for, `None` for an unknown one.
    #[must_use]
    pub fn from_code(code: u8) -> Option<OutputScriptKind> {
        let kind = match code {
            0 => OutputScriptKind::Verbatim,
            1 => OutputScriptKind::PayToPublicKeyHash,
            2 => OutputScriptKind::PayToScriptHash,
            3 => OutputScriptKind::PayToWitnessPublicKeyHash,
            4 => OutputScriptKind::PayToWitnessScriptHash,
            5 => OutputScriptKind::PayToTaproot,
            6 => OutputScriptKind::PayToEvenCompressedKey,
            7 => OutputScriptKind::PayToOddCompressedKey,
            8 => OutputScriptKind::PayToUncompressedKey,
            9 => OutputScriptKind::PayToAnchor,
            _ => return None,
        };
        Some(kind)
    }

    /// The code to write for this kind, 0 to 9.
    #[must_use]
    pub fn code(self) -> u8 {
        self as u8
    }

    /// How many bytes to read back, `None` for a verbatim script, whose length you wrote.
    #[must_use]
    pub fn payload_size_bytes(self) -> Option<usize> {
        let template = template_of(self)?;
        Some(template.payload_size_bytes)
    }

    /// The size of the script that [`append_output_script`] gives back, `None` for a verbatim one,
    /// whose length you wrote.
    #[must_use]
    pub fn script_size_bytes(self) -> Option<usize> {
        template_of(self).map(ScriptTemplate::script_size_bytes)
    }
}

/// The template of `kind`, at the place its code gives it; none for a verbatim script, of code 0.
fn template_of(kind: OutputScriptKind) -> Option<&'static ScriptTemplate> {
    let position = usize::from(kind.code()).checked_sub(1)?;
    TEMPLATES.get(position)
}

/// Splits `script` into its template and the bytes to write.
#[must_use]
pub fn classify_output_script(script: &[u8]) -> ClassifiedScript<'_> {
    for template in &TEMPLATES {
        if let Some(payload) = template.payload_of(script) {
            return ClassifiedScript {
                kind: template.kind,
                stored_bytes: payload,
            };
        }
    }
    ClassifiedScript {
        kind: OutputScriptKind::Verbatim,
        stored_bytes: script,
    }
}

/// Appends `script` in few bytes: a code, then what is not fixed in the script; for a script of no
/// template, its length and the whole script. [`read_output_script`] gives it back.
#[inline]
pub fn write_output_script(script: &[u8], output: &mut Vec<u8>) {
    // The size of a script leaves one kind or two. The usual ones are tried apart: their fixed bytes
    // are then known to the compiler, and each takes a few comparisons and one copy.
    let is_written = match script.len() {
        WITNESS_PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES => {
            write_if_of_kind::<CODE_AND_HASH160_SIZE_BYTES>(
                OutputScriptKind::PayToWitnessPublicKeyHash,
                script,
                output,
            )
        }
        PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES => write_if_of_kind::<CODE_AND_HASH160_SIZE_BYTES>(
            OutputScriptKind::PayToPublicKeyHash,
            script,
            output,
        ),
        SCRIPT_HASH_SCRIPT_SIZE_BYTES => write_if_of_kind::<CODE_AND_HASH160_SIZE_BYTES>(
            OutputScriptKind::PayToScriptHash,
            script,
            output,
        ),
        TAPROOT_OR_WITNESS_SCRIPT_HASH_SCRIPT_SIZE_BYTES => {
            write_taproot_or_witness_script_hash(script, output)
        }
        ANCHOR_SCRIPT_SIZE_BYTES
        | COMPRESSED_KEY_SCRIPT_SIZE_BYTES
        | UNCOMPRESSED_KEY_SCRIPT_SIZE_BYTES => false,
        _ => {
            write_verbatim(script, output);
            true
        }
    };
    if !is_written {
        write_script_of_any_kind(script, output);
    }
}

#[inline]
fn write_taproot_or_witness_script_hash(script: &[u8], output: &mut Vec<u8>) -> bool {
    let is_taproot = write_if_of_kind::<CODE_AND_HASH256_SIZE_BYTES>(
        OutputScriptKind::PayToTaproot,
        script,
        output,
    );
    if is_taproot {
        return true;
    }
    write_if_of_kind::<CODE_AND_HASH256_SIZE_BYTES>(
        OutputScriptKind::PayToWitnessScriptHash,
        script,
        output,
    )
}

/// Appends `script` when it is of `kind`, whose code and payload take `RECORD_SIZE_BYTES`, and tells
/// whether it is.
#[inline]
fn write_if_of_kind<const RECORD_SIZE_BYTES: usize>(
    kind: OutputScriptKind,
    script: &[u8],
    output: &mut Vec<u8>,
) -> bool {
    let Some(template) = template_of(kind) else {
        return false;
    };
    if template.payload_of(script).is_none() {
        return false;
    }
    // The byte before the payload is a fixed one: copied with it, in one time, it leaves its place
    // to the code.
    let from_last_fixed_byte = script.get(template.prefix.len() - 1..);
    let Some(record) = from_last_fixed_byte.and_then(<[u8]>::first_chunk::<RECORD_SIZE_BYTES>)
    else {
        return false;
    };
    let code_place = output.len();
    output.extend_from_slice(record);
    if let Some(last_fixed_byte) = output.get_mut(code_place) {
        *last_fixed_byte = kind.code();
    }
    true
}

/// [`write_output_script`] without its short ways: every template is tried.
fn write_script_of_any_kind(script: &[u8], output: &mut Vec<u8>) {
    let ClassifiedScript { kind, stored_bytes } = classify_output_script(script);
    if kind == OutputScriptKind::Verbatim {
        write_verbatim(script, output);
        return;
    }
    output.push(kind.code());
    output.extend_from_slice(stored_bytes);
}

/// The code, the length and the whole script.
#[inline]
fn write_verbatim(script: &[u8], output: &mut Vec<u8>) {
    output.push(OutputScriptKind::Verbatim.code());
    write_leb128(output, size_as_u64(script.len()));
    output.extend_from_slice(script);
}

/// Why a script could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutputScriptError {
    /// A code that no kind of script uses.
    UnknownCode {
        /// The code read.
        code: u8,
    },
    /// The input ends before the script.
    Truncated {
        /// Bytes the script needs, or its code.
        needed_bytes: u64,
        /// Bytes left.
        available_bytes: usize,
    },
    /// The length of the script is malformed.
    Length(Leb128Error),
    /// The script is kept whole, where [`write_output_script`] keeps its payload alone, in fewer bytes. Read, it would
    /// be a second writing of the same script.
    TemplateKeptWhole {
        /// The kind it is written as.
        kind: OutputScriptKind,
    },
}

impl fmt::Display for OutputScriptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputScriptError::UnknownCode { code } => {
                write!(formatter, "no script has the code {code}")
            }
            OutputScriptError::Truncated {
                needed_bytes,
                available_bytes,
            } => write!(
                formatter,
                "a script needs {needed_bytes} {}, {available_bytes} {} left",
                one_or_many(*needed_bytes, "byte", "bytes"),
                one_or_many(size_as_u64(*available_bytes), "is", "are")
            ),
            OutputScriptError::Length(error) => write!(formatter, "length of a script: {error}"),
            OutputScriptError::TemplateKeptWhole { kind } => write!(
                formatter,
                "a script kept whole, where the code {} and its payload are enough",
                kind.code()
            ),
        }
    }
}

impl std::error::Error for OutputScriptError {}

fn truncated(needed_bytes: u64, reader: &ByteReader<'_>) -> OutputScriptError {
    OutputScriptError::Truncated {
        needed_bytes,
        available_bytes: reader.unread_byte_count(),
    }
}

/// Reads a script written by [`write_output_script`], and appends it to `output`. What follows it
/// stays unread, and after an error `reader` is where it was.
///
/// # Errors
///
/// [`OutputScriptError`]: nothing is appended, whatever length the bytes announce.
pub fn read_output_script(
    reader: &mut ByteReader<'_>,
    output: &mut Vec<u8>,
) -> Result<(), OutputScriptError> {
    let start = reader.clone();
    match read_stored_script(reader) {
        Ok((kind, stored_bytes)) => {
            append_split_script(kind, stored_bytes, output);
            Ok(())
        }
        Err(error) => {
            *reader = start;
            Err(error)
        }
    }
}

/// The kind of the next script, and what is kept of it.
#[inline]
fn read_stored_script<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<(OutputScriptKind, &'input [u8]), OutputScriptError> {
    let code = reader.read_u8().map_err(|_| truncated(1, reader))?;
    let kind = OutputScriptKind::from_code(code).ok_or(OutputScriptError::UnknownCode { code })?;
    let stored_bytes = match kind.payload_size_bytes() {
        Some(payload_size_bytes) => reader
            .read_bytes(payload_size_bytes)
            .map_err(|_| truncated(size_as_u64(payload_size_bytes), reader))?,
        None => read_script_kept_whole(reader)?,
    };
    Ok((kind, stored_bytes))
}

/// A script of no template, after its code.
#[inline]
fn read_script_kept_whole<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<&'input [u8], OutputScriptError> {
    let script_size = read_leb128(reader).map_err(OutputScriptError::Length)?;
    // A length that does not fit in memory is above the bytes left as well.
    let size_in_memory = usize::try_from(script_size).unwrap_or(usize::MAX);
    let script = reader
        .read_bytes(size_in_memory)
        .map_err(|_| truncated(script_size, reader))?;
    refuse_a_template_kept_whole(script)?;
    Ok(script)
}

/// Whether a template makes scripts of this size: most of the scripts kept whole are of none.
const fn is_size_of_a_template(script_size_bytes: usize) -> bool {
    matches!(
        script_size_bytes,
        ANCHOR_SCRIPT_SIZE_BYTES
            | WITNESS_PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES
            | SCRIPT_HASH_SCRIPT_SIZE_BYTES
            | PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES
            | TAPROOT_OR_WITNESS_SCRIPT_HASH_SCRIPT_SIZE_BYTES
            | COMPRESSED_KEY_SCRIPT_SIZE_BYTES
            | UNCOMPRESSED_KEY_SCRIPT_SIZE_BYTES
    )
}

/// Refuses a script kept whole that is written in fewer bytes: every template is, and nothing else.
#[inline]
fn refuse_a_template_kept_whole(script: &[u8]) -> Result<(), OutputScriptError> {
    if !is_size_of_a_template(script.len()) {
        return Ok(());
    }
    let kind = classify_output_script(script).kind;
    if kind == OutputScriptKind::Verbatim {
        return Ok(());
    }
    Err(OutputScriptError::TemplateKeptWhole { kind })
}

/// A payload that is not of the size its kind of script has: it would make another script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadSizeMismatch {
    /// The kind of script.
    pub kind: OutputScriptKind,
    /// Bytes of the payload given.
    pub size_bytes: usize,
}

impl fmt::Display for PayloadSizeMismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {} for a script kept in {}",
            self.size_bytes,
            bytes_word(self.size_bytes),
            self.kind.payload_size_bytes().unwrap_or(self.size_bytes)
        )
    }
}

impl std::error::Error for PayloadSizeMismatch {}

/// Appends the script that [`classify_output_script`] split. Read `stored_bytes` with the size
/// [`OutputScriptKind::payload_size_bytes`] gives.
///
/// # Errors
///
/// [`PayloadSizeMismatch`]: nothing is appended.
pub fn append_output_script(
    kind: OutputScriptKind,
    stored_bytes: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), PayloadSizeMismatch> {
    let size_bytes = stored_bytes.len();
    if kind
        .payload_size_bytes()
        .is_some_and(|expected| expected != size_bytes)
    {
        return Err(PayloadSizeMismatch { kind, size_bytes });
    }
    append_split_script(kind, stored_bytes, output);
    Ok(())
}

/// The script of `kind`, whose payload has the right size.
pub(crate) fn append_split_script(
    kind: OutputScriptKind,
    stored_bytes: &[u8],
    output: &mut Vec<u8>,
) {
    match template_of(kind) {
        Some(template) => {
            // Once for the three parts: a script often starts its own vector.
            output.reserve(template.script_size_bytes());
            output.extend_from_slice(template.prefix);
            output.extend_from_slice(stored_bytes);
            output.extend_from_slice(template.suffix);
        }
        None => output.extend_from_slice(stored_bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rebuilt(script: &[u8]) -> Vec<u8> {
        let classified = classify_output_script(script);
        let mut output = Vec::new();
        append_output_script(classified.kind, classified.stored_bytes, &mut output).unwrap();
        let expected_size = classified.kind.script_size_bytes().unwrap_or(script.len());
        assert_eq!(output.len(), expected_size);
        output
    }

    fn script_of(prefix: &[u8], payload: &[u8], suffix: &[u8]) -> Vec<u8> {
        [prefix, payload, suffix].concat()
    }

    #[test]
    fn passing_each_template_keeps_only_its_payload() {
        let hash20 = [0x11; HASH160_SIZE_BYTES];
        let hash32 = [0x22; HASH256_SIZE_BYTES];
        let p2pkh = script_of(
            PAY_TO_PUBLIC_KEY_HASH_PREFIX,
            &hash20,
            PAY_TO_PUBLIC_KEY_HASH_SUFFIX,
        );
        let p2tr = script_of(PAY_TO_TAPROOT_PREFIX, &hash32, NO_SUFFIX);
        let classified_p2pkh = classify_output_script(&p2pkh);
        assert_eq!(classified_p2pkh.kind, OutputScriptKind::PayToPublicKeyHash);
        assert_eq!(classified_p2pkh.stored_bytes, hash20);
        assert_eq!(
            classify_output_script(&p2tr).kind,
            OutputScriptKind::PayToTaproot
        );
        assert_eq!(
            classify_output_script(PAY_TO_ANCHOR_PREFIX).kind,
            OutputScriptKind::PayToAnchor
        );
    }

    /// One script of each kind, by its code.
    fn script_of_each_kind() -> Vec<Vec<u8>> {
        let mut scripts = vec![vec![0x6a, 0x02, 0x01, 0x02]];
        for template in &TEMPLATES {
            let payload = vec![0x5c; template.payload_size_bytes];
            scripts.push(script_of(template.prefix, &payload, template.suffix));
        }
        scripts
    }

    /// The bytes of BIP16, BIP141, BIP341 and BIP433, written here in full: with another constant, scripts still come back
    /// whole, but the usual ones are no longer kept in few bytes, and what was written before is read as another script.
    #[test]
    fn derived_the_script_of_each_code_is_the_one_of_its_proposal() {
        // All their bytes differ: a payload copied in pieces shows when one is out of its place.
        let hash20: [u8; 20] = std::array::from_fn(|place| 0x10 + u8::try_from(place).unwrap());
        let hash32: [u8; 32] = std::array::from_fn(|place| 0x30 + u8::try_from(place).unwrap());
        let key64: [u8; 64] = std::array::from_fn(|place| 0x60 + u8::try_from(place).unwrap());
        let scripts: [(OutputScriptKind, &[u8], Vec<u8>); 9] = [
            (
                OutputScriptKind::PayToPublicKeyHash,
                &hash20,
                [&[0x76, 0xa9, 0x14][..], &hash20, &[0x88, 0xac]].concat(),
            ),
            (
                OutputScriptKind::PayToScriptHash,
                &hash20,
                [&[0xa9, 0x14][..], &hash20, &[0x87]].concat(),
            ),
            (
                OutputScriptKind::PayToWitnessPublicKeyHash,
                &hash20,
                [&[0x00, 0x14][..], &hash20].concat(),
            ),
            (
                OutputScriptKind::PayToWitnessScriptHash,
                &hash32,
                [&[0x00, 0x20][..], &hash32].concat(),
            ),
            (
                OutputScriptKind::PayToTaproot,
                &hash32,
                [&[0x51, 0x20][..], &hash32].concat(),
            ),
            (
                OutputScriptKind::PayToEvenCompressedKey,
                &hash32,
                [&[0x21, 0x02][..], &hash32, &[0xac]].concat(),
            ),
            (
                OutputScriptKind::PayToOddCompressedKey,
                &hash32,
                [&[0x21, 0x03][..], &hash32, &[0xac]].concat(),
            ),
            (
                OutputScriptKind::PayToUncompressedKey,
                &key64,
                [&[0x41, 0x04][..], &key64, &[0xac]].concat(),
            ),
            (
                OutputScriptKind::PayToAnchor,
                &[],
                vec![0x51, 0x02, 0x4e, 0x73],
            ),
        ];
        for (kind, payload, script) in scripts {
            let mut written = Vec::new();
            write_output_script(&script, &mut written);
            assert_eq!(written, [&[kind.code()][..], payload].concat(), "{kind:?}");
        }
    }

    #[test]
    fn passing_a_script_of_each_kind_is_written_after_its_code() {
        for (code, script) in (0..).zip(script_of_each_kind()) {
            let mut written = Vec::new();
            write_output_script(&script, &mut written);
            let classified = classify_output_script(&script);
            let mut expected = vec![code];
            if classified.kind == OutputScriptKind::Verbatim {
                expected.push(4);
            }
            expected.extend_from_slice(classified.stored_bytes);
            assert_eq!(written, expected, "code {code}");
        }
    }

    #[test]
    fn inverse_scripts_written_one_after_the_other_read_back() {
        let mut scripts = script_of_each_kind();
        scripts.extend([Vec::new(), vec![0x51; 10_000], vec![0x76, 0xa9, 0x14]]);
        let mut written = Vec::new();
        for script in &scripts {
            write_output_script(script, &mut written);
        }
        let mut reader = ByteReader::new(&written);
        for script in &scripts {
            let mut read = Vec::new();
            read_output_script(&mut reader, &mut read).unwrap();
            assert_eq!(read, *script);
        }
        assert_eq!(reader.unread_byte_count(), 0);
    }

    /// Every cut is refused, a length no memory holds as well, and nothing is appended.
    #[test]
    fn breaking_a_script_cut_short_or_of_no_kind_is_refused() {
        let mut output = Vec::new();
        let mut refusal_of =
            |bytes: &[u8]| read_output_script(&mut ByteReader::new(bytes), &mut output);
        let truncated = |needed_bytes, available_bytes| {
            Err(OutputScriptError::Truncated {
                needed_bytes,
                available_bytes,
            })
        };
        assert_eq!(refusal_of(&[]), truncated(1, 0));
        assert_eq!(
            refusal_of(&[10]),
            Err(OutputScriptError::UnknownCode { code: 10 })
        );
        assert_eq!(refusal_of(&[3; 20]), truncated(20, 19));
        assert_eq!(refusal_of(&[0, 5, 1, 2]), truncated(5, 2));
        assert_eq!(
            refusal_of(&[0]),
            Err(OutputScriptError::Length(Leb128Error::Truncated))
        );
        let mut endless = vec![0];
        write_leb128(&mut endless, u64::MAX);
        assert_eq!(refusal_of(&endless), truncated(u64::MAX, 0));
        assert_eq!(output, Vec::<u8>::new());
    }

    /// The code of a script kept whole, its length and the script, whatever the script is.
    fn kept_whole(script: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_verbatim(script, &mut bytes);
        bytes
    }

    /// Each of the nine is written in fewer bytes: two writings of one script would have two hashes and two signatures.
    #[test]
    fn breaking_a_script_of_a_template_kept_whole_is_refused() {
        for (code, script) in script_of_each_kind().iter().enumerate().skip(1) {
            let kind = OutputScriptKind::from_code(u8::try_from(code).unwrap()).unwrap();
            let bytes = kept_whole(script);
            let mut written = Vec::new();
            write_output_script(script, &mut written);
            assert!(written.len() < bytes.len(), "{kind:?}");

            let mut reader = ByteReader::new(&bytes);
            let mut output = Vec::new();
            assert_eq!(
                read_output_script(&mut reader, &mut output),
                Err(OutputScriptError::TemplateKeptWhole { kind })
            );
            assert_eq!(output, Vec::<u8>::new(), "{kind:?}");
            assert_eq!(reader.consumed_bytes(), 0, "{kind:?}");
        }
    }

    /// A script one byte away from a template has no shorter writing: kept whole, it is read.
    #[test]
    fn neutral_a_script_that_only_looks_like_a_template_is_read_whole() {
        for script in script_of_each_kind().iter().skip(1) {
            let mut near = script.clone();
            near.push(0x51);
            for near_script in [&near[..], &script[..script.len() - 1]] {
                let bytes = kept_whole(near_script);
                let mut written = Vec::new();
                write_output_script(near_script, &mut written);
                assert_eq!(written, bytes);
                let mut read = Vec::new();
                read_output_script(&mut ByteReader::new(&bytes), &mut read).unwrap();
                assert_eq!(read, near_script);
            }
        }
    }

    /// An uncompressed key that is no point of the curve cannot be spent, and is in the chain. Nodes keep its script whole
    /// (`node_script.rs`): here both coordinates are kept, and it is written and read as any other key.
    #[test]
    fn neutral_an_uncompressed_key_off_the_curve_is_written_as_any_other() {
        // No point has the x coordinate 5: 5^3 + 7 is not a square.
        let mut coordinates = [0x01; UNCOMPRESSED_KEY_COORDINATES_SIZE_BYTES];
        coordinates[..HASH256_SIZE_BYTES].fill(0);
        coordinates[HASH256_SIZE_BYTES - 1] = 5;
        let script = script_of(
            PAY_TO_UNCOMPRESSED_KEY_PREFIX,
            &coordinates,
            OP_CHECKSIG_SUFFIX,
        );

        let mut written = Vec::new();
        write_output_script(&script, &mut written);

        let code = OutputScriptKind::PayToUncompressedKey.code();
        assert_eq!(written, [&[code][..], &coordinates].concat());
        let mut read = Vec::new();
        read_output_script(&mut ByteReader::new(&written), &mut read).unwrap();
        assert_eq!(read, script);
    }

    #[test]
    fn neutral_a_script_that_cannot_be_read_leaves_the_reader_where_it_was() {
        let refused: [&[u8]; 7] = [
            &[],
            &[10],
            &[3; 20],
            &[0, 5, 1, 2],
            &[0],
            &[0, 0x80, 0x00],
            &[8; 60],
        ];
        for bytes in refused {
            let mut reader = ByteReader::new(bytes);
            let is_refused = read_output_script(&mut reader, &mut Vec::new()).is_err();
            assert!(is_refused, "{bytes:?}");
            assert_eq!(reader.consumed_bytes(), 0, "{bytes:?}");
        }
    }

    /// The short ways of the usual kinds change nothing: every template, each byte of it changed in
    /// turn, one byte less, one more, and scripts of every size give what trying every template gives.
    #[test]
    fn neutral_the_short_ways_write_what_trying_every_template_writes() {
        let mut scripts = Vec::new();
        for exact in script_of_each_kind() {
            for place in 0..exact.len() {
                let mut changed = exact.clone();
                changed[place] ^= 0x01;
                scripts.push(changed);
            }
            scripts.push(exact[..exact.len() - 1].to_vec());
            scripts.push([&exact[..], &[0xac]].concat());
            scripts.push(exact);
        }
        for size_bytes in 0..=300 {
            scripts.push(vec![0x51; size_bytes]);
        }
        for script in scripts {
            let mut written = vec![0xab];
            write_output_script(&script, &mut written);
            let mut expected = vec![0xab];
            write_script_of_any_kind(&script, &mut expected);
            assert_eq!(written, expected, "{script:02x?}");
        }
    }

    /// A size that a template has is never taken for the one of a script without a template.
    #[test]
    fn derived_the_sizes_tried_are_those_of_the_templates() {
        let tried = [
            PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES,
            SCRIPT_HASH_SCRIPT_SIZE_BYTES,
            WITNESS_PUBLIC_KEY_HASH_SCRIPT_SIZE_BYTES,
            TAPROOT_OR_WITNESS_SCRIPT_HASH_SCRIPT_SIZE_BYTES,
            COMPRESSED_KEY_SCRIPT_SIZE_BYTES,
            UNCOMPRESSED_KEY_SCRIPT_SIZE_BYTES,
            ANCHOR_SCRIPT_SIZE_BYTES,
        ];
        for template in &TEMPLATES {
            assert!(tried.contains(&template.script_size_bytes()));
        }
    }

    /// One byte less, one more, none: another script would come out, so none does.
    #[test]
    fn breaking_a_payload_of_another_size_makes_no_script() {
        for code in 1..=9 {
            let kind = OutputScriptKind::from_code(code).unwrap();
            let expected_size = kind.payload_size_bytes().unwrap();
            for size_bytes in [0, expected_size.saturating_sub(1), expected_size + 1] {
                if size_bytes == expected_size {
                    continue;
                }
                let mut output = vec![0xab];
                assert_eq!(
                    append_output_script(kind, &vec![7; size_bytes], &mut output),
                    Err(PayloadSizeMismatch { kind, size_bytes })
                );
                assert_eq!(output, [0xab]);
            }
        }
        let refusal = PayloadSizeMismatch {
            kind: OutputScriptKind::PayToWitnessPublicKeyHash,
            size_bytes: 19,
        };
        assert_eq!(refusal.to_string(), "19 bytes for a script kept in 20");
    }

    /// What a table of templates is made from says the same as the function that rebuilds a script.
    #[test]
    fn derived_the_fixed_bytes_of_each_kind_are_those_of_its_scripts() {
        assert_eq!(OutputScriptKind::Verbatim.fixed_bytes(), None);
        for (place, kind) in OutputScriptKind::TEMPLATED.into_iter().enumerate() {
            assert_eq!(usize::from(kind.code()), place + 1);
            let fixed = kind.fixed_bytes().unwrap();
            let payload = vec![0x5a; fixed.payload_size_bytes];
            let mut script = Vec::new();
            append_output_script(kind, &payload, &mut script).unwrap();
            assert_eq!([fixed.prefix, &payload, fixed.suffix].concat(), script);
        }
    }

    #[test]
    fn derived_each_template_stands_at_the_place_of_its_code() {
        for code in 0..=9 {
            let kind = OutputScriptKind::from_code(code).unwrap();
            let template_kind = template_of(kind).map(|template| template.kind);
            let expected = (kind != OutputScriptKind::Verbatim).then_some(kind);
            assert_eq!(template_kind, expected);
        }
    }

    #[test]
    fn inverse_every_template_and_near_miss_rebuilds_exactly() {
        let mut scripts = Vec::new();
        for template in &TEMPLATES {
            let payload = vec![0x5a; template.payload_size_bytes];
            let exact = script_of(template.prefix, &payload, template.suffix);
            let mut one_byte_longer = exact.clone();
            one_byte_longer.push(0x00);
            let mut changed_suffix_or_prefix = exact.clone();
            if let Some(last_byte) = changed_suffix_or_prefix.last_mut() {
                *last_byte ^= 0xff;
            }
            scripts.extend([exact, one_byte_longer, changed_suffix_or_prefix]);
        }
        scripts.push(Vec::new());
        scripts.push(vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]);
        for script in scripts {
            assert_eq!(rebuilt(&script), script);
        }
    }

    #[test]
    fn neutral_near_misses_stay_verbatim() {
        let hash20 = [0x11; HASH160_SIZE_BYTES];
        let mut p2wpkh_with_extra_byte =
            script_of(PAY_TO_WITNESS_PUBLIC_KEY_HASH_PREFIX, &hash20, NO_SUFFIX);
        p2wpkh_with_extra_byte.push(0x00);
        let classified = classify_output_script(&p2wpkh_with_extra_byte);
        assert_eq!(classified.kind, OutputScriptKind::Verbatim);
        assert_eq!(classified.stored_bytes, p2wpkh_with_extra_byte);
    }

    #[test]
    fn breaking_unknown_code_is_refused() {
        assert_eq!(OutputScriptKind::from_code(10), None);
        assert_eq!(OutputScriptKind::from_code(u8::MAX), None);
    }

    #[test]
    fn derived_codes_round_trip_and_each_template_has_one_kind() {
        for code in 0..=9 {
            let kind = OutputScriptKind::from_code(code).unwrap();
            assert_eq!(kind.code(), code);
        }
        for template in &TEMPLATES {
            let same_kind_count = TEMPLATES
                .iter()
                .filter(|other| other.kind == template.kind)
                .count();
            assert_eq!(same_kind_count, 1);
        }
        assert_eq!(OutputScriptKind::Verbatim.payload_size_bytes(), None);
    }

    /// Each usual script takes its short way: it is written there, and not by trying every template.
    #[test]
    fn passing_each_usual_script_is_written_by_its_short_way() {
        for (code, script) in script_of_each_kind().iter().enumerate() {
            let kind = OutputScriptKind::from_code(u8::try_from(code).unwrap()).unwrap();
            let mut output = Vec::new();
            let is_written = match kind {
                OutputScriptKind::PayToPublicKeyHash
                | OutputScriptKind::PayToScriptHash
                | OutputScriptKind::PayToWitnessPublicKeyHash => {
                    write_if_of_kind::<CODE_AND_HASH160_SIZE_BYTES>(kind, script, &mut output)
                }
                OutputScriptKind::PayToWitnessScriptHash | OutputScriptKind::PayToTaproot => {
                    write_taproot_or_witness_script_hash(script, &mut output)
                }
                OutputScriptKind::Verbatim
                | OutputScriptKind::PayToEvenCompressedKey
                | OutputScriptKind::PayToOddCompressedKey
                | OutputScriptKind::PayToUncompressedKey
                | OutputScriptKind::PayToAnchor => continue,
            };
            assert!(is_written, "{kind:?}");
            assert_eq!(output.first(), Some(&kind.code()));
        }
    }

    #[test]
    fn derived_each_kind_but_the_verbatim_one_knows_the_size_of_its_script() {
        assert_eq!(OutputScriptKind::Verbatim.script_size_bytes(), None);
        for (code, script) in script_of_each_kind().iter().enumerate().skip(1) {
            let kind = OutputScriptKind::from_code(u8::try_from(code).unwrap()).unwrap();
            assert_eq!(kind.script_size_bytes(), Some(script.len()));
        }
    }

    #[test]
    fn derived_each_error_says_what_is_wrong_with_the_script() {
        let unknown = OutputScriptError::UnknownCode { code: 10 };
        let truncated = OutputScriptError::Truncated {
            needed_bytes: 20,
            available_bytes: 19,
        };
        let length = OutputScriptError::Length(Leb128Error::Truncated);

        assert_eq!(unknown.to_string(), "no script has the code 10");
        assert_eq!(
            truncated.to_string(),
            "a script needs 20 bytes, 19 are left"
        );
        assert_eq!(
            length.to_string(),
            "length of a script: a number ends early"
        );
        let one_needed = OutputScriptError::Truncated {
            needed_bytes: 1,
            available_bytes: 0,
        };
        let one_left = OutputScriptError::Truncated {
            needed_bytes: 20,
            available_bytes: 1,
        };
        assert_eq!(one_needed.to_string(), "a script needs 1 byte, 0 are left");
        assert_eq!(one_left.to_string(), "a script needs 20 bytes, 1 is left");
        let one_given = PayloadSizeMismatch {
            kind: OutputScriptKind::PayToTaproot,
            size_bytes: 1,
        };
        assert_eq!(one_given.to_string(), "1 byte for a script kept in 32");
        let kept_whole = OutputScriptError::TemplateKeptWhole {
            kind: OutputScriptKind::PayToWitnessPublicKeyHash,
        };
        assert_eq!(
            kept_whole.to_string(),
            "a script kept whole, where the code 3 and its payload are enough"
        );
    }
}
