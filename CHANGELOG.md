# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Writes numbers, Bitcoin amounts and scripts in few bytes, and reads them back exactly.

### Numbers

- Write a number on as few bytes as it needs, one up to 127, with `write_leb128`, and read it back with `read_leb128`.
- Know the bytes a number takes before you write it, with `leb128_size_bytes`: at most `MAX_LEB128_SIZE_BYTES`.
- Read the varints of Protocol Buffers and the numbers of WebAssembly and DWARF: the encoding is the same LEB128.
- Read numbers that another program wrote longer than they need with `read_padded_leb128` and `read_padded_signed_leb128`.
- Write a number that may be negative with `zigzag` and `unzigzag`, as the `sint64` of Protocol Buffers.
- Write signed numbers as WebAssembly and DWARF do: `write_signed_leb128`, `read_signed_leb128`.
- Read the numbers of a file one by one, however large it is, with `read_leb128_from`.
- Write and read the numbers of the files of a Bitcoin node: `encode_var_int`, `EncodedVarInt`, `read_var_int`.

### Amounts and scripts

- Make a round amount a small number with `compress_amount`, and get the satoshis back with `decompress_amount`.
- Write an output script as a code and its hash or key with `write_output_script`, and read it back with `read_output_script`.
- Put the hashes apart, for a compressor, with `classify_output_script` and `append_output_script`.
- Ask an `OutputScriptKind` for its `code`, its sizes and its `fixed_bytes`: nine templates, and `Verbatim` for any other script.
- Write scripts as nodes keep them: `write_node_script`, `node_script_form_of`, `append_node_script`, with the feature `node-scripts`.

### Streams

- Keep values of each kind side by side, for a compressor: `write_container` joins the streams, and `open_container` splits them.
- Read your own format with `StreamCursor`: numbers with or without a sign, bytes, arrays, and `expect_end` when all is read.
- Loop on a count from a stranger with `StreamCursor::read_count`: one above the bytes left is refused.
- Pass over numbers without reading them with `StreamCursor::skip_leb128`.
- Read numbers, counts, arrays and lengths from bytes in memory, one after the other: `ByteReader`.
- Read a stream that comes in pieces: a number cut short leaves the `StreamCursor`, or the reader of `read_leb128`, where it was.
- Learn which stream is wrong from `StreamReadError`, by the name that you gave it.

### Errors and limits

- Refuse what no writer writes, without a panic: `Leb128Error`, `VarIntError`, `AmountError`, `OutputScriptError`, `ContainerError`.
- It holds no checksum: a bit changed in a hash or in an amount gives another one, without an error.
- It does not check that a key or a script is valid.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code; a C compiler with the feature `node-scripts`.
