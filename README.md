# bitcoin2050-compact-encoding

[![tests](https://github.com/bitcoin-2050/compact-encoding/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/compact-encoding/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-compact-encoding)](https://crates.io/crates/bitcoin2050-compact-encoding) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-compact-encoding)](https://docs.rs/bitcoin2050-compact-encoding) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/compact-encoding/blob/main/LICENSE)

![bitcoin2050-compact-encoding writes the numbers 3, 127, 300 and 1,000,000 in 7 bytes in place of 32, and gives them back exactly.](https://bitcoin2050.org/pictures/compact-encoding/cover.svg)

Numbers, amounts and scripts take more room than they need: eight bytes for a 3, for example. This crate writes them in few bytes, and gives them back exactly. Use it to store or send your own data: an index, a cache, a file format. It knows the amounts and the scripts of Bitcoin too.

```sh
cargo add bitcoin2050-compact-encoding
```

Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_compact_encoding::{StreamCursor, write_leb128};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let numbers = [3, 127, 300, 1_000_000];
    let mut bytes = Vec::new();
    for number in numbers {
        write_leb128(&mut bytes, number);
    }
    println!("{} bytes in place of {}", bytes.len(), 8 * numbers.len());

    let mut stream = StreamCursor::new("numbers", &bytes); // the name is for the errors
    for _ in numbers {
        println!("{}", stream.read_leb128()?);
    }
    Ok(())
}
```

```text
7 bytes in place of 32
3
127
300
1000000
```

| You want to | Look at |
| --- | --- |
| store numbers that go up, such as times or heights | [write the differences](#write-numbers-that-go-up) |
| store numbers that may be negative | [zigzag](#write-numbers-that-may-be-negative) |
| read a file larger than your memory, or what comes in pieces | [one by one](#read-more-than-your-memory-holds) |
| store many rows in a format of your own | [write many values](#write-many-values) |
| write amounts in satoshis | [an amount](#write-an-amount) |
| write output scripts | [a script](#write-a-script) |
| read the files of a Bitcoin node | [its own numbers and scripts](#read-the-files-of-a-node) |
| know what a damaged file gives | [when the bytes are damaged](#when-the-bytes-are-damaged) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/compact-encoding/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Size of the outputs of a block of 1.5 MB | **274,754 bytes** | 358,539 bytes, `bitcoin` | 1.3× smaller |
| Write the outputs of a block | **36.7 µs** | 50 µs, `bitcoin` | 1.4× faster |
| Read them | **318 µs** | 376 µs, `bitcoin` | 1.18× faster |
| Write a million numbers under 100 | **498 µs** | 582 µs, `varint-rs` | 1.17× faster |
| Read them, under 100 | **513 µs** | 778 µs, `varint-rs` | 1.5× faster |
| Write a million numbers under 1,000 | 1.2 ms | 1.2 ms, `varint-rs` | the same |
| Read them, under 1,000 | **1.3 ms** | 1.8 ms, `varint-rs` | 1.4× faster |
| Write a million numbers under 100,000 | **1.5 ms** | 1.9 ms, `varint-rs` | 1.3× faster |
| Read them, under 100,000 | **1.8 ms** | 2.7 ms, `varint-rs` | 1.5× faster |
| Write a million numbers under 10^12 | 2.3 ms | 2.3 ms, `varint-rs` | the same |
| Read them, under 10^12 | **1.9 ms** | 4.7 ms, `varint-rs` | 2.5× faster |
| Write a million numbers of 64 bits | **2.0 ms** | 6.0 ms, `varint-rs` | 3.0× faster |
| Read them, of 64 bits | **5.4 ms** | 8.9 ms, `varint-rs` | 1.6× faster |

`bitcoin` writes the outputs as in a transaction, and `varint-rs` the same bytes as this crate. The numbers read are added up, and not kept. One thread of a 64-bit ARM processor, Rust 1.100.1, `bitcoin` 0.32.103, `varint-rs` 2.2.1. With Rust 1.92, `varint-rs` reads numbers under 100,000 as fast as this crate, and writes more slowly. Measure it again: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Size of the outputs of a block of 1.5 MB | **274,754 bytes** | 358,539 bytes, `bitcoin` | 1.3× smaller |
| Write the outputs of a block | 95.4 µs | 67.8 µs, `bitcoin` | 1.4× slower |
| Read them | **559 µs** | 618 µs, `bitcoin` | 1.11× faster |
| Write a million numbers under 100 | **816 µs** | 840 µs, `varint-rs` | 1.03× faster |
| Read them, under 100 | **788 µs** | 1,388 µs, `varint-rs` | 1.8× faster |
| Write a million numbers under 1,000 | 2.6 ms | 2.5 ms, `varint-rs` | 1.04× slower |
| Read them, under 1,000 | **2.7 ms** | 3.5 ms, `varint-rs` | 1.3× faster |
| Write a million numbers under 100,000 | **3.2 ms** | 3.6 ms, `varint-rs` | 1.1× faster |
| Read them, under 100,000 | **3.4 ms** | 4.9 ms, `varint-rs` | 1.4× faster |
| Write a million numbers under 10^12 | **3.8 ms** | 4.7 ms, `varint-rs` | 1.2× faster |
| Read them, under 10^12 | **3.7 ms** | 8.5 ms, `varint-rs` | 2.3× faster |
| Write a million numbers of 64 bits | **4.1 ms** | 10.8 ms, `varint-rs` | 2.6× faster |
| Read them, of 64 bits | **9.0 ms** | 16.2 ms, `varint-rs` | 1.8× faster |

<!-- end of x86-64 -->

There, `bitcoin` writes the outputs of a block sooner: it copies each script as it is. This crate first looks which form the script has, to leave out the bytes that this form fixes. Numbers of one and of two bytes, mixed, take the same time within the measure: neither processor can tell which comes next.

## Write numbers that go up

![Four heights take 32 bytes; written as differences, with their count, they take 8.](https://bitcoin2050.org/pictures/compact-encoding/differences.svg)

A number takes one byte up to 127, two up to 16,383, and so on: seven bits in each byte, and one that says whether another byte follows. This is LEB128 (little-endian, in base 128), the writing of the numbers of WebAssembly, of DWARF, and of Protocol Buffers, which calls it "varint": you can read theirs too.

Numbers that go up, such as the heights of blocks, take one byte each most of the time when you write the difference with the one before:

```rust
use std::error::Error;

use bitcoin2050_compact_encoding::{StreamCursor, write_leb128};

fn pack(sorted_heights: &[u64]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = Vec::new();
    write_leb128(&mut bytes, sorted_heights.len() as u64);
    let mut previous = 0;
    for height in sorted_heights {
        let step = height.checked_sub(previous).ok_or("the heights are not sorted")?;
        write_leb128(&mut bytes, step);
        previous = *height;
    }
    Ok(bytes)
}

fn unpack(bytes: &[u8]) -> Result<Vec<u64>, Box<dyn Error>> {
    let mut stream = StreamCursor::new("heights", bytes); // the name is for the errors
    let mut heights = Vec::new();
    let mut previous = 0_u64;
    // A count larger than the bytes left in the stream is refused: each element takes one at least.
    for _ in 0..stream.read_count()? {
        previous = previous.checked_add(stream.read_leb128()?).ok_or("a height too large")?;
        heights.push(previous);
    }
    stream.expect_end()?; // bytes left over: this is not what `pack` wrote
    Ok(heights)
}

fn main() -> Result<(), Box<dyn Error>> {
    let heights = [965_001, 965_002, 965_010, 966_143];
    let bytes = pack(&heights)?;
    assert_eq!(bytes.len(), 1 + 3 + 1 + 1 + 2); // 32 bytes as they are
    assert_eq!(unpack(&bytes)?, heights);
    Ok(())
}
```

`StreamCursor` is what reads your own formats: its errors carry the name that you gave. Its `read_bytes` takes bytes whose number you read, and `read_array`, faster, those whose number your program knows. A function that reads one value alone, such as `read_leb128`, takes a `ByteReader`, which reads the blocks of Bitcoin too.

## Write numbers that may be negative

A temperature, or a difference that goes both ways, goes through `zigzag` first: -1 and 1 become 1 and 2, one byte each. Write what it gives with `write_leb128`. `StreamCursor::read_zigzag` gives the number back, and so does `unzigzag` on a number that you read yourself. That is the `sint64` of Protocol Buffers. WebAssembly and DWARF write theirs in another way, as small: `write_signed_leb128` and `read_signed_leb128`.

## Read more than your memory holds

`read_leb128_from` takes the numbers of a file one by one, as large as it may be:

```rust
use std::io::{self, BufReader, Read};

use bitcoin2050_compact_encoding::read_leb128_from;

fn sum(file: impl Read) -> io::Result<u128> {
    let mut file = BufReader::new(file); // it reads byte by byte
    let mut sum = 0;
    while let Some(number) = read_leb128_from(&mut file)? {
        sum += u128::from(number);
    }
    Ok(sum)
}

fn main() -> io::Result<()> {
    assert_eq!(sum(&[5, 0xac, 0x02][..])?, 305); // 5, then 300 on two bytes
    assert!(sum(&[5, 0xac][..]).is_err()); // cut in the middle of a number
    Ok(())
}
```

When the bytes come by pieces, from a connection with a timeout or in an asynchronous program, keep them yourself, and read them with a `StreamCursor`. A read that fails leaves it where it was: when a number is cut, add the next piece after its first bytes, and read again.

```rust
use bitcoin2050_compact_encoding::{Leb128Error, StreamCursor, StreamReadError};

/// Takes the whole numbers out of what was received, and leaves the start of the one that is not whole yet.
fn take_numbers(received: &mut Vec<u8>) -> Result<Vec<u64>, StreamReadError<&'static str>> {
    let mut cursor = StreamCursor::new("numbers", received);
    let mut numbers = Vec::new();
    loop {
        match cursor.read_leb128() {
            Ok(number) => numbers.push(number),
            Err(StreamReadError::Leb128 { error: Leb128Error::Truncated, .. }) => break,
            Err(damaged) => return Err(damaged),
        }
    }
    let read_bytes = received.len() - cursor.unread_byte_count();
    received.drain(..read_bytes);
    Ok(numbers)
}

fn main() -> Result<(), StreamReadError<&'static str>> {
    let mut received = vec![5, 0xac]; // 5, and the first byte of 300
    assert_eq!(take_numbers(&mut received)?, [5]);
    received.push(0x02);
    assert_eq!(take_numbers(&mut received)?, [300]);
    Ok(())
}
```

`read_leb128` takes the shortest form of a number only, the one that `write_leb128` writes. Other programs write longer ones, the compilers of WebAssembly for example: `read_padded_leb128` takes them too, of the cursor or alone.

## When the bytes are damaged

Damaged bytes give an error, and not a panic, when they are nothing that this crate writes: a cut stream, a count too large, an amount above 21 million coins. The others pass: **a changed bit in a hash or in an amount is read as another hash or another amount**, without an error, and in a list of differences it changes every number that follows: nothing here is a checksum. Compress with [`bitcoin2050-zstd`](https://github.com/bitcoin-2050/zstd), which writes one and checks it, or keep your own.

## The data of Bitcoin

What follows is for amounts, scripts, coins, and the files of a node. One part serves any format that has many rows: [write many values](#write-many-values).

## Write an amount

A round amount, once compressed, is a small number:

```rust
use bitcoin2050_compact_encoding::{AmountError, compress_amount, decompress_amount};

fn main() -> Result<(), AmountError> {
    // Half a bitcoin, in satoshis, becomes 48: one byte in place of eight.
    let compressed = compress_amount(50_000_000)?;
    assert_eq!(compressed, 48);
    assert_eq!(decompress_amount(compressed)?, 50_000_000);

    // More than 21 million coins is not an amount.
    assert!(compress_amount(u64::MAX).is_err());
    Ok(())
}
```

The amounts of recent blocks are seldom round. There, write the satoshis as they are, with `write_leb128`: it is faster, and the amounts of the block of the table take 6 % fewer bytes. For a block of 2016, compressed amounts take 7 % fewer. Try both on your own amounts, and keep the smaller.

## Write a script

![A usual script is one of nine templates: a code for the template and its hash or key are enough.](https://bitcoin2050.org/pictures/compact-encoding/script.svg)

Nearly every output is one of nine templates. Only the hash or the key changes, so only that is kept, with a code for the rest:

```rust
use bitcoin2050_compact_encoding::{
    ByteReader, OutputScriptError, read_output_script, write_output_script,
};

fn main() -> Result<(), OutputScriptError> {
    // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    let script = [&[0x76, 0xa9, 0x14][..], &[7; 20], &[0x88, 0xac]].concat();

    let mut bytes = Vec::new();
    write_output_script(&script, &mut bytes);
    assert_eq!(bytes.len(), 1 + 20);

    let mut rebuilt = Vec::new();
    read_output_script(&mut ByteReader::new(&bytes), &mut rebuilt)?;
    assert_eq!(rebuilt, script);
    Ok(())
}
```

Any other script is kept whole, after its length.

## Write many values

![The amounts are put side by side, then the scripts, before zstd compresses them.](https://bitcoin2050.org/pictures/compact-encoding/streams.svg)

Before you compress, put the values of one kind side by side, each kind in bytes of its own. The crate calls them streams: they are slices in memory, and `write_container` puts them one after the other. A million payments drawn at random, an amount and a script each, after zstd at its usual level:

| | Bytes |
| --- | ---: |
| The amounts, then the codes of the scripts, then their hashes | **25,810,080** |
| The amounts, then the scripts | 26,717,042 |
| Amount, script, amount, script… | 27,059,465 |
| As they are, without this crate | 26,777,498 |

Hashes are random, and nothing shrinks them: what can be gained is around them, and only the first way gains it. Here it is, a list of payments written and read back:

```rust
use std::error::Error;

use bitcoin2050_compact_encoding::{
    OutputScriptKind, StreamCursor, append_output_script, classify_output_script, open_container,
    write_container, write_leb128,
};

/// The first byte of your format: change it when the format does.
const VERSION: u8 = 1;

#[derive(Debug, PartialEq)]
struct Payment {
    amount_sats: u64,
    script: Vec<u8>,
}

fn pack(payments: &[Payment]) -> Vec<u8> {
    let (mut amounts, mut codes) = (Vec::new(), Vec::new());
    let (mut other_sizes, mut hashes) = (Vec::new(), Vec::new());
    write_leb128(&mut amounts, payments.len() as u64);
    for payment in payments {
        write_leb128(&mut amounts, payment.amount_sats);
        let script = classify_output_script(&payment.script);
        codes.push(script.kind.code());
        if script.kind.payload_size_bytes().is_none() {
            // No template: the script is kept whole, and its size with it.
            write_leb128(&mut other_sizes, script.stored_bytes.len() as u64);
        }
        hashes.extend_from_slice(script.stored_bytes);
    }
    write_container(VERSION, &[&amounts, &codes, &other_sizes, &hashes])
}

fn unpack(bytes: &[u8]) -> Result<Vec<Payment>, Box<dyn Error>> {
    let [amounts, codes, other_sizes, hashes] = open_container(bytes, VERSION)?;
    // Each stream has a name, that its errors give.
    let mut amounts = StreamCursor::new("amounts", amounts);
    let mut codes = StreamCursor::new("codes", codes);
    let mut other_sizes = StreamCursor::new("other sizes", other_sizes);
    let mut hashes = StreamCursor::new("hashes", hashes);

    let mut payments = Vec::new();
    for _ in 0..amounts.read_count()? {
        let amount_sats = amounts.read_leb128()?;
        let kind = OutputScriptKind::from_code(codes.read_byte()?).ok_or("an unknown code")?;
        let size = match kind.payload_size_bytes() {
            Some(size) => size,
            None => other_sizes.read_leb128_usize()?,
        };
        let mut script = Vec::new();
        append_output_script(kind, hashes.read_bytes(size)?, &mut script)?;
        payments.push(Payment { amount_sats, script });
    }
    for stream in [amounts, codes, other_sizes, hashes] {
        stream.expect_end()?; // nothing left unread
    }
    Ok(payments)
}

fn main() -> Result<(), Box<dyn Error>> {
    let to_a_key_hash = [&[0x00, 0x14][..], &[7; 20]].concat();
    let payments = vec![
        Payment { amount_sats: 50_000_000, script: to_a_key_hash },
        Payment { amount_sats: 0, script: vec![0x6a, 0x01, 0x42] },
    ];
    let bytes = pack(&payments); // give these to zstd
    assert_eq!(unpack(&bytes)?, payments);
    Ok(())
}
```

`read_count` refuses a list longer than the bytes left in its own stream: write a count in a stream where each element takes a byte at least, here with the amounts. For the length of a text, take `read_leb128_usize`, then `read_bytes`, which refuses one that goes past the end.

A container is your version byte, the length of each stream in LEB128, then the streams: a program without this crate reads it in a few lines. It does not say how many streams it has: you do, by the array that you ask `open_container` for. A wrong number is an error, of bytes that are missing or of bytes that are left.

## Read the files of a node

Nodes keep their coins in their own encoding, with another way to write a number (`encode_var_int`, `read_var_int`) and six short forms of scripts. The scripts need a computation on the curve, so they are an option, which asks for a C compiler:

```sh
cargo add bitcoin2050-compact-encoding --features node-scripts
```

You then have `write_node_script`, `node_script_form_of` and `append_node_script`. To read a whole snapshot of the coins, or the undo data of a block, take `bitcoin2050-snapshot` or `bitcoin2050-swiftsync`: they are built on this crate.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play message-server` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| make two programs talk | [message-server](https://bitcoin2050.org/cookbook/compact-encoding/message-server/) |
| keep the payments of blocks in a file | [payments-file](https://bitcoin2050.org/cookbook/compact-encoding/payments-file/) |
| see what a plugin asks for, before you run it | [plugin-needs](https://bitcoin2050.org/cookbook/compact-encoding/plugin-needs/) |
| search a folder of texts | [search-files](https://bitcoin2050.org/cookbook/compact-encoding/search-files/) |
| keep years of sensor readings | [sensor-readings](https://bitcoin2050.org/cookbook/compact-encoding/sensor-readings/) |
| find who is in two lists | [shared-ids](https://bitcoin2050.org/cookbook/compact-encoding/shared-ids/) |

It is also in [weather-stations](https://bitcoin2050.org/cookbook/together/weather-stations/), [account-statements](https://bitcoin2050.org/cookbook/trades/account-statements/), [election-results](https://bitcoin2050.org/cookbook/trades/election-results/), [flight-vault](https://bitcoin2050.org/cookbook/trades/flight-vault/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

It takes a few seconds. The last line looks for bytes that break it, until you stop it: it needs the nightly compiler and `cargo-fuzz`.

```sh
git clone https://github.com/bitcoin-2050/compact-encoding && cd compact-encoding
cargo test
(cd fuzz && cargo +nightly fuzz run --fuzz-dir . read_compact)
```

- Any number, amount, script or stream written reads back the same, on drawn values and at every limit.
- Numbers that come one byte at a time are the same as those that come at once.
- Known encodings of numbers, amounts and scripts, those that nodes keep on disk.
- What no writer writes is refused with its exact error: a number too long or too large, an amount above 21 million coins, a count larger than the bytes that follow, a script kept whole where a few bytes are enough.

To read the code, start with `src/var_int.rs`, then `src/output_script.rs`.

## Limits

It compresses nothing by itself: give the result to zstd if you want it smaller still. A byte is its smallest step: put flags and numbers of a few bits together in one number first. It holds no checksum, hides nothing and signs nothing, and does not check that a key or a script is valid.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
