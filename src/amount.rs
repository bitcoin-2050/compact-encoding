// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Amounts, compressed by their trailing decimal zeros, as nodes do for the coins they keep.
//!
//! An amount `n · 10^e` with `e < 9` and last digit `d` of `n` becomes `1 + 10 · (9 · (n / 10) +
//! d - 1) + e`; with `e = 9` it becomes `1 + 10 · (n - 1) + 9`. Round amounts, and dust such as
//! 546 or 330, then take one to three bytes instead of eight.

use std::fmt;

use bitcoin2050_primitives::constants;

/// The largest amount of an output, in satoshis: 21 million coins.
const MAX_MONEY_SATS: u64 = constants::MAX_MONEY_SATS.cast_unsigned();

/// Decimal base of the trailing zeros.
const DECIMAL_BASE: u64 = 10;
/// Most trailing zeros the scheme removes; beyond, they stay in the mantissa.
const MAX_REMOVED_ZEROS: u64 = 9;
/// Non-zero last digits of a mantissa: 1 to 9.
const NON_ZERO_DIGIT_COUNT: u64 = 9;

/// Why an amount could not be compressed or decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountError {
    /// The amount is above 21 million coins: no output of a valid block carries it.
    AboveMaxMoney {
        /// The amount, in satoshis.
        amount_sats: u64,
    },
    /// The compressed value decompresses above 21 million coins.
    CompressedAboveMaxMoney {
        /// The compressed value read.
        compressed: u64,
    },
}

impl fmt::Display for AmountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AmountError::AboveMaxMoney { amount_sats } => write!(
                formatter,
                "an amount of {amount_sats} satoshis, above the 21 million coins"
            ),
            AmountError::CompressedAboveMaxMoney { compressed } => write!(
                formatter,
                "the compressed amount {compressed} stands for more than the 21 million coins"
            ),
        }
    }
}

impl std::error::Error for AmountError {}

/// A smaller number for an amount in satoshis: zeros at its end cost almost nothing. Write it
/// with [`write_leb128`](crate::write_leb128), and one coin takes one byte.
///
/// # Errors
///
/// [`AmountError::AboveMaxMoney`] above 21 million coins.
pub fn compress_amount(amount_sats: u64) -> Result<u64, AmountError> {
    if amount_sats > MAX_MONEY_SATS {
        return Err(AmountError::AboveMaxMoney { amount_sats });
    }
    if amount_sats == 0 {
        return Ok(0);
    }
    // Below 21 million coins (about 2^51 satoshis) none of these products and sums can overflow.
    let mut mantissa = amount_sats;
    for removed_zeros in 0..MAX_REMOVED_ZEROS {
        let last_digit = mantissa % DECIMAL_BASE;
        let leading_part = mantissa / DECIMAL_BASE;
        if last_digit != 0 {
            let digit_code = NON_ZERO_DIGIT_COUNT * leading_part + last_digit - 1;
            return Ok(1 + DECIMAL_BASE * digit_code + removed_zeros);
        }
        mantissa = leading_part;
    }
    Ok(1 + DECIMAL_BASE * (mantissa - 1) + MAX_REMOVED_ZEROS)
}

/// The amount that [`compress_amount`] was given, in satoshis.
///
/// Nothing wraps: a number whose amount passes 64 bits is refused, even where plain 64-bit
/// arithmetic would fall back on an amount that looks valid. [`compress_amount`] never gives one.
///
/// # Errors
///
/// [`AmountError::CompressedAboveMaxMoney`] when the value is not the compression of an
/// amount of at most 21 million coins.
pub fn decompress_amount(compressed: u64) -> Result<u64, AmountError> {
    let above_max_money = AmountError::CompressedAboveMaxMoney { compressed };
    let Some(shifted) = compressed.checked_sub(1) else {
        return Ok(0);
    };
    let removed_zeros = shifted % DECIMAL_BASE;
    let rest = shifted / DECIMAL_BASE;
    let mantissa = if removed_zeros < MAX_REMOVED_ZEROS {
        let last_digit = rest % NON_ZERO_DIGIT_COUNT + 1;
        let leading_part = rest / NON_ZERO_DIGIT_COUNT;
        leading_part
            .checked_mul(DECIMAL_BASE)
            .and_then(|scaled| scaled.checked_add(last_digit))
            .ok_or(above_max_money)?
    } else {
        rest.checked_add(1).ok_or(above_max_money)?
    };
    match mantissa.checked_mul(power_of_ten(removed_zeros)) {
        Some(amount_sats) if amount_sats <= MAX_MONEY_SATS => Ok(amount_sats),
        _ => Err(above_max_money),
    }
}

/// The number that `zeros` zeros after a one make, for the zeros that [`compress_amount`] takes off. Multiplied one by
/// one, they would cost a wrong guess of the processor at nearly each amount.
const fn power_of_ten(zeros: u64) -> u64 {
    match zeros {
        0 => 1,
        1 => 10,
        2 => 100,
        3 => 1_000,
        4 => 10_000,
        5 => 100_000,
        6 => 1_000_000,
        7 => 10_000_000,
        8 => 100_000_000,
        _ => 1_000_000_000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing, one satoshi, a hundredth of a coin, one coin, ten, 50 coins and 21 million coins,
    /// as nodes write them in their files.
    const KNOWN_PAIRS: [(u64, u64); 7] = [
        (0, 0),
        (1, 1),
        (1_000_000, 7),
        (100_000_000, 9),
        (1_000_000_000, 10),
        (5_000_000_000, 50),
        (MAX_MONEY_SATS, 21_000_000),
    ];

    #[test]
    fn passing_known_pairs_compress_as_nodes_write_them() {
        for (amount_sats, compressed) in KNOWN_PAIRS {
            assert_eq!(
                compress_amount(amount_sats),
                Ok(compressed),
                "{amount_sats}"
            );
        }
    }

    #[test]
    fn inverse_amounts_round_trip_across_the_range() {
        let mut amounts = vec![
            0,
            1,
            9,
            10,
            330,
            546,
            999_999,
            MAX_MONEY_SATS - 1,
            MAX_MONEY_SATS,
        ];
        let mut power_of_ten = 1_u64;
        while power_of_ten <= MAX_MONEY_SATS {
            amounts.extend([power_of_ten, power_of_ten * 7, power_of_ten + 1]);
            power_of_ten *= 10;
        }
        for amount_sats in amounts {
            if amount_sats > MAX_MONEY_SATS {
                continue;
            }
            let compressed = compress_amount(amount_sats).unwrap();
            assert_eq!(
                decompress_amount(compressed),
                Ok(amount_sats),
                "{amount_sats}"
            );
        }
    }

    #[test]
    fn breaking_amount_above_max_money_is_refused() {
        let amount_sats = MAX_MONEY_SATS + 1;
        assert_eq!(
            compress_amount(amount_sats),
            Err(AmountError::AboveMaxMoney { amount_sats })
        );
        assert_eq!(
            compress_amount(u64::MAX),
            Err(AmountError::AboveMaxMoney {
                amount_sats: u64::MAX
            })
        );
    }

    #[test]
    fn breaking_compressed_value_above_max_money_is_refused() {
        let beyond_max = compress_amount(MAX_MONEY_SATS).unwrap() + DECIMAL_BASE;
        assert_eq!(
            decompress_amount(beyond_max),
            Err(AmountError::CompressedAboveMaxMoney {
                compressed: beyond_max
            })
        );
        assert_eq!(
            decompress_amount(u64::MAX),
            Err(AmountError::CompressedAboveMaxMoney {
                compressed: u64::MAX
            })
        );
    }

    /// 18,446,744,074 times 10^9 passes 2^64 by 290,448,384: arithmetic that wraps would read
    /// about three coins.
    #[test]
    fn breaking_a_number_whose_amount_would_wrap_to_a_valid_one_is_refused() {
        let mantissa = 18_446_744_074_u64;
        assert_eq!(mantissa.wrapping_mul(1_000_000_000), 290_448_384);
        let compressed = 1 + DECIMAL_BASE * (mantissa - 1) + MAX_REMOVED_ZEROS;
        assert_eq!(
            decompress_amount(compressed),
            Err(AmountError::CompressedAboveMaxMoney { compressed })
        );
    }

    #[test]
    fn derived_round_amounts_compress_to_small_values() {
        assert!(compress_amount(546).unwrap() < 1 << 14, "two LEB128 bytes");
        assert!(
            compress_amount(100_000).unwrap() < 1 << 7,
            "one LEB128 byte"
        );
    }

    #[test]
    fn derived_each_error_names_the_number_refused() {
        let above = AmountError::AboveMaxMoney { amount_sats: 7 };
        let compressed_above = AmountError::CompressedAboveMaxMoney { compressed: 8 };

        assert_eq!(
            above.to_string(),
            "an amount of 7 satoshis, above the 21 million coins"
        );
        assert_eq!(
            compressed_above.to_string(),
            "the compressed amount 8 stands for more than the 21 million coins"
        );
    }
}
