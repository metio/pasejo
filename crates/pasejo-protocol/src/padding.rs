// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Padmé padding above a floor.
//!
//! Every padded plaintext is at least [`MIN_PADDED`] bytes, so the server
//! cannot tell typical secrets apart by size. Above the floor the scheme is
//! Padmé from Nikitin et al., "Reducing Metadata Leakage from Encrypted Files
//! and Communication with PURBs", 2019: a padded length reveals O(log log L)
//! bits of the real length L, and the overhead stays below 12%.

use zeroize::Zeroizing;

use crate::Error;

/// The smallest padded plaintext. A secret with its URL, user name and a few
/// lines of notes fits, so all of those look the same size.
pub const MIN_PADDED: u64 = 1024;

/// The largest length with a Padmé length that fits in a `u64`: 2^64 - 2^57,
/// which is its own Padmé length. Every larger length would round up past
/// `u64::MAX`.
pub const MAX_LENGTH: u64 = u64::MAX - ((1 << 57) - 1);

/// The padded length for `length` bytes: [`MIN_PADDED`] or its Padmé length,
/// whichever is larger.
///
/// Returns `None` for lengths above [`MAX_LENGTH`], like [`padme`].
#[must_use]
pub const fn padded_length(length: u64) -> Option<u64> {
    match padme(length) {
        Some(padded) if padded < MIN_PADDED => Some(MIN_PADDED),
        padded => padded,
    }
}

/// The Padmé length for `length` bytes.
///
/// Returns `None` for lengths above [`MAX_LENGTH`], whose Padmé length does
/// not fit in a `u64`. A wrapped or saturated value would be shorter than
/// `length` or not a Padmé length, and a caller sizing a buffer from it would
/// truncate the plaintext or reveal more of its length; with `None` it has to
/// refuse the input instead.
#[must_use]
pub const fn padme(length: u64) -> Option<u64> {
    if length < 2 {
        return Some(length);
    }
    let exponent = 63 - length.leading_zeros() as u64;
    let bits = 64 - exponent.leading_zeros() as u64;
    let mask = (1u64 << (exponent - bits)) - 1;
    match length.checked_add(mask) {
        Some(rounded) => Some(rounded & !mask),
        None => None,
    }
}

/// Prefixes `plaintext` with its 4-byte big-endian length and appends zero
/// bytes up to the padded length of the result.
///
/// # Errors
///
/// Fails for plaintexts of 4 GiB or more.
pub fn pad(plaintext: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let length =
        u32::try_from(plaintext.len()).map_err(|_| Error::Invalid("plaintext too long"))?;
    let total = padded_length(u64::from(length) + 4)
        .and_then(|total| usize::try_from(total).ok())
        .ok_or(Error::Invalid("plaintext too long"))?;
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(&length.to_be_bytes());
    padded.extend_from_slice(plaintext);
    padded.resize(total, 0);
    Ok(padded)
}

/// Strips the padding added by [`pad`]. A padded plaintext whose length is
/// not exactly the padded length, or whose padding is not zero, is rejected,
/// so each plaintext has a single valid padded form.
///
/// # Errors
///
/// Fails on a malformed padded plaintext.
pub fn unpad(padded: &[u8]) -> Result<&[u8], Error> {
    let (prefix, rest) = padded
        .split_first_chunk::<4>()
        .ok_or(Error::Encoding("padding"))?;
    let length = u32::from_be_bytes(*prefix) as usize;
    if length > rest.len()
        || padded_length(length as u64 + 4) != Some(padded.len() as u64)
        || rest[length..].iter().any(|byte| *byte != 0)
    {
        return Err(Error::Encoding("padding"));
    }
    Ok(&rest[..length])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_lengths_are_unchanged() {
        for length in 0..=8 {
            assert_eq!(padme(length), Some(length));
        }
    }

    #[test]
    fn padme_matches_the_reference_values() {
        // Values worked out by hand from the formula in the paper.
        let cases = [
            (9, 10),
            (10, 10),
            (11, 12),
            (17, 18),
            (33, 36),
            (100, 104),
            (1000, 1024),
            (1025, 1088),
            (5000, 5120),
            (65_537, 67_584),
        ];
        for (length, expected) in cases {
            assert_eq!(padme(length), Some(expected), "padme({length})");
        }
    }

    #[test]
    fn padme_never_shrinks_and_stays_within_twelve_percent() {
        for length in 2..20_000u64 {
            let padded = padme(length).unwrap();
            assert!(padded >= length);
            assert!(padded * 100 <= length * 112 + 100, "{length} -> {padded}");
        }
    }

    #[test]
    fn padding_round_trips() {
        for size in [0usize, 1, 5, 60, 61, 300, 4096] {
            let plaintext: Vec<u8> = (0..size).map(|index| (index % 251) as u8 + 1).collect();
            let padded = pad(&plaintext).unwrap();
            assert_eq!(Some(padded.len() as u64), padded_length(size as u64 + 4));
            assert_eq!(unpad(&padded).unwrap(), plaintext.as_slice());
        }
    }

    #[test]
    fn malformed_padding_is_rejected() {
        let mut padded = pad(b"hello world, padded").unwrap().to_vec();
        assert!(unpad(&padded[..3]).is_err());
        let last = padded.len() - 1;
        padded[last] = 1;
        assert!(unpad(&padded).is_err());
        let mut grown = pad(b"abc").unwrap().to_vec();
        grown.push(0);
        assert!(unpad(&grown).is_err());
        let mut lying = pad(b"abc").unwrap().to_vec();
        lying[2] = 8;
        assert!(unpad(&lying).is_err());
    }

    #[test]
    fn short_plaintexts_all_pad_to_the_floor() {
        for size in [0usize, 1, 40, 500, 1020] {
            assert_eq!(
                pad(&vec![7; size]).unwrap().len() as u64,
                MIN_PADDED,
                "{size}"
            );
        }
        assert_eq!(padded_length(1025), padme(1025));
        assert!(padded_length(1025).unwrap() > MIN_PADDED);
    }

    #[test]
    fn a_short_plaintext_padded_without_the_floor_is_rejected() {
        let mut padded = vec![0; usize::try_from(padme(4 + 5).unwrap()).unwrap()];
        padded[3] = 5;
        assert!(unpad(&padded).is_err());
    }

    #[test]
    fn the_largest_length_is_its_own_padme_length() {
        assert_eq!(MAX_LENGTH, 18_302_628_885_633_695_744);
        assert_eq!(padme(MAX_LENGTH), Some(MAX_LENGTH));
        assert_eq!(padded_length(MAX_LENGTH), Some(MAX_LENGTH));
    }

    #[test]
    fn lengths_above_the_largest_have_no_padme_length() {
        for length in [MAX_LENGTH + 1, MAX_LENGTH + 2, u64::MAX - 1, u64::MAX] {
            assert_eq!(padme(length), None, "padme({length})");
            assert_eq!(padded_length(length), None, "padded_length({length})");
        }
    }

    #[test]
    fn padme_never_shrinks_and_stays_aligned_around_every_power_of_two() {
        // The mask changes only where the exponent or its bit count does, so
        // the lengths next to each power of two cover every mask Padmé uses.
        for exponent in 1..64u32 {
            let power = 1u64 << exponent;
            for length in (power - 2)..=(power.saturating_add(2)) {
                let length = length.max(2);
                let padded = padme(length).unwrap();
                let low = 63 - u64::from(length.leading_zeros());
                let bits = 64 - u64::from(low.leading_zeros());
                let mask = (1u64 << (low - bits)) - 1;
                assert!(padded >= length, "{length} -> {padded}");
                assert_eq!(padded & mask, 0, "{length} -> {padded}");
                assert!(padded - length <= mask, "{length} -> {padded}");
                assert!(
                    u128::from(padded) * 100 <= u128::from(length) * 112 + 100,
                    "{length} -> {padded}"
                );
            }
            let largest = power.wrapping_mul(2).wrapping_sub(1);
            if largest <= MAX_LENGTH {
                assert!(padme(largest).unwrap() >= largest, "{largest}");
            } else {
                assert_eq!(padme(largest), None, "{largest}");
            }
        }
    }

    #[test]
    fn padding_lengths_are_computable_in_const_context() {
        const PADDED: Option<u64> = padded_length(MAX_LENGTH + 1);
        assert_eq!(PADDED, None);
    }
}
